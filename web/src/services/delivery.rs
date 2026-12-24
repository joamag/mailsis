//! Delivery of the emails written in the web interface to other servers.
//!
//! Each recipient of an email is a delivery, kept in the database so that
//! the queue survives a restart. A delivery finds the mail servers of its
//! domain through MX records, speaks SMTP to them, using STARTTLS where they
//! offer it, and is tried again after a failure that may pass, on a growing
//! schedule, until it is given up. Where a delivery stands is told to the
//! sender, with the reason of the other server when it failed.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use mail_auth::{common::cache::NoCache, MessageAuthenticator, MX};
use mailsis_utils::MailboxError;
use serde::Serialize;
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::TcpStream,
    task::{Id, JoinError, JoinSet},
    time::{sleep, timeout},
};
use tokio_rustls::{
    rustls::{
        self,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider},
        pki_types::{CertificateDer, ServerName, UnixTime},
        DigitallySignedStruct, SignatureScheme,
    },
    TlsConnector,
};
use tracing::{error, info, warn};

use crate::{
    app::{ApiError, SharedState},
    data::{domain_of, DeliveryRecord, DeliveryState, Outcome},
};

/// Port of the SMTP servers that take mail from other servers.
const SMTP_PORT: u16 = 25;

/// Time to connect to a server, and to wait for each of its answers.
const WAIT: Duration = Duration::from_secs(60);

/// Time to deliver an email to one server, from connecting to the end, so
/// that a server answering slowly can't hold a delivery for hours.
const ATTEMPT: Duration = Duration::from_secs(10 * 60);

/// Time a delivery is kept by the try that took it, in milliseconds, longer
/// than the tries on every server of its domain, after which another try
/// may take it, as when the server stopped in the middle.
const LEASE: i64 = ATTEMPT.as_millis() as i64 * SERVERS as i64 + 5 * 60 * 1000;

/// Time between two looks at the deliveries whose time came.
const TICK: Duration = Duration::from_secs(5);

/// Mail servers of a domain tried in one attempt, in order of preference.
const SERVERS: usize = 3;

/// Deliveries tried at once.
const DELIVERIES: usize = 10;

/// Deliveries tried at once to the same domain, so that one whose servers
/// are slow leaves room for the others.
const DOMAIN_DELIVERIES: usize = 2;

/// Lines of an answer read at most, so that a server can't send one forever.
const LINES: usize = 100;

/// Bytes of a line of an answer read at most, twice what RFC 5321 allows.
const LINE_LENGTH: u64 = 1024;

/// Characters of the reason of a failure kept, as the other server wrote it.
const REASON_LENGTH: usize = 1000;

/// A delivery, as the interface shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeliveryView {
    pub recipient: String,
    pub state: DeliveryState,
    pub reason: String,
    /// When it is tried again, in milliseconds since the epoch.
    pub next_try: i64,
    /// When it is given up, in milliseconds since the epoch.
    pub give_up: i64,
    pub host: String,
    pub encrypted: bool,
}

impl DeliveryView {
    /// Shows a delivery, which is given up `give_up` milliseconds after it began.
    pub fn new(record: DeliveryRecord, give_up: i64) -> Self {
        Self {
            recipient: record.recipient,
            state: record.state,
            reason: record.reason,
            next_try: record.next_try,
            give_up: record.created + give_up,
            host: record.host,
            encrypted: record.encrypted,
        }
    }
}

/// Returns the deliveries of some emails of `account`, by email.
pub async fn deliveries_of(
    state: &SharedState,
    account: &str,
    messages: &[String],
) -> Result<HashMap<String, Vec<DeliveryView>>, ApiError> {
    Ok(state
        .data
        .deliveries
        .of(account, messages)
        .await?
        .into_iter()
        .map(|(message, records)| {
            let views = records
                .into_iter()
                .map(|record| DeliveryView::new(record, state.delivery.give_up))
                .collect();
            (message, views)
        })
        .collect())
}

/// Where an email stands as a whole: failed when one of its deliveries
/// failed, waiting while one waits or is on its way, and delivered once all are.
pub fn summary(deliveries: &[DeliveryView]) -> DeliveryState {
    let any = |wanted: DeliveryState| deliveries.iter().any(|each| each.state == wanted);
    if any(DeliveryState::Failed) {
        DeliveryState::Failed
    } else if any(DeliveryState::Retrying) {
        DeliveryState::Retrying
    } else if any(DeliveryState::Sending) {
        DeliveryState::Sending
    } else {
        DeliveryState::Delivered
    }
}

/// Accepts the certificate of any server, as STARTTLS between mail servers
/// is opportunistic (RFC 7435): an encrypted connection to a server that
/// can't be verified is still better than a plain one, which is the other
/// way the email would go.
#[derive(Debug)]
struct Opportunistic(Arc<CryptoProvider>);

impl ServerCertVerifier for Opportunistic {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Builds the TLS connector of STARTTLS, which accepts any certificate.
pub fn opportunistic_tls() -> Result<TlsConnector, rustls::Error> {
    let provider = Arc::new(
        CryptoProvider::get_default()
            .cloned()
            .map(|provider| (*provider).clone())
            .unwrap_or_else(aws_lc_rs::default_provider),
    );
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Opportunistic(provider)))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// What delivery needs: where the domains are, the schedule of the tries,
/// the name of this server and the way to look up MX records.
pub struct Delivery {
    /// Where the emails of a domain go, in place of its MX records.
    pub hosts: HashMap<String, String>,
    /// Seconds between the tries, the last one repeating.
    pub retries: Vec<u64>,
    /// How long a delivery is tried, in milliseconds.
    pub give_up: i64,
    pub hostname: String,
    pub resolver: Option<MessageAuthenticator>,
    pub tls: TlsConnector,
}

impl Delivery {
    /// Returns how long to wait after the try `attempts` failed, in milliseconds.
    pub fn wait(&self, attempts: i64) -> i64 {
        let index = (attempts.max(1) as usize - 1).min(self.retries.len().saturating_sub(1));
        self.retries.get(index).copied().unwrap_or(3600) as i64 * 1000
    }

    /// Returns the servers to try for a domain, as `host` and `port`.
    async fn servers(&self, domain: &str) -> Result<Vec<(String, u16)>, Failure> {
        if let Some(target) = self.hosts.get(&domain.to_lowercase()) {
            let (host, port) = target
                .rsplit_once(':')
                .and_then(|(host, port)| Some((host.to_string(), port.parse().ok()?)))
                .unwrap_or((target.clone(), SMTP_PORT));
            return Ok(vec![(host, port)]);
        }
        let Some(resolver) = &self.resolver else {
            return Err(Failure::Transient(
                "No resolver to find the mail servers of the domain".to_string(),
            ));
        };
        match resolver
            .mx_lookup(domain, None::<&NoCache<String, Arc<Vec<MX>>>>)
            .await
        {
            Ok(records) => {
                let mut records = records.to_vec();
                records.sort_by_key(|record| record.preference);
                let servers: Vec<(String, u16)> = records
                    .iter()
                    .flat_map(|record: &MX| record.exchanges.iter())
                    .map(|host| (host.trim_end_matches('.').to_string(), SMTP_PORT))
                    .filter(|(host, _)| !host.is_empty())
                    .take(SERVERS)
                    .collect();
                // Refuse a domain with a null MX (RFC 7505), which takes no email
                if servers.is_empty() {
                    return Err(Failure::Permanent(
                        "The domain of the address takes no email".to_string(),
                    ));
                }
                Ok(servers)
            }
            // Send to the domain itself when it has no MX records (RFC 5321)
            Err(mail_auth::Error::DnsRecordNotFound(_)) => {
                Ok(vec![(domain.to_string(), SMTP_PORT)])
            }
            Err(failure) => Err(Failure::Transient(format!(
                "The mail servers of the domain couldn't be found: {failure}"
            ))),
        }
    }
}

/// Why a try failed: something that may pass, or a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Transient(String),
    Permanent(String),
}

impl Failure {
    fn reason(&self) -> &str {
        match self {
            Failure::Transient(reason) | Failure::Permanent(reason) => reason,
        }
    }
}

/// The answer of an SMTP server: its code, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    /// Turns an answer that isn't what was expected into a failure, a
    /// refusal for the codes of 500 and over.
    fn failure(&self) -> Failure {
        let text: String = self.lines.join(" ").chars().take(REASON_LENGTH).collect();
        let reason = format!("{text} ({})", self.code);
        if self.code >= 500 {
            Failure::Permanent(reason)
        } else {
            Failure::Transient(reason)
        }
    }
}

/// Reads an answer, of one line or several, as `250-...` then `250 ...`.
async fn read_reply<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Reply, Failure> {
    let mut lines = Vec::new();
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        let read = timeout(
            WAIT,
            (&mut *reader)
                .take(LINE_LENGTH)
                .read_until(b'\n', &mut bytes),
        )
        .await
        .map_err(|_| Failure::Transient("The other server stopped answering".to_string()))?
        .map_err(|failure| Failure::Transient(format!("The connection failed: {failure}")))?;
        if read < 3 || lines.len() >= LINES {
            return Err(Failure::Transient(
                "The other server closed the connection".to_string(),
            ));
        }
        if !bytes.ends_with(b"\n") && read as u64 == LINE_LENGTH {
            return Err(Failure::Transient(
                "The other server answered a line too long".to_string(),
            ));
        }
        // Read the text in whatever charset it is, as only the code counts
        let line = String::from_utf8_lossy(&bytes);
        // Take the code from three digits only, as a byte slice could cut a character
        let code = line
            .get(..3)
            .filter(|code| code.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| Failure::Transient("The other server answered nonsense".to_string()))?;
        let more = line.as_bytes().get(3) == Some(&b'-');
        lines.push(line.get(4..).unwrap_or_default().trim().to_string());
        if !more {
            return Ok(Reply { code, lines });
        }
    }
}

/// Writes to the other server, waiting for everything to leave, as an
/// encrypted connection may keep the end to itself otherwise.
async fn write<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    data: &[u8],
) -> Result<(), Failure> {
    let failed =
        |failure: std::io::Error| Failure::Transient(format!("The connection failed: {failure}"));
    stream.get_mut().write_all(data).await.map_err(failed)?;
    stream.get_mut().flush().await.map_err(failed)
}

/// Sends a command and reads its answer, which must be one of `expected`.
async fn command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    line: &str,
    expected: &[u16],
) -> Result<Reply, Failure> {
    write(stream, format!("{line}\r\n").as_bytes()).await?;
    let reply = read_reply(stream).await?;
    if expected.contains(&reply.code) {
        Ok(reply)
    } else {
        Err(reply.failure())
    }
}

/// Writes the content of an email as SMTP sends it: every line ending in
/// CRLF, the lines that start with a dot with another one (RFC 5321).
pub fn dot_stuff(raw: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(raw.len() + 64);
    for line in raw.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b".") {
            data.push(b'.');
        }
        data.extend_from_slice(line);
        data.extend_from_slice(b"\r\n");
    }
    data.extend_from_slice(b".\r\n");
    data
}

/// Sends the email, once the greeting was done, and says goodbye without
/// waiting for the answer, as the email is accepted by then.
async fn transaction<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    from: &str,
    recipient: &str,
    raw: &[u8],
) -> Result<(), Failure> {
    command(stream, &format!("MAIL FROM:<{from}>"), &[250]).await?;
    command(stream, &format!("RCPT TO:<{recipient}>"), &[250, 251]).await?;
    command(stream, "DATA", &[354]).await?;
    write(stream, &dot_stuff(raw)).await?;
    let reply = read_reply(stream).await?;
    if reply.code != 250 {
        return Err(reply.failure());
    }
    let _ = timeout(Duration::ZERO, stream.get_mut().write_all(b"QUIT\r\n")).await;
    Ok(())
}

/// Delivers an email to one server, using STARTTLS when it offers it, and
/// tells whether the connection was encrypted.
pub async fn deliver_to(
    host: &str,
    port: u16,
    hostname: &str,
    from: &str,
    recipient: &str,
    raw: &[u8],
    tls: &TlsConnector,
) -> Result<bool, Failure> {
    let connection = timeout(WAIT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| Failure::Transient("The other server couldn't be reached".to_string()))?
        .map_err(|failure| {
            Failure::Transient(format!("The other server couldn't be reached: {failure}"))
        })?;
    let mut plain = BufReader::new(connection);
    let greeting = read_reply(&mut plain).await?;
    if greeting.code != 220 {
        return Err(greeting.failure());
    }
    let hello = command(&mut plain, &format!("EHLO {hostname}"), &[250]).await?;
    let starttls = hello
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("STARTTLS"));
    if !starttls {
        transaction(&mut plain, from, recipient, raw).await?;
        return Ok(false);
    }
    command(&mut plain, "STARTTLS", &[220]).await?;
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| Failure::Transient(format!("The name {host} isn't valid")))?;
    let secure = timeout(WAIT, tls.connect(name, plain.into_inner()))
        .await
        .map_err(|_| Failure::Transient("STARTTLS took too long".to_string()))?
        .map_err(|failure| Failure::Transient(format!("STARTTLS failed: {failure}")))?;
    let mut secure = BufReader::new(secure);
    command(&mut secure, &format!("EHLO {hostname}"), &[250]).await?;
    transaction(&mut secure, from, recipient, raw).await?;
    Ok(true)
}

/// Tries a delivery on each server of its domain, until one takes it or refuses it.
async fn attempt(
    delivery: &Delivery,
    from: &str,
    recipient: &str,
    raw: &[u8],
) -> Result<(String, bool), (String, Failure)> {
    let servers = delivery
        .servers(&domain_of(recipient))
        .await
        .map_err(|failure| (String::new(), failure))?;
    let mut last = (
        String::new(),
        Failure::Transient("No server to try".to_string()),
    );
    for (host, port) in servers {
        let tried = timeout(
            ATTEMPT,
            deliver_to(
                &host,
                port,
                &delivery.hostname,
                from,
                recipient,
                raw,
                &delivery.tls,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(Failure::Transient(
                "The other server took too long".to_string(),
            ))
        });
        match tried {
            Ok(encrypted) => return Ok((host, encrypted)),
            Err(Failure::Permanent(reason)) => return Err((host, Failure::Permanent(reason))),
            Err(failure) => last = (host, failure),
        }
    }
    Err(last)
}

/// Tries a delivery once, and records how it ended.
async fn deliver(state: SharedState, delivery: DeliveryRecord) -> Result<(), ApiError> {
    let DeliveryRecord {
        id,
        account,
        message,
        recipient,
        created,
        ..
    } = &delivery;
    let attempts = delivery.attempts + 1;

    let result = match state.mailbox.raw(account, message).await {
        Ok(raw) => attempt(&state.delivery, account, recipient, &raw).await,
        Err(MailboxError::NotFound) => Err((
            String::new(),
            Failure::Permanent("The email was deleted before it could be delivered".to_string()),
        )),
        Err(failure) => Err((
            String::new(),
            Failure::Transient(format!("The email couldn't be read: {failure}")),
        )),
    };
    let now = Utc::now().timestamp_millis();
    let (next, reason, host, encrypted, next_try) = match result {
        Ok((host, encrypted)) => {
            info!(recipient = %recipient, host = %host, "Email delivered");
            (
                DeliveryState::Delivered,
                String::new(),
                host,
                encrypted,
                now,
            )
        }
        Err((host, failure)) => {
            let given_up = now - *created >= state.delivery.give_up;
            let next = match failure {
                Failure::Permanent(_) => DeliveryState::Failed,
                Failure::Transient(_) if given_up => DeliveryState::Failed,
                Failure::Transient(_) => DeliveryState::Retrying,
            };
            warn!(
                recipient = %recipient,
                reason = failure.reason(),
                state = next.as_str(),
                "Delivery failed"
            );
            let next_try = now + state.delivery.wait(attempts);
            (next, failure.reason().to_string(), host, false, next_try)
        }
    };
    let outcome = Outcome {
        state: next,
        reason: &reason,
        host: &host,
        encrypted,
    };
    state
        .data
        .deliveries
        .update(id, &outcome, attempts, next_try, now)
        .await?;
    state.events.changed(account);
    Ok(())
}

/// The deliveries being tried, each with its domain.
#[derive(Default)]
pub struct Running {
    tasks: JoinSet<Result<(), ApiError>>,
    domains: HashMap<Id, String>,
}

impl Running {
    /// Returns how many deliveries to `domain` are being tried.
    fn of(&self, domain: &str) -> usize {
        self.domains.values().filter(|each| *each == domain).count()
    }

    /// Returns the domains that have no room for another delivery.
    fn full(&self) -> Vec<String> {
        let domains: HashSet<&String> = self.domains.values().collect();
        domains
            .into_iter()
            .filter(|domain| self.of(domain) >= DOMAIN_DELIVERIES)
            .cloned()
            .collect()
    }

    /// Starts trying a delivery, on its own.
    fn start(&mut self, state: SharedState, delivery: DeliveryRecord) {
        let domain = domain_of(&delivery.recipient);
        let task = self.tasks.spawn(deliver(state, delivery));
        self.domains.insert(task.id(), domain);
    }

    /// Waits for a try to end, whether well, badly or in a panic, and gives
    /// back its room, or returns nothing when none is running.
    async fn next(&mut self) -> Option<Result<Result<(), ApiError>, JoinError>> {
        let ended = self.tasks.join_next_with_id().await?;
        let id = match &ended {
            Ok((id, _)) => *id,
            Err(failure) => failure.id(),
        };
        self.domains.remove(&id);
        Some(ended.map(|(_, result)| result))
    }
}

/// Logs how a try that ran on its own ended, when it failed or panicked.
fn report(result: Result<Result<(), ApiError>, JoinError>) {
    match result {
        Ok(Ok(())) => {}
        Ok(Err(failure)) => error!(error = ?failure, "Failed to deliver an email"),
        Err(failure) => error!(error = %failure, "A delivery stopped halfway"),
    }
}

/// Starts the deliveries whose time came, as many as `running` has room
/// for, in all and for each domain, each taken for a while so that no other
/// try takes it meanwhile, and returns how many.
pub async fn deliver_due(state: &SharedState, running: &mut Running) -> Result<usize, ApiError> {
    let now = Utc::now().timestamp_millis();
    let deliveries = &state.data.deliveries;
    let mut count = 0;
    loop {
        let free = DELIVERIES.saturating_sub(running.tasks.len());
        if free == 0 {
            return Ok(count);
        }

        // Look again after each round, as the deliveries to a domain that
        // got full may have hidden those to the others
        let due = deliveries.due(now, &running.full(), free as i64).await?;
        let mut started = 0;
        for delivery in due {
            if running.of(&domain_of(&delivery.recipient)) < DOMAIN_DELIVERIES
                && deliveries.claim(&delivery.id, now, now + LEASE).await?
            {
                running.start(state.clone(), delivery);
                started += 1;
            }
        }
        if started == 0 {
            return Ok(count);
        }
        count += started;
    }
}

/// Tries the deliveries whose time came, up to `DELIVERIES` at once and
/// `DOMAIN_DELIVERIES` for each domain, until the server stops, so that a
/// slow server holds up only the emails to its own domain.
pub fn spawn_delivery(state: SharedState) {
    tokio::spawn(async move {
        let mut running = Running::default();
        loop {
            if let Err(failure) = deliver_due(&state, &mut running).await {
                error!(error = ?failure, "Failed to deliver emails");
            }
            tokio::select! {
                _ = state.sending.wake.notified() => {}
                _ = sleep(TICK) => {}
                Some(result) = running.next(), if !running.tasks.is_empty() => report(result),
            }
        }
    });
}

#[cfg(test)]
pub mod tests {
    use std::sync::Mutex;

    use mailsis_utils::load_tls_server_config;
    use serde_json::json;
    use sqlx::Row;
    use tokio::{io::AsyncReadExt, net::TcpListener};
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::{
        app::tests::TestApp,
        services::send::{hold, release_due, Outgoing},
    };

    /// How a stand-in server answers.
    #[derive(Clone)]
    pub struct Script {
        pub starttls: bool,
        /// The answer to RCPT TO, such as `250 OK` or `550 5.1.1 No such user`.
        pub rcpt: &'static str,
    }

    /// What a stand-in server was sent: the envelope and the content, and
    /// whether the connection was encrypted.
    #[derive(Debug, Clone, Default)]
    pub struct Received {
        pub from: String,
        pub to: String,
        pub data: String,
        pub encrypted: bool,
    }

    /// Reads a line sent to a stand-in server.
    async fn line<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> String {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap_or(0);
        line.trim_end().to_string()
    }

    /// Speaks SMTP on a connection, once its greeting was sent.
    async fn speak<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut BufReader<S>,
        script: &Script,
        offer: bool,
        received: &mut Received,
        kept: &Mutex<Vec<Received>>,
    ) -> bool {
        loop {
            let command = line(stream).await;
            let upper = command.to_ascii_uppercase();
            let answer = if upper.starts_with("EHLO") {
                if offer {
                    "250-fake greets you\r\n250-PIPELINING\r\n250 STARTTLS".to_string()
                } else {
                    "250-fake greets you\r\n250 PIPELINING".to_string()
                }
            } else if upper == "STARTTLS" && offer {
                stream
                    .get_mut()
                    .write_all(b"220 Go ahead\r\n")
                    .await
                    .unwrap();
                return true;
            } else if let Some(from) = upper.strip_prefix("MAIL FROM:") {
                received.from = from.trim_matches(['<', '>']).to_lowercase();
                "250 OK".to_string()
            } else if let Some(to) = upper.strip_prefix("RCPT TO:") {
                received.to = to.trim_matches(['<', '>']).to_lowercase();
                script.rcpt.to_string()
            } else if upper == "DATA" {
                stream
                    .get_mut()
                    .write_all(b"354 End with a dot\r\n")
                    .await
                    .unwrap();
                loop {
                    let data = line(stream).await;
                    if data == "." {
                        break;
                    }
                    received.data.push_str(&data);
                    received.data.push('\n');
                }
                kept.lock().unwrap().push(received.clone());
                "250 Queued".to_string()
            } else {
                return false;
            };
            stream
                .get_mut()
                .write_all(format!("{answer}\r\n").as_bytes())
                .await
                .unwrap();
        }
    }

    /// Starts a server that takes connections and never says a word, and
    /// returns its address.
    async fn silent_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok(connection) = listener.accept().await {
                kept.push(connection);
            }
        });
        port
    }

    /// Starts a stand-in SMTP server that answers each connection with
    /// `script`, and returns its address and what it was sent.
    pub async fn fake_server(script: Script) -> (u16, Arc<Mutex<Vec<Received>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = received.clone();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../certs");
        let config = load_tls_server_config(
            &format!("{root}/server.cert.pem"),
            &format!("{root}/server.key.pem"),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let script = script.clone();
                let kept = kept.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut message = Received::default();
                    let mut plain = BufReader::new(stream);
                    plain
                        .get_mut()
                        .write_all(b"220 fake ESMTP\r\n")
                        .await
                        .unwrap();
                    if speak(&mut plain, &script, script.starttls, &mut message, &kept).await {
                        let secure = acceptor.accept(plain.into_inner()).await.unwrap();
                        let mut secure = BufReader::new(secure);
                        message.encrypted = true;
                        speak(&mut secure, &script, false, &mut message, &kept).await;
                    }
                });
            }
        });
        (port, received)
    }

    fn accepting(starttls: bool) -> Script {
        Script {
            starttls,
            rcpt: "250 OK",
        }
    }

    #[test]
    fn test_summary() {
        let view = |state| DeliveryView {
            recipient: "a@b".to_string(),
            state,
            reason: String::new(),
            next_try: 0,
            give_up: 0,
            host: String::new(),
            encrypted: false,
        };
        use DeliveryState::*;
        assert_eq!(summary(&[view(Delivered), view(Delivered)]), Delivered);
        assert_eq!(summary(&[view(Delivered), view(Sending)]), Sending);
        assert_eq!(summary(&[view(Sending), view(Retrying)]), Retrying);
        assert_eq!(summary(&[view(Retrying), view(Failed)]), Failed);
        assert_eq!(summary(&[]), Delivered);
    }

    #[test]
    fn test_opportunistic_tls() {
        assert!(opportunistic_tls().is_ok());
    }

    #[tokio::test]
    async fn test_delivery_wait() {
        let app = TestApp::new().await;
        let delivery = &app.state.delivery;
        assert_eq!(delivery.wait(1), 60_000);
        assert_eq!(delivery.wait(2), 300_000);
        assert_eq!(delivery.wait(9), 300_000);
        assert_eq!(delivery.wait(0), 60_000);
    }

    #[tokio::test]
    async fn test_delivery_servers() {
        let app = TestApp::with(|state| {
            let hosts = &mut state.delivery.hosts;
            hosts.insert(
                "northpier.example".to_string(),
                "127.0.0.1:2526".to_string(),
            );
            hosts.insert(
                "relay.example".to_string(),
                "smtp.relay.example".to_string(),
            );
        })
        .await;
        let delivery = &app.state.delivery;
        assert_eq!(
            delivery.servers("NorthPier.example").await.unwrap(),
            vec![("127.0.0.1".to_string(), 2526)]
        );
        assert_eq!(
            delivery.servers("relay.example").await.unwrap(),
            vec![("smtp.relay.example".to_string(), 25)]
        );

        // Without a resolver nothing else can be found, for now
        assert!(matches!(
            delivery.servers("elsewhere.example").await,
            Err(Failure::Transient(_))
        ));
    }

    #[tokio::test]
    async fn test_read_reply() {
        let mut reader = BufReader::new(&b"250-first\r\n250-second\r\n250 last\r\n"[..]);
        assert_eq!(
            read_reply(&mut reader).await.unwrap(),
            Reply {
                code: 250,
                lines: vec![
                    "first".to_string(),
                    "second".to_string(),
                    "last".to_string()
                ],
            }
        );
        let mut reader = BufReader::new(&b"nonsense\r\n"[..]);
        assert!(matches!(
            read_reply(&mut reader).await,
            Err(Failure::Transient(_))
        ));
        let mut reader = BufReader::new(&b"25"[..]);
        assert!(matches!(
            read_reply(&mut reader).await,
            Err(Failure::Transient(_))
        ));
        let mut reader = BufReader::new(&b""[..]);
        assert!(matches!(
            read_reply(&mut reader).await,
            Err(Failure::Transient(_))
        ));

        // A server can't answer forever
        let endless = "250-more\r\n".repeat(LINES + 5);
        let mut reader = BufReader::new(endless.as_bytes());
        assert!(matches!(
            read_reply(&mut reader).await,
            Err(Failure::Transient(_))
        ));

        // Nor send a line without end
        let long = format!("250 {}\r\n", "x".repeat(LINE_LENGTH as usize));
        let mut reader = BufReader::new(long.as_bytes());
        assert_eq!(
            read_reply(&mut reader).await,
            Err(Failure::Transient(
                "The other server answered a line too long".to_string()
            ))
        );

        // An answer in another charset, as Latin-1, still tells its code
        let mut reader = BufReader::new(&b"250 Aceite, at\xe9 j\xe1\r\n"[..]);
        assert_eq!(
            read_reply(&mut reader).await.unwrap(),
            Reply {
                code: 250,
                lines: vec!["Aceite, at\u{fffd} j\u{fffd}".to_string()],
            }
        );

        // A code is three digits, whatever characters follow
        for nonsense in ["25é OK\r\n", "2€\r\n", "+25 OK\r\n", "é\r\n"] {
            let mut reader = BufReader::new(nonsense.as_bytes());
            assert_eq!(
                read_reply(&mut reader).await,
                Err(Failure::Transient(
                    "The other server answered nonsense".to_string()
                )),
                "{nonsense}"
            );
        }
    }

    #[test]
    fn test_reply_failure() {
        let reply = |code| Reply {
            code,
            lines: vec!["5.1.1 No such user".to_string()],
        };
        assert_eq!(
            reply(550).failure(),
            Failure::Permanent("5.1.1 No such user (550)".to_string())
        );
        assert_eq!(
            reply(451).failure(),
            Failure::Transient("5.1.1 No such user (451)".to_string())
        );

        // The reason of the other server is kept short
        let long = Reply {
            code: 550,
            lines: vec!["é".repeat(REASON_LENGTH * 2)],
        };
        assert_eq!(
            long.failure(),
            Failure::Permanent(format!("{} (550)", "é".repeat(REASON_LENGTH)))
        );
    }

    #[test]
    fn test_dot_stuff() {
        assert_eq!(dot_stuff(b"a\nb"), b"a\r\nb\r\n.\r\n");
        assert_eq!(
            dot_stuff(b"a\r\n.b\r\n..\r\n"),
            b"a\r\n..b\r\n...\r\n\r\n.\r\n"
        );
        assert_eq!(dot_stuff(b"."), b"..\r\n.\r\n");
    }

    #[tokio::test]
    async fn test_transaction_without_goodbye() {
        let (client, server) = tokio::io::duplex(1024);
        let answers = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            for answer in ["250 OK\r\n", "250 OK\r\n", "354 Go on\r\n"] {
                line(&mut server).await;
                server.get_mut().write_all(answer.as_bytes()).await.unwrap();
            }
            while line(&mut server).await != "." {}
            server.get_mut().write_all(b"250 Queued\r\n").await.unwrap();
            line(&mut server).await
        });

        // An accepted email is done with, even when QUIT is never answered
        let mut client = BufReader::new(client);
        let result = timeout(
            Duration::from_secs(2),
            transaction(&mut client, "nora@example.com", "a@b.c", b"Hi"),
        )
        .await
        .expect("Waited for the answer to QUIT");
        assert_eq!(result, Ok(()));
        assert_eq!(answers.await.unwrap(), "QUIT");
    }

    #[tokio::test]
    async fn test_transaction_encrypted_and_large() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../certs");
        let config = load_tls_server_config(
            &format!("{root}/server.cert.pem"),
            &format!("{root}/server.key.pem"),
        )
        .unwrap();
        let (client, server) = tokio::io::duplex(1024);
        let answers = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let mut server = BufReader::new(acceptor.accept(server).await.unwrap());
            for answer in ["250 OK\r\n", "250 OK\r\n", "354 Go on\r\n"] {
                line(&mut server).await;
                server.get_mut().write_all(answer.as_bytes()).await.unwrap();
                server.get_mut().flush().await.unwrap();
            }
            while line(&mut server).await != "." {}
            server.get_mut().write_all(b"250 Queued\r\n").await.unwrap();
            server.get_mut().flush().await.unwrap();
        });

        // The end of the email leaves too, though the connection is slower
        // than the encryption
        let name = ServerName::try_from("localhost").unwrap();
        let client = opportunistic_tls().unwrap().connect(name, client);
        let mut client = BufReader::new(client.await.unwrap());
        let raw = "Subject: Hi\r\n\r\nBody\r\n".repeat(1000);
        let result = timeout(
            Duration::from_secs(2),
            transaction(&mut client, "nora@example.com", "a@b.c", raw.as_bytes()),
        )
        .await
        .expect("Waited for the answer to an email that never left");
        assert_eq!(result, Ok(()));
        answers.await.unwrap();
    }

    #[tokio::test]
    async fn test_deliver_to() {
        let tls = opportunistic_tls().unwrap();
        let (port, received) = fake_server(accepting(false)).await;
        let encrypted = deliver_to(
            "127.0.0.1",
            port,
            "mx.example.com",
            "nora@example.com",
            "tomas@northpier.example",
            b"Subject: Hi\r\n\r\n.Dotted\r\nBody",
            &tls,
        )
        .await
        .unwrap();
        assert!(!encrypted);
        let message = received.lock().unwrap()[0].clone();
        assert_eq!(message.from, "nora@example.com");
        assert_eq!(message.to, "tomas@northpier.example");
        assert_eq!(message.data, "Subject: Hi\n\n..Dotted\nBody\n");
        assert!(!message.encrypted);
    }

    #[tokio::test]
    async fn test_deliver_to_starttls() {
        let tls = opportunistic_tls().unwrap();
        let (port, received) = fake_server(accepting(true)).await;
        let encrypted = deliver_to(
            "localhost",
            port,
            "mx.example.com",
            "nora@example.com",
            "tomas@northpier.example",
            b"Subject: Hi\r\n\r\nBody",
            &tls,
        )
        .await
        .unwrap();
        assert!(encrypted);
        assert!(received.lock().unwrap()[0].encrypted);
    }

    #[tokio::test]
    async fn test_deliver_to_refused() {
        let tls = opportunistic_tls().unwrap();
        for (rcpt, permanent) in [
            ("550 5.1.1 No such user", true),
            ("451 4.7.1 Try again later", false),
        ] {
            let (port, _) = fake_server(Script {
                starttls: false,
                rcpt,
            })
            .await;
            let failure = deliver_to(
                "127.0.0.1",
                port,
                "mx.example.com",
                "nora@example.com",
                "nobody@northpier.example",
                b"Subject: Hi\r\n\r\nBody",
                &tls,
            )
            .await
            .unwrap_err();
            assert_eq!(matches!(failure, Failure::Permanent(_)), permanent);
            assert!(failure.reason().ends_with(&format!("({})", &rcpt[..3])));
        }
    }

    #[tokio::test]
    async fn test_deliver_to_unreachable() {
        let tls = opportunistic_tls().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let failure = deliver_to("127.0.0.1", port, "mx", "a@b.c", "d@e.f", b"x", &tls)
            .await
            .unwrap_err();
        assert!(matches!(failure, Failure::Transient(_)));

        // A server that greets with a refusal is refused
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"554 Go away\r\n").await.unwrap();
            let mut buffer = [0; 64];
            let _ = stream.read(&mut buffer).await;
        });
        let failure = deliver_to("127.0.0.1", port, "mx", "a@b.c", "d@e.f", b"x", &tls)
            .await
            .unwrap_err();
        assert_eq!(failure, Failure::Permanent("Go away (554)".to_string()));
    }

    /// Sends an email from Nora to an outside address, through `port`, and
    /// releases it, returning the application.
    async fn sent_outside(script: Script) -> (TestApp, Arc<Mutex<Vec<Received>>>) {
        let (port, received) = fake_server(script).await;
        let app = TestApp::with(|state| {
            state
                .delivery
                .hosts
                .insert("northpier.example".to_string(), format!("127.0.0.1:{port}"));
        })
        .await;
        let outgoing: Outgoing = serde_json::from_value(
            json!({ "to": ["Tomás Reis <tomas@northpier.example>"], "subject": "Hi", "body": "Hello" }),
        )
        .unwrap();
        hold(&app.state, "nora@example.com", &outgoing, false)
            .await
            .unwrap();
        release_due(&app.state).await.unwrap();
        (app, received)
    }

    async fn deliveries(app: &TestApp) -> Vec<DeliveryView> {
        let row = sqlx::query("SELECT message FROM deliveries")
            .fetch_one(app.state.mailbox.database().pool())
            .await
            .unwrap();
        let message: String = row.try_get(0).unwrap();
        deliveries_of(
            &app.state,
            "nora@example.com",
            std::slice::from_ref(&message),
        )
        .await
        .unwrap()
        .remove(&message)
        .unwrap()
    }

    /// Tries the deliveries whose time came, all at once, and returns how
    /// many, once all ended.
    async fn deliver_all(state: &SharedState) -> usize {
        let mut running = Running::default();
        let count = deliver_due(state, &mut running).await.unwrap();
        while let Some(result) = running.next().await {
            result.unwrap().unwrap();
        }
        count
    }

    #[tokio::test]
    async fn test_deliver_due() {
        let (app, received) = sent_outside(accepting(true)).await;
        assert_eq!(deliveries(&app).await[0].state, DeliveryState::Sending);

        // A worker with no room left starts nothing
        let mut running = Running::default();
        for _ in 0..DELIVERIES {
            running
                .tasks
                .spawn(std::future::pending::<Result<(), ApiError>>());
        }
        assert_eq!(deliver_due(&app.state, &mut running).await.unwrap(), 0);
        running.tasks.abort_all();

        assert_eq!(deliver_all(&app.state).await, 1);
        let delivered = &deliveries(&app).await[0];
        assert_eq!(delivered.state, DeliveryState::Delivered);
        assert_eq!(delivered.host, "127.0.0.1");
        assert!(delivered.encrypted);
        let message = received.lock().unwrap()[0].clone();
        assert!(message.data.contains("Subject: Hi"));
        assert!(message.data.contains("Hello"));

        // Nothing is tried twice
        assert_eq!(deliver_all(&app.state).await, 0);
    }

    #[tokio::test]
    async fn test_deliver_due_domains() {
        let silent = silent_server().await;
        let (port, received) = fake_server(accepting(false)).await;
        let app = TestApp::with(|state| {
            let hosts = &mut state.delivery.hosts;
            hosts.insert("slow.example".to_string(), format!("127.0.0.1:{silent}"));
            hosts.insert("northpier.example".to_string(), format!("127.0.0.1:{port}"));
        })
        .await;
        let crowd: Vec<String> = (0..DELIVERIES)
            .map(|index| format!("p{index}@Slow.example"))
            .collect();
        for to in [json!(crowd), json!(["tomas@northpier.example"])] {
            let outgoing: Outgoing =
                serde_json::from_value(json!({ "to": to, "body": "Hello" })).unwrap();
            hold(&app.state, "nora@example.com", &outgoing, false)
                .await
                .unwrap();
            release_due(&app.state).await.unwrap();
        }

        // A server that never answers takes only the room of its domain
        let mut running = Running::default();
        let started = deliver_due(&app.state, &mut running).await.unwrap();
        assert_eq!(started, DOMAIN_DELIVERIES + 1);
        assert_eq!(deliver_due(&app.state, &mut running).await.unwrap(), 0);
        report(running.next().await.unwrap());
        assert_eq!(received.lock().unwrap()[0].to, "tomas@northpier.example");

        // Its room is given back once a try ends, even when it ends badly
        running.tasks.abort_all();
        while let Some(result) = running.next().await {
            report(result);
        }
        assert!(running.full().is_empty());
    }

    #[tokio::test]
    async fn test_deliver_due_retrying() {
        let (app, _) = sent_outside(Script {
            starttls: false,
            rcpt: "451 4.7.1 Greylisted, try again",
        })
        .await;
        deliver_all(&app.state).await;
        let waiting = &deliveries(&app).await[0];
        assert_eq!(waiting.state, DeliveryState::Retrying);
        assert_eq!(waiting.reason, "4.7.1 Greylisted, try again (451)");
        let wait = waiting.next_try - Utc::now().timestamp_millis();
        assert!(wait > 50_000 && wait <= 60_000, "{wait}");

        // It waits for its time
        assert_eq!(deliver_all(&app.state).await, 0);

        // Once the time to give up passes, it is given up
        sqlx::query("UPDATE deliveries SET next_try = 0, created = 0")
            .execute(app.state.mailbox.database().pool())
            .await
            .unwrap();
        deliver_all(&app.state).await;
        assert_eq!(deliveries(&app).await[0].state, DeliveryState::Failed);
    }

    #[tokio::test]
    async fn test_deliver_due_refused() {
        let (app, _) = sent_outside(Script {
            starttls: false,
            rcpt: "550 5.1.1 No such user",
        })
        .await;
        deliver_all(&app.state).await;
        let failed = &deliveries(&app).await[0];
        assert_eq!(failed.state, DeliveryState::Failed);
        assert_eq!(failed.reason, "5.1.1 No such user (550)");
    }

    #[tokio::test]
    async fn test_deliver_due_deleted() {
        let (app, _) = sent_outside(accepting(false)).await;
        let ids: Vec<String> = app
            .state
            .mailbox
            .entries("nora@example.com", mailsis_utils::Folder::Sent)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        app.state
            .mailbox
            .delete("nora@example.com", &ids)
            .await
            .unwrap();
        deliver_all(&app.state).await;
        let failed = &deliveries(&app).await[0];
        assert_eq!(failed.state, DeliveryState::Failed);
        assert_eq!(
            failed.reason,
            "The email was deleted before it could be delivered"
        );
    }

    #[tokio::test]
    async fn test_deliver_due_unreadable() {
        let (app, _) = sent_outside(accepting(false)).await;
        let sent = app
            .state
            .mailbox
            .entries("nora@example.com", mailsis_utils::Folder::Sent)
            .await
            .unwrap();
        let path = app
            .state
            .root
            .join(mailsis_utils::safe_user("nora@example.com"))
            .join(format!("{}.eml", sent[0].id));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();

        // An email that can't be read now, and isn't gone, may be read later
        deliver_all(&app.state).await;
        let waiting = &deliveries(&app).await[0];
        assert_eq!(waiting.state, DeliveryState::Retrying);
        assert!(waiting.reason.starts_with("The email couldn't be read: "));
    }

    #[tokio::test]
    async fn test_spawn_delivery() {
        let (app, received) = sent_outside(accepting(false)).await;
        spawn_delivery(app.state.clone());
        for _ in 0..100 {
            if deliveries(&app).await[0].state == DeliveryState::Delivered {
                assert_eq!(received.lock().unwrap().len(), 1);
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
        panic!("The delivery was never tried");
    }
}
