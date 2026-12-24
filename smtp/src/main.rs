use std::{
    collections::{HashMap, HashSet},
    error::Error,
    io,
    mem::take,
    net::{IpAddr, Ipv6Addr},
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use mailsis_utils::{
    build_router, get_crate_root, load_config, load_tls_server_config, AuthEngine, HandlerError,
    IncomingMessage, MemoryAuthEngine, MessageRouter, Throttle, ADDRESS_FAILURES, CLIENT_FAILURES,
};
use tokio::{
    io::{
        split, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader, BufWriter, ReadHalf, WriteHalf,
    },
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsStream};
use tracing::{debug, error, info, warn};

/// Takes the place of the allocator of musl, which has a single lock for all
/// the threads.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Time a client has to send each command, and each part of a message, as
/// in RFC 5321.
const COMMAND_TIME: Duration = Duration::from_secs(5 * 60);

/// Time a whole session may take.
const SESSION_TIME: Duration = Duration::from_secs(60 * 60);

/// Most sessions open at once.
const SESSIONS: usize = 100;

/// Most sessions of a client open at once, so that one leaves room for the
/// others.
const CLIENT_SESSIONS: usize = 20;

/// Most commands refused in a session, which ends there, so that it can't
/// try addresses one after the other to find the users.
const REFUSALS: usize = 20;

/// Longest line of a command, in bytes.
const LINE_LENGTH: u64 = 4096;

/// Longest part of a message read at once, in bytes.
const CHUNK_LENGTH: u64 = 64 * 1024;

/// Most lines of a message, over twice as many as an attachment of the
/// largest size takes, as each can cost far more memory to parse than it
/// takes in the message.
const LINES: usize = 1_000_000;

/// Largest header section of a message, in bytes, for the same reason.
const HEADERS_SIZE: usize = 1024 * 1024;

/// Most recipients of a message, the fewest that RFC 5321 allows.
const RECIPIENTS: usize = 100;

/// Reply to a message larger than the limit.
const TOO_LARGE: &str = "Message exceeds the maximum size";

/// The sessions open of each client.
///
/// The clients of IPv6 are counted by network, as each one is given a whole
/// network of addresses to use.
#[derive(Debug, Default)]
struct Sessions {
    open: Mutex<HashMap<IpAddr, usize>>,
}

impl Sessions {
    /// Counts a session of a client until the value returned is dropped, or
    /// returns nothing when the client has too many already.
    fn open(self: &Arc<Self>, client: IpAddr) -> Option<OpenSession> {
        let client = match client {
            IpAddr::V6(address) => {
                let network = u128::from(address) >> 64 << 64;
                IpAddr::V6(Ipv6Addr::from(network))
            }
            client => client,
        };
        let mut open = self.open.lock().unwrap();
        let count = open.entry(client).or_insert(0);
        if *count >= CLIENT_SESSIONS {
            return None;
        }
        *count += 1;
        Some(OpenSession {
            sessions: self.clone(),
            client,
        })
    }
}

/// A session counted in [`Sessions`] for as long as it is open.
#[derive(Debug)]
struct OpenSession {
    sessions: Arc<Sessions>,
    client: IpAddr,
}

impl Drop for OpenSession {
    fn drop(&mut self) {
        let mut open = self.sessions.open.lock().unwrap();
        if let Some(count) = open.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.client);
            }
        }
    }
}

/// Represents a single SMTP session, created for each incoming connection.
///
/// This struct is used to store the state of the SMTP session, including the
/// from address, the recipients, whether the session is authenticated, whether
/// TLS is required, and the authentication engine.
#[derive(Debug)]
struct SMTPSession<A: AuthEngine> {
    from: String,
    rcpts: HashSet<String>,
    authenticated: bool,
    user: Option<String>,
    auth_required: bool,
    starttls: bool,
    auth_engine: Arc<A>,
    router: Arc<MessageRouter>,
    client_ip: Option<IpAddr>,
    helo_domain: Option<String>,
    hostname: String,
    port: Option<u16>,
    max_size: usize,
    max_lines: usize,
    proxied: bool,
    throttle: Arc<Throttle>,
    sessions: Arc<Sessions>,
    refusals: AtomicUsize,
}

impl<A: AuthEngine + Default> SMTPSession<A> {
    /// Creates a new SMTP session with default values.
    pub fn new(
        auth_engine: Arc<A>,
        auth_required: bool,
        router: Arc<MessageRouter>,
        client_ip: Option<IpAddr>,
    ) -> Self {
        Self {
            from: String::new(),
            rcpts: HashSet::new(),
            authenticated: false,
            user: None,
            auth_required,
            starttls: false,
            auth_engine,
            router,
            client_ip,
            helo_domain: None,
            hostname: "localhost".to_string(),
            port: None,
            max_size: 35 * 1024 * 1024,
            max_lines: LINES,
            proxied: false,
            throttle: Arc::new(Throttle::default()),
            sessions: Arc::new(Sessions::default()),
            refusals: AtomicUsize::new(0),
        }
    }

    /// Base handler for the SMTP commands, should concentrate all the
    /// command handling in a single place for better maintainability.
    pub async fn handle_command<R: AsyncRead + AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        line: &mut String,
        command: &str,
        arg: Option<&str>,
    ) -> Result<(), Box<dyn Error>> {
        match command {
            "EHLO" | "HELO" => {
                self.helo_domain = arg.map(|s| s.to_string());
                self.handle_ehlo_helo(writer).await?;
            }
            // Never take a password in the clear, as STARTTLS is always there
            "AUTH" if !self.starttls => {
                self.write_response(writer, 530, "Must issue a STARTTLS command first")
                    .await;
            }
            "AUTH" if arg == Some("LOGIN") => {
                self.handle_auth_login(reader, writer, line).await?;
            }
            "AUTH" => {
                if let Some(arg) = arg {
                    if let Some(encoded_user) = arg.strip_prefix("LOGIN") {
                        self.handle_auth_with_username(reader, writer, line, encoded_user)
                            .await?;
                    } else {
                        self.write_response(writer, 504, "Unrecognized authentication type")
                            .await;
                    }
                } else {
                    self.write_response(writer, 504, "Unrecognized authentication type")
                        .await;
                }
            }
            "MAIL" => {
                self.handle_mail(writer, arg.unwrap_or_default()).await?;
            }
            "RCPT" => {
                self.handle_rcpt(writer, arg.unwrap_or_default()).await?;
            }
            "DATA" => {
                self.handle_data(reader, writer).await?;
            }
            "RSET" => {
                self.handle_rset(writer).await?;
            }
            "NOOP" => {
                self.write_response(writer, 250, "OK").await;
            }
            "QUIT" => {
                self.handle_quit(writer).await?;
            }
            _ => {
                self.handle_unknown(writer).await?;
            }
        }
        Ok(())
    }

    async fn handle_ehlo_helo<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), Box<dyn Error>> {
        let greeting = format!("{} greets you", self.hostname);
        let size = format!("SIZE {}", self.max_size);
        let last = if self.starttls {
            "AUTH LOGIN"
        } else {
            "STARTTLS"
        };
        self.write_multiple(
            writer,
            250,
            &[&greeting, &size, "8BITMIME", "PIPELINING", last],
        )
        .await;
        Ok(())
    }

    async fn handle_auth_login<R: AsyncRead + AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        line: &mut String,
    ) -> Result<(), Box<dyn Error>> {
        self.write_response(writer, 334, "VXNlcm5hbWU6").await;
        writer.flush().await?;

        read_line(reader, line).await;
        let encoded_user = line.trim().to_string();
        self.handle_auth_with_username(reader, writer, line, &encoded_user)
            .await
    }

    async fn handle_auth_with_username<
        R: AsyncRead + AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    >(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        line: &mut String,
        encoded_user: &str,
    ) -> Result<(), Box<dyn Error>> {
        let username = STANDARD.decode(encoded_user.trim()).unwrap_or_default();
        let username = String::from_utf8_lossy(&username);

        self.write_response(writer, 334, "UGFzc3dvcmQ6").await;
        writer.flush().await?;

        read_line(reader, line).await;
        let password = STANDARD.decode(line.trim()).unwrap_or_default();
        let password = String::from_utf8_lossy(&password);

        // Refuse to try the password after too many failures, counted by
        // user and by client as in the web interface
        let now = Utc::now().timestamp_millis();
        let address_key = format!("address:{}", username.trim().to_lowercase());
        let client_key = self.client_ip.map(|client| format!("client:{client}"));
        let throttled = !self.throttle.allowed(&address_key, ADDRESS_FAILURES, now)
            || client_key
                .as_ref()
                .is_some_and(|key| !self.throttle.allowed(key, CLIENT_FAILURES, now));
        if throttled {
            warn!(username = ?username.trim(), "Authentication throttled");
            self.write_response(writer, 454, "Too many failures, try again later")
                .await;
            return Ok(());
        }

        if self
            .auth_engine
            .authenticate(username.trim(), password.trim())
            .is_ok()
        {
            info!(username = %username.trim(), "Authentication successful");
            self.throttle.clear(&address_key);
            self.write_response(writer, 235, "Authentication successful")
                .await;
            self.authenticated = true;
            self.user = Some(username.trim().to_string());
        } else {
            warn!(username = ?username.trim(), "Authentication failed");
            self.throttle.fail(&address_key, now);
            if let Some(key) = &client_key {
                self.throttle.fail(key, now);
            }
            self.write_response(writer, 535, "Authentication failed")
                .await;
        }

        Ok(())
    }

    async fn handle_mail<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        value: &str,
    ) -> Result<(), Box<dyn Error>> {
        // Ensure that the user is authenticated before sending the mail
        if !self.authenticated && self.auth_required {
            self.write_response(writer, 530, "Authentication required")
                .await;
            return Ok(());
        }

        if let Some((from, parameters)) = parse_path(value, "FROM:") {
            for parameter in parameters.split_whitespace() {
                let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
                match name.to_uppercase().as_str() {
                    "SIZE" if value.parse().is_ok_and(|size: usize| size > self.max_size) => {
                        warn!(from = %from, size = %value, "MAIL FROM rejected: too large");
                        self.write_response(writer, 552, TOO_LARGE).await;
                        return Ok(());
                    }
                    "SIZE" | "BODY" | "AUTH" => {}
                    _ => {
                        self.write_response(writer, 555, "Unsupported parameter")
                            .await;
                        return Ok(());
                    }
                }
            }
            self.from = from.to_string();
            info!(from = %self.from, "MAIL FROM accepted");
            self.write_response(writer, 250, "OK").await;
        } else {
            self.write_response(writer, 501, "Syntax error in parameters or arguments")
                .await;
        }
        Ok(())
    }

    async fn handle_rcpt<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        value: &str,
    ) -> Result<(), Box<dyn Error>> {
        if let Some((rcpt, parameters)) =
            parse_path(value, "TO:").filter(|(rcpt, _)| !rcpt.is_empty())
        {
            if !parameters.is_empty() {
                self.write_response(writer, 555, "Unsupported parameter")
                    .await;
                return Ok(());
            }
            if self.rcpts.len() >= RECIPIENTS {
                self.write_response(writer, 452, "Too many recipients")
                    .await;
                return Ok(());
            }
            let rcpt = self.router.resolve_recipient(rcpt);

            // Check per-rule auth requirement for this recipient,
            // falling back to the global auth_required setting
            let auth_needed = self.router.resolve_auth_required(&rcpt, self.auth_required);
            if !self.authenticated && auth_needed {
                warn!(rcpt = %rcpt, "RCPT TO rejected: authentication required");
                self.write_response(writer, 530, "Authentication required")
                    .await;
                return Ok(());
            }

            // Short-circuit recipients that route to a reject handler,
            // so the client sees a proper rejection at RCPT TO time
            if let Some((code, message)) = self.router.rejection_for(&rcpt) {
                warn!(rcpt = %rcpt, code = code, "RCPT TO rejected by router");
                self.write_response(writer, code, &message).await;
                return Ok(());
            }

            info!(rcpt = %rcpt, "RCPT TO accepted");
            self.rcpts.insert(rcpt);
            self.write_response(writer, 250, "OK").await;
        } else {
            self.write_response(writer, 501, "Syntax error in parameters or arguments")
                .await;
        }

        Ok(())
    }

    async fn handle_data<R: AsyncRead + AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), Box<dyn Error>> {
        if !self.authenticated && self.auth_required {
            self.write_response(writer, 530, "Authentication required")
                .await;
            return Ok(());
        }
        if self.rcpts.is_empty() {
            self.write_response(writer, 554, "No valid recipients")
                .await;
            return Ok(());
        }

        self.write_response(writer, 354, "End data with <CR><LF>.<CR><LF>")
            .await;
        writer.flush().await?;

        let data = self.read_data(reader).await?;
        let from = take(&mut self.from);
        let rcpts = take(&mut self.rcpts);
        let Some(data) = data else {
            warn!(from = %from, "Message rejected: too large");
            self.write_response(writer, 552, TOO_LARGE).await;
            return Ok(());
        };

        info!(
            from = %from,
            recipients = rcpts.len(),
            size = data.len(),
            "Message received"
        );

        let incoming = IncomingMessage {
            from,
            rcpts,
            raw: Arc::new(data),
            client_ip: self.client_ip,
            helo_domain: self.helo_domain.clone(),
            received: Some(self.received_header()),
            ..Default::default()
        };
        let (code, reply) = self.route(&incoming).await;
        self.write_response(writer, code, &reply).await;

        Ok(())
    }

    /// Reads a message up to the line with a single dot that ends it, taking
    /// off the dot added to the lines that start with one (RFC 5321).
    ///
    /// Only a dot between two `CRLF` ends the message, as taking less for its
    /// end would let one message smuggle others in.
    ///
    /// Returns nothing for a message larger than the limit, or with too many
    /// lines or headers to be parsed safely, which is read to its end but not
    /// kept, and an error when the client is gone or takes too
    /// long before the end, as the part received is not the message.
    async fn read_data<R: AsyncRead + AsyncBufRead + Unpin>(
        &self,
        reader: &mut R,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut data = Vec::with_capacity(64 * 1024); // Pre-allocate 64KB for typical emails
        let mut size = 0usize;
        let mut lines = 0usize;
        let mut headers = true;
        let mut fits = true;
        let mut chunk = Vec::new();
        let mut line_start = true;
        let mut feed = true;
        let mut carriage = false;

        loop {
            chunk.clear();
            let mut limited = (&mut *reader).take(CHUNK_LENGTH);
            timeout(COMMAND_TIME, limited.read_until(b'\n', &mut chunk)).await??;
            if chunk.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if line_start && chunk == b".\r\n" {
                break;
            }

            let content = match chunk.strip_prefix(b".") {
                Some(content) if line_start => content,
                _ => &chunk[..],
            };
            // Count the lines that end in LF alone too, as the parser does,
            // though they never end the message
            size = size.saturating_add(content.len());
            lines += usize::from(feed);
            headers = headers && !(feed && matches!(content, b"\r\n" | b"\n"));
            fits = fits
                && size <= self.max_size
                && lines <= self.max_lines
                && !(headers && size > HEADERS_SIZE);
            if fits {
                data.extend_from_slice(content);
            } else {
                data = Vec::new();
            }

            feed = chunk.ends_with(b"\n");
            line_start = chunk.ends_with(b"\r\n") || (carriage && chunk == b"\n");
            carriage = chunk.ends_with(b"\r");
        }

        Ok(fits.then_some(data))
    }

    /// Routes a message to each of its recipients, returning the SMTP reply
    /// `(code, message)` that tells the client whether it was taken in.
    ///
    /// The single reply is for all of them, so a message that one doesn't take
    /// in is stored for none, and the client is asked to send it again when it
    /// couldn't be stored for one, as once accepted nobody else keeps it.
    async fn route(&self, incoming: &IncomingMessage) -> (u16, String) {
        let later = || (451, "Message not stored, try again later".to_string());
        let mut messages = Vec::with_capacity(incoming.rcpts.len());
        for rcpt in &incoming.rcpts {
            let mut message = incoming.to_email_message(rcpt);
            if let Some(user) = &self.user {
                // Leave out the address of a user who sends as themselves, who
                // is no server of the domain and would fail its checks. One who
                // sends as somebody else goes through them as anyone does
                if self.router.is_own(user, &message) {
                    message.client_ip = None;
                } else if self.router.resolve_users_only(rcpt) {
                    warn!(user = ?user, recipient = %rcpt, "Email refused: sent as somebody else");
                    return (
                        550,
                        "Not accepted from the address of somebody else".to_string(),
                    );
                }
            }
            match self.router.prepare(&mut message).await {
                Ok(()) => messages.push(message),
                Err(HandlerError::Rejected(reason)) => {
                    warn!(recipient = %rcpt, reason = %reason, "Email refused");
                    return (550, reason);
                }
                Err(error) => {
                    warn!(recipient = %rcpt, error = %error, "Email refused for now");
                    return later();
                }
            }
        }

        let mut failed = false;
        for message in &messages {
            let handler = self.router.resolve(&message.to);
            info!(
                from = %message.from,
                recipient = %message.to,
                handler = handler.name(),
                "Routing email"
            );
            if let Err(error) = handler.handle(message).await {
                error!(recipient = %message.to, error = %error, "Failed to route email");
                failed = true;
            }
        }
        if failed {
            return later();
        }
        (250, "Message accepted".to_string())
    }

    /// Tells whether the session ends after a command, as it does after
    /// `QUIT`, and after too many commands were refused.
    async fn is_over<W: AsyncWrite + Unpin>(&self, writer: &mut W, command: &str) -> bool {
        if self.refusals.load(Ordering::Relaxed) >= REFUSALS {
            warn!(client = ?self.client_ip, "Session ended: too many commands refused");
            self.write_response(writer, 421, "Too many errors, try again later")
                .await;
            return true;
        }
        command == "QUIT"
    }

    /// Returns the value of the `Received` trace header for a message of
    /// this session, naming the protocol as in RFC 3848, so that `ESMTPS`
    /// tells that the session was encrypted with STARTTLS.
    ///
    /// The name the client gave in its greeting is kept to printable
    /// characters, as it is copied into the header.
    fn received_header(&self) -> String {
        let protocol = match (self.starttls, self.authenticated) {
            (true, true) => "ESMTPSA",
            (true, false) => "ESMTPS",
            (false, true) => "ESMTPA",
            (false, false) => "ESMTP",
        };
        let helo: String = self
            .helo_domain
            .as_deref()
            .unwrap_or("unknown")
            .chars()
            .filter(|char| char.is_ascii_graphic() && !matches!(char, '(' | ')' | ';'))
            .take(255)
            .collect();
        let client_ip = self
            .client_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let port = self
            .port
            .map(|port| format!(" port {port}"))
            .unwrap_or_default();
        format!(
            "from {helo} ([{client_ip}]) by {} (Mailsis{port}) with {protocol}; {}",
            self.hostname,
            Utc::now().to_rfc2822()
        )
    }

    async fn handle_rset<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> Result<(), Box<dyn Error>> {
        debug!("Session reset");
        self.from.clear();
        self.rcpts.clear();
        self.write_response(writer, 250, "OK").await;
        Ok(())
    }

    async fn handle_quit<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), Box<dyn Error>> {
        debug!("Client quit");
        self.write_response(writer, 221, "Bye").await;
        Ok(())
    }

    async fn handle_unknown<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), Box<dyn Error>> {
        warn!("Unrecognized command");
        self.write_response(writer, 502, "Command not implemented")
            .await;
        Ok(())
    }

    /// Reads a single SMTP command line from the reader and splits it into
    /// an upper-cased command verb and its remaining argument, preserving
    /// any internal whitespace so forms like `AUTH LOGIN <b64>` survive intact.
    async fn read_command<R: AsyncRead + AsyncBufRead + Unpin>(
        &mut self,
        reader: &mut R,
        line: &mut String,
    ) -> (String, Option<String>) {
        read_line(reader, line).await;

        let trimmed = line.trim_end_matches(['\r', '\n']);
        let (command, argument) = match trimmed.split_once(char::is_whitespace) {
            Some((cmd, rest)) => (cmd.to_uppercase(), Some(rest.trim_start().to_string())),
            None => (trimmed.to_uppercase(), None),
        };
        let argument = argument.filter(|s| !s.is_empty());

        (command, argument)
    }

    async fn write_inner<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        code: u16,
        message: &str,
        separator: &str,
    ) {
        debug!(
            tls = self.starttls,
            code = code,
            ">> {code}{separator}{message}"
        );
        if code >= 500 {
            self.refusals.fetch_add(1, Ordering::Relaxed);
        }
        writer
            .write_all(format!("{code}{separator}{message}\r\n").as_bytes())
            .await
            .ok();
    }

    async fn write_response<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        code: u16,
        message: &str,
    ) {
        self.write_inner(writer, code, message, " ").await;
    }

    async fn write_multiple<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        code: u16,
        messages: &[&str],
    ) {
        for (index, message) in messages.iter().enumerate() {
            let is_last = index == messages.len() - 1;
            let separator = if is_last { " " } else { "-" };
            self.write_inner(writer, code, message, separator).await;
        }
    }
}

/// Main function for the Mailsis SMTP server.
///
/// It will listen for incoming connections on the specified port and handle them
/// using the [`handle_smtp_session`] function.
///
/// Each connection is handled in a task of its own, which routes the emails
/// received before telling the client that they were accepted.
#[tokio::main(flavor = "multi_thread", worker_threads = 16)]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_timer(tracing_subscriber::fmt::time::ChronoLocal::new(
            "%Y-%m-%d %H:%M:%S".to_string(),
        ))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let crate_root = get_crate_root().unwrap_or(PathBuf::from_str(".").unwrap());

    // Load configuration from file
    let config_path = std::env::var("MAILSIS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| crate_root.join("config.toml"));

    let config = load_config(&config_path).unwrap_or_else(|error| {
        warn!(
            path = %config_path.display(),
            error = %error,
            "Could not load config, using defaults"
        );
        toml::from_str("[smtp]").unwrap()
    });

    let smtp = &config.smtp;

    let cert_path = crate_root.join(&smtp.tls.cert);
    let key_path = crate_root.join(&smtp.tls.key);

    let tls_config = Arc::new(
        load_tls_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).map_err(
            |error| {
                error!(
                    cert = %cert_path.display(),
                    key = %key_path.display(),
                    error = %error,
                    "Failed to load TLS configuration"
                );
                error
            },
        )?,
    );

    let host = std::env::var("HOST").unwrap_or_else(|_| smtp.host.clone());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(smtp.port);
    let listening = format!("{host}:{port}");
    let listener = TcpListener::bind(&listening).await.map_err(|error| {
        error!(address = %listening, error = %error, "Failed to bind TCP listener");
        error
    })?;

    let tls_acceptor = TlsAcceptor::from(tls_config);
    let auth_engine = Arc::new(
        load_credentials(&smtp.auth.credentials_file).map_err(|error| {
            error!(
                file = %smtp.auth.credentials_file,
                error = %error,
                "Failed to load credentials"
            );
            error
        })?,
    );

    // Build the message router from config
    let router = Arc::new(
        build_router(smtp, &crate_root)
            .await
            .map_err(|error| {
                error!(error = %error, "Failed to build message router");
                error
            })?
            .with_users(auth_engine.users()),
    );

    let proxies = smtp
        .trusted_proxies
        .iter()
        .map(|proxy| proxy.parse().map(|address: IpAddr| address.to_canonical()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            error!(error = %error, "Invalid address in smtp.trusted_proxies");
            error
        })?;
    let throttle = Arc::new(Throttle::default());
    let permits = Arc::new(Semaphore::new(SESSIONS));
    let sessions = Arc::new(Sessions::default());

    let auth_required = smtp.auth_required;
    info!(address = %listening, hostname = %smtp.hostname, "Mailsis-SMTP started");

    loop {
        let (stream, addr) = listener.accept().await.map_err(|error| {
            error!(error = %error, "Failed to accept connection");
            error
        })?;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            warn!(peer = %addr, "Connection refused: too many sessions");
            let _ = stream.try_write(b"421 Too many connections, try again later\r\n");
            continue;
        };
        let tls_acceptor = tls_acceptor.clone();
        let peer = addr.ip().to_canonical();
        let mut session = SMTPSession::new(
            auth_engine.clone(),
            auth_required,
            router.clone(),
            Some(peer),
        );
        session.hostname = smtp.hostname.clone();
        session.port = Some(port);
        session.max_size = smtp.max_size;
        session.proxied = proxies.contains(&peer);
        session.sessions = sessions.clone();
        session.throttle = throttle.clone();
        tokio::spawn(async move {
            let _permit = permit;
            info!(peer = %addr, "Connection accepted");
            match handle_smtp_session(stream, tls_acceptor, session).await {
                Ok(()) => info!(peer = %addr, "Connection closed"),
                Err(error) => {
                    error!(peer = %addr, error = %error, "SMTP session failed")
                }
            }
        });
    }
}

async fn handle_smtp_session<A: AuthEngine + 'static>(
    stream: TcpStream,
    tls_acceptor: TlsAcceptor,
    mut session: SMTPSession<A>,
) -> Result<(), Box<dyn Error>> {
    // Optimize TCP settings, removing the delay and setting the TTL to 64
    stream.set_nodelay(true).expect("Failed to set TCP_NODELAY");
    stream.set_ttl(64).expect("Failed to set TTL");

    // Split the stream into reader and writer and handle the loop starting the SMTP session,
    // which ends after a while however slowly the client goes on
    let (reader, writer) = split(stream);
    timeout(
        SESSION_TIME,
        handle_stream(reader, writer, tls_acceptor, &mut session),
    )
    .await?
}

async fn handle_stream<A: AuthEngine + 'static>(
    reader: ReadHalf<TcpStream>,
    writer: WriteHalf<TcpStream>,
    tls_acceptor: TlsAcceptor,
    session: &mut SMTPSession<A>,
) -> Result<(), Box<dyn Error>> {
    let mut line = String::with_capacity(4096);
    let mut reader = BufReader::new(reader);
    let mut writer = BufWriter::new(writer);

    // Take the address of the client from the proxy, which sends it before
    // anything else, and only connects when it checks that the server is up
    if session.proxied {
        read_line(&mut reader, &mut line).await;
        if line.is_empty() {
            return Ok(());
        }
        session.client_ip = parse_proxy(&line).ok_or("Invalid PROXY protocol header")?;
        debug!(client = ?session.client_ip, "Client address taken from the proxy");
    }

    // Count the session of the client until it ends, once its address is known
    let open = session
        .client_ip
        .map(|client| session.sessions.open(client));
    if let Some(None) = open {
        warn!(client = ?session.client_ip, "Session refused: too many of the client");
        session
            .write_response(&mut writer, 421, "Too many connections, try again later")
            .await;
        writer.shutdown().await.ok();
        return Ok(());
    }

    let greeting = format!("{} ESMTP Mailsis", session.hostname);
    session.write_response(&mut writer, 220, &greeting).await;

    loop {
        // Send the replies to the commands that came together at once, before
        // waiting for more, as for the rest of a command that came in part
        if !reader.buffer().contains(&b'\n') {
            writer.flush().await?;
        }
        let (command, argument) = session.read_command(&mut reader, &mut line).await;
        if line.is_empty() {
            break;
        }

        debug!("<< {}", line.trim());

        match command.as_str() {
            "STARTTLS" => {
                session
                    .write_response(&mut writer, 220, "Ready to start TLS")
                    .await;
                writer.flush().await?;
                let stream = ReadHalf::unsplit(reader.into_inner(), writer.into_inner());
                match timeout(COMMAND_TIME, tls_acceptor.accept(stream)).await? {
                    Ok(tls_stream) => {
                        info!("TLS handshake complete");
                        session.starttls = true;

                        // Forget what was said before the encryption, which
                        // anyone in between could have changed
                        session.helo_domain = None;
                        session.from.clear();
                        session.rcpts.clear();
                        return handle_tls_stream(TlsStream::Server(tls_stream), session).await;
                    }
                    Err(error) => {
                        error!(error = ?error, "TLS handshake failed");
                        return Ok(());
                    }
                }
            }
            _ => {
                session
                    .handle_command(
                        &mut reader,
                        &mut writer,
                        &mut line,
                        &command,
                        argument.as_deref(),
                    )
                    .await?;
            }
        }

        if session.is_over(&mut writer, &command).await {
            break;
        }
    }
    writer.shutdown().await.ok();
    Ok(())
}

async fn handle_tls_stream<A: AuthEngine + 'static>(
    stream: TlsStream<TcpStream>,
    session: &mut SMTPSession<A>,
) -> Result<(), Box<dyn Error>> {
    let (reader, writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut writer = BufWriter::new(writer);
    let mut line = String::with_capacity(4096);

    loop {
        if !reader.buffer().contains(&b'\n') {
            writer.flush().await?;
        }
        let (command, argument) = session.read_command(&mut reader, &mut line).await;
        if line.is_empty() {
            break;
        }

        debug!("<< [TLS] {}", line.trim());

        session
            .handle_command(
                &mut reader,
                &mut writer,
                &mut line,
                &command,
                argument.as_deref(),
            )
            .await?;

        if session.is_over(&mut writer, &command).await {
            break;
        }
    }
    writer.shutdown().await.ok();
    Ok(())
}

/// Reads a line of the client, with its line ending.
///
/// The line is left empty when there is none, which ends the session: when the
/// client is gone, says nothing for too long, or sends a line that is too long
/// or isn't text.
async fn read_line<R: AsyncRead + AsyncBufRead + Unpin>(reader: &mut R, line: &mut String) {
    line.clear();
    let mut limited = reader.take(LINE_LENGTH);
    let read = timeout(COMMAND_TIME, limited.read_line(line)).await;
    if !matches!(read, Ok(Ok(_))) || !line.ends_with('\n') {
        line.clear();
    }
}

/// Splits the argument of a `MAIL` or `RCPT` command, such as
/// `FROM:<user@example.com> SIZE=1000`, into its address and the parameters
/// after it, or nothing when it is not written that way.
fn parse_path<'a>(value: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    // SMTP is case-insensitive, check prefix without allocation
    let start = value.get(..prefix.len())?;
    if !start.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = value[prefix.len()..].trim();
    let (address, parameters) = match rest.strip_prefix('<') {
        Some(rest) => {
            let end = find_unquoted(rest, |char| char == '>')?;
            (&rest[..end], &rest[end + 1..])
        }
        None => rest.split_at(find_unquoted(rest, |char| char == ' ').unwrap_or(rest.len())),
    };
    let valid = !address.chars().any(char::is_control)
        && find_unquoted(address, char::is_whitespace).is_none();
    valid.then_some((address, parameters.trim()))
}

/// Finds the first character that matches outside of the quotes that the name
/// in an address may have, as in `"first last"@example.com`.
fn find_unquoted(value: &str, matches: impl Fn(char) -> bool) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (index, char) in value.char_indices() {
        match char {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if !quoted && matches(char) => return Some(index),
            _ => {}
        }
    }
    None
}

/// Reads the address of the client from the line that a proxy sends first, in
/// version 1 of the PROXY protocol, such as
/// `PROXY TCP4 203.0.113.9 10.0.0.1 51000 25`.
///
/// Returns nothing for any other line, and no address when the proxy says
/// that it doesn't know the client.
fn parse_proxy(line: &str) -> Option<Option<IpAddr>> {
    let mut parts = line.trim_end().strip_prefix("PROXY ")?.split(' ');
    match parts.next()? {
        "UNKNOWN" => Some(None),
        "TCP4" | "TCP6" => {
            let address: IpAddr = parts.next()?.parse().ok()?;
            Some(Some(address.to_canonical()))
        }
        _ => None,
    }
}

/// Loads the credentials from the file and return a MemoryAuthEngine.
///
/// The file should be formatted as follows:
/// ```text
/// username:password
/// username2:password2
/// ```
///
/// Without the file the server starts with no users.
fn load_credentials(path: &str) -> std::io::Result<MemoryAuthEngine> {
    MemoryAuthEngine::from_file_if_any(path)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use mailsis_utils::{
        load_tls_client_config, EmailMessage, HandlerFuture, MatchType, MessageHandler,
        MessageTransformer, RejectHandler, RoutingRule, TransformFuture,
    };
    use tokio::io::duplex;
    use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};

    use super::*;

    /// Handler that keeps the messages it is given, and fails for the
    /// recipients of `full.example.com`.
    #[derive(Default)]
    struct MemoryHandler {
        messages: Mutex<Vec<EmailMessage>>,
    }

    impl MessageHandler for MemoryHandler {
        fn handle<'a>(&'a self, message: &'a EmailMessage) -> HandlerFuture<'a> {
            Box::pin(async move {
                if message.to.ends_with("@full.example.com") {
                    return Err(HandlerError::Storage("No space left".to_string()));
                }
                self.messages.lock().unwrap().push(message.clone());
                Ok(())
            })
        }

        fn name(&self) -> &str {
            "memory"
        }
    }

    /// Transformer that refuses every message.
    struct RefuseTransformer;

    impl MessageTransformer for RefuseTransformer {
        fn transform<'a>(&'a self, message: &'a mut EmailMessage) -> TransformFuture<'a> {
            Box::pin(async move {
                message.refused = Some(HandlerError::Rejected("Not wanted".to_string()));
            })
        }

        fn name(&self) -> &str {
            "refuse"
        }
    }

    fn test_router() -> Arc<MessageRouter> {
        test_router_handler().0
    }

    /// Builds a router with the handler that takes its messages, and one
    /// more that refuses what is sent to `strict.example.com`.
    fn test_router_handler() -> (Arc<MessageRouter>, Arc<MemoryHandler>) {
        let handler = Arc::new(MemoryHandler::default());
        let rules = vec![RoutingRule {
            match_type: MatchType::Domain,
            pattern: "strict.example.com".to_string(),
            handler: handler.clone(),
            transformers: vec![Box::new(RefuseTransformer)],
            auth_required: None,
            users_only: None,
        }];
        let router = MessageRouter::new(rules, handler.clone(), vec![]);
        (Arc::new(router), handler)
    }

    /// Runs a session over a local connection, sending `input` to it, and
    /// returns everything it answered until it closed the connection.
    async fn run_session(session: SMTPSession<MemoryAuthEngine>, input: &str) -> String {
        let mut client = start_session(session).await;
        client.write_all(input.as_bytes()).await.unwrap();
        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        output
    }

    /// Starts a session over a local connection, returning its other end.
    async fn start_session(session: SMTPSession<MemoryAuthEngine>) -> TcpStream {
        let certs = get_crate_root().unwrap().join("certs");
        let config = load_tls_server_config(
            certs.join("server.cert.pem").to_str().unwrap(),
            certs.join("server.key.pem").to_str().unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = handle_smtp_session(stream, TlsAcceptor::from(Arc::new(config)), session).await;
        });
        TcpStream::connect(address).await.unwrap()
    }

    /// Hands `input` to a session as the content of a message for `rcpts`,
    /// returning the last reply.
    async fn send_data(
        session: &mut SMTPSession<MemoryAuthEngine>,
        rcpts: &[&str],
        input: &[u8],
    ) -> String {
        session.from = "sender@example.com".to_string();
        session.rcpts = rcpts.iter().map(|rcpt| rcpt.to_string()).collect();
        let mut output = Vec::new();
        let mut reader = BufReader::new(input);
        session.handle_data(&mut reader, &mut output).await.unwrap();
        let output = String::from_utf8(output).unwrap();
        output.lines().last().unwrap().to_string()
    }

    #[test]
    fn test_sessions_open() {
        let sessions = Arc::new(Sessions::default());
        let address = |value: &str| value.parse::<IpAddr>().unwrap();
        let mut open = Vec::new();
        for index in 0..CLIENT_SESSIONS {
            // Every address of a network of IPv6 is the same client
            open.push(sessions.open(address("10.0.0.1")).unwrap());
            open.push(
                sessions
                    .open(address(&format!("2001:db8::{index:x}")))
                    .unwrap(),
            );
        }
        assert!(sessions.open(address("10.0.0.1")).is_none());
        assert!(sessions.open(address("2001:db8::ffff:1")).is_none());
        assert!(sessions.open(address("10.0.0.2")).is_some());
        assert!(sessions.open(address("2001:db8:0:1::1")).is_some());

        // A session that ends makes room, and nothing is kept of the last one
        open.truncate(1);
        assert!(sessions.open(address("10.0.0.1")).is_some());
        open.clear();
        assert!(sessions.open.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_handle_ehlo_helo_writes_greeting() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session.handle_ehlo_helo(&mut server).await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(
            output,
            "250-localhost greets you\r\n250-SIZE 36700160\r\n250-8BITMIME\r\n250-PIPELINING\r\n250 STARTTLS\r\n"
        );
    }

    #[tokio::test]
    async fn test_handle_ehlo_helo_encrypted() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.hostname = "mx.example.com".to_string();
        session.max_size = 1000;
        session.starttls = true;

        // Offer to sign in only once the session is encrypted
        let mut output = Vec::new();
        session.handle_ehlo_helo(&mut output).await.unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "250-mx.example.com greets you\r\n250-SIZE 1000\r\n250-8BITMIME\r\n250-PIPELINING\r\n250 AUTH LOGIN\r\n"
        );
    }

    #[tokio::test]
    async fn test_handle_auth_login_success() {
        let mut map = HashMap::new();
        map.insert("user".to_string(), "pass".to_string());
        let auth_engine = Arc::new(MemoryAuthEngine::from_map(map));
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let encoded_user = STANDARD.encode("user");
        let encoded_pass = STANDARD.encode("pass");
        let input = format!("{encoded_user}\r\n{encoded_pass}\r\n");

        let (client, server) = duplex(1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let write_task = tokio::spawn(async move {
            client_write.write_all(input.as_bytes()).await.unwrap();
            drop(client_write);
        });

        let mut line = String::new();
        session
            .handle_auth_login(&mut reader, &mut server_write, &mut line)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);
        write_task.await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(session.authenticated);
        assert_eq!(session.user.as_deref(), Some("user"));
        assert_eq!(
            output,
            "334 VXNlcm5hbWU6\r\n334 UGFzc3dvcmQ6\r\n235 Authentication successful\r\n"
        );
    }

    #[tokio::test]
    async fn test_handle_mail_and_rcpt_adds_addresses() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session
            .handle_mail(&mut server, "FROM:<sender@example.com>")
            .await
            .unwrap();
        session
            .handle_rcpt(&mut server, "TO:<recipient@example.com>")
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();

        assert_eq!(session.from, "sender@example.com");
        assert!(session.rcpts.contains("recipient@example.com"));
        assert_eq!(output, "250 OK\r\n250 OK\r\n");
    }

    #[tokio::test]
    async fn test_handle_auth_login_failure() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let encoded_user = STANDARD.encode("user");
        let encoded_pass = STANDARD.encode("wrong");
        let input = format!("{encoded_user}\r\n{encoded_pass}\r\n");

        let (client, server) = duplex(1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let write_task = tokio::spawn(async move {
            client_write.write_all(input.as_bytes()).await.unwrap();
            drop(client_write);
        });

        let mut line = String::new();
        session
            .handle_auth_login(&mut reader, &mut server_write, &mut line)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);
        write_task.await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(!session.authenticated);
        assert!(output.contains("535 Authentication failed"));
    }

    #[tokio::test]
    async fn test_handle_auth_with_username() {
        let mut map = HashMap::new();
        map.insert("admin".to_string(), "secret".to_string());
        let auth_engine = Arc::new(MemoryAuthEngine::from_map(map));
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let encoded_user = STANDARD.encode("admin");
        let encoded_pass = STANDARD.encode("secret");
        let input = format!("{encoded_pass}\r\n");

        let (client, server) = duplex(1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let write_task = tokio::spawn(async move {
            client_write.write_all(input.as_bytes()).await.unwrap();
            drop(client_write);
        });

        let mut line = String::new();
        session
            .handle_auth_with_username(
                &mut reader,
                &mut server_write,
                &mut line,
                &format!(" {encoded_user}"),
            )
            .await
            .unwrap();
        drop(server_write);
        drop(reader);
        write_task.await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(session.authenticated);
        assert!(output.contains("235 Authentication successful"));
    }

    #[tokio::test]
    async fn test_handle_auth_with_username_failure() {
        let mut map = HashMap::new();
        map.insert("admin".to_string(), "secret".to_string());
        let auth_engine = Arc::new(MemoryAuthEngine::from_map(map));
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let encoded_user = STANDARD.encode("admin");
        let encoded_pass = STANDARD.encode("wrong");
        let input = format!("{encoded_pass}\r\n");

        let (client, server) = duplex(1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let write_task = tokio::spawn(async move {
            client_write.write_all(input.as_bytes()).await.unwrap();
            drop(client_write);
        });

        let mut line = String::new();
        session
            .handle_auth_with_username(
                &mut reader,
                &mut server_write,
                &mut line,
                &format!(" {encoded_user}"),
            )
            .await
            .unwrap();
        drop(server_write);
        drop(reader);
        write_task.await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(!session.authenticated);
        assert!(output.contains("535 Authentication failed"));
    }

    #[tokio::test]
    async fn test_handle_auth_with_username_throttled() {
        let mut map = HashMap::new();
        map.insert("admin".to_string(), "secret".to_string());
        let auth_engine = Arc::new(MemoryAuthEngine::from_map(map));
        let throttle = Arc::new(Throttle::default());
        let attempt = |username: &'static str, password: &'static str, client: &'static str| {
            let mut session = SMTPSession::new(
                auth_engine.clone(),
                false,
                test_router(),
                Some(client.parse().unwrap()),
            );
            session.throttle = throttle.clone();
            async move {
                let input = format!("{}\r\n", STANDARD.encode(password));
                let mut reader = BufReader::new(input.as_bytes());
                let mut output = Vec::new();
                session
                    .handle_auth_with_username(
                        &mut reader,
                        &mut output,
                        &mut String::new(),
                        &STANDARD.encode(username),
                    )
                    .await
                    .unwrap();
                let output = String::from_utf8(output).unwrap();
                output.lines().last().unwrap()[..3].to_string()
            }
        };

        // Signing in forgets the failures, counted across the sessions
        assert_eq!(attempt("admin", "wrong", "10.0.0.1").await, "535");
        assert_eq!(attempt("admin", "secret", "10.0.0.1").await, "235");
        for _ in 0..ADDRESS_FAILURES {
            assert_eq!(attempt("ADMIN", "wrong", "10.0.0.1").await, "535");
        }
        assert_eq!(attempt("admin", "secret", "10.0.0.2").await, "454");

        // A client who tries many users is stopped too, and no other is
        let now = Utc::now().timestamp_millis();
        for _ in 0..CLIENT_FAILURES {
            throttle.fail("client:10.0.0.3", now);
        }
        assert_eq!(attempt("nobody", "wrong", "10.0.0.3").await, "454");
        assert_eq!(attempt("nobody", "wrong", "10.0.0.4").await, "535");
    }

    #[tokio::test]
    async fn test_handle_mail_parameters() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.max_size = 1000;

        for (value, from, reply) in [
            ("FROM:<a@b.c> SIZE=1000 BODY=8BITMIME", "a@b.c", "250"),
            ("from:<a@b.c> size=1 AUTH=<>", "a@b.c", "250"),
            ("FROM: <>", "", "250"),
            ("FROM:a@b.c", "a@b.c", "250"),
            ("FROM:<a@b.c> SIZE=1001", "kept", "552"),
            ("FROM:<a@b.c> SMTPUTF8", "kept", "555"),
        ] {
            session.from = "kept".to_string();
            let mut output = Vec::new();
            session.handle_mail(&mut output, value).await.unwrap();
            assert_eq!(session.from, from, "{value}");
            assert!(output.starts_with(reply.as_bytes()), "{value}");
        }
    }

    #[tokio::test]
    async fn test_handle_mail_auth_required() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, true, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session
            .handle_mail(&mut server, "FROM:<sender@example.com>")
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("530 Authentication required"));
    }

    #[tokio::test]
    async fn test_handle_mail_syntax_error() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session.handle_mail(&mut server, "INVALID").await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("501 Syntax error"));
    }

    #[tokio::test]
    async fn test_handle_rcpt_syntax_error() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session.handle_rcpt(&mut server, "INVALID").await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("501 Syntax error"));
    }

    #[tokio::test]
    async fn test_handle_rcpt_rejected_by_router() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let router = Arc::new(MessageRouter::new(
            vec![],
            Arc::new(RejectHandler::new(550, "Relay access denied".to_string())),
            vec![],
        ));
        let mut session = SMTPSession::new(auth_engine, false, router, None);

        let (mut client, mut server) = duplex(1024);
        session
            .handle_rcpt(&mut server, "TO:<rcpt@example.com>")
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("550 Relay access denied"));
        assert!(session.rcpts.is_empty());
    }

    #[tokio::test]
    async fn test_handle_rcpt_users_only() {
        let config = toml::from_str(
            r#"
            users_only = true

            [aliases]
            "postmaster" = "ana@example.com"
            "abuse@example.com" = "ana@example.com"
            "old@example.com" = "gone@example.com"

            [handlers.local]
            type = "file_storage"

            [[routing.rules]]
            domain = "lists.example.com"
            handler = "local"
            users_only = false
            "#,
        )
        .unwrap();
        let router = build_router(&config, std::path::Path::new("."))
            .await
            .unwrap()
            .with_users(["ana@example.com"].into_iter());
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, Arc::new(router), None);

        // Even a user who signed in can't send to other domains
        session.authenticated = true;
        for (rcpt, reply) in [
            ("Ana@Example.com", "250 OK\r\n"),
            ("postmaster", "250 OK\r\n"),
            ("Abuse@example.com", "250 OK\r\n"),
            ("anything@lists.example.com", "250 OK\r\n"),
            ("nobody@example.com", "550 No such user here\r\n"),
            ("old@example.com", "550 No such user here\r\n"),
            ("someone@example.org", "550 No such user here\r\n"),
        ] {
            let mut output = Vec::new();
            session
                .handle_rcpt(&mut output, &format!("TO:<{rcpt}>"))
                .await
                .unwrap();
            assert_eq!(String::from_utf8(output).unwrap(), reply, "{rcpt}");
        }

        // The aliases of a user are one recipient, as named by the user
        let mut rcpts: Vec<_> = session.rcpts.into_iter().collect();
        rcpts.sort();
        assert_eq!(rcpts, ["ana@example.com", "anything@lists.example.com"]);
    }

    #[tokio::test]
    async fn test_handle_rcpt_refused() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        for (value, reply) in [
            ("TO:<>", "501"),
            ("TO:<a@b.c> NOTIFY=NEVER", "555"),
            ("TO:<a@b.c\rX: y>", "501"),
        ] {
            let mut output = Vec::new();
            session.handle_rcpt(&mut output, value).await.unwrap();
            assert!(output.starts_with(reply.as_bytes()), "{value}");
        }
        assert!(session.rcpts.is_empty());

        session.rcpts = (0..RECIPIENTS)
            .map(|index| format!("{index}@b.c"))
            .collect();
        let mut output = Vec::new();
        session
            .handle_rcpt(&mut output, "TO:<one@more.c>")
            .await
            .unwrap();
        assert_eq!(output, b"452 Too many recipients\r\n");
        assert_eq!(session.rcpts.len(), RECIPIENTS);
    }

    #[tokio::test]
    async fn test_handle_data_no_recipients() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (client, server) = duplex(1024);
        let (mut client_read, _client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);

        session
            .handle_data(&mut reader, &mut server_write)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("554 No valid recipients"));
    }

    #[tokio::test]
    async fn test_handle_data_auth_required() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, true, test_router(), None);

        let (client, server) = duplex(1024);
        let (mut client_read, _client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);

        session
            .handle_data(&mut reader, &mut server_write)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("530 Authentication required"));
    }

    #[tokio::test]
    async fn test_handle_data_success() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let mut session = SMTPSession::new(auth_engine, false, router, None);
        session.from = "sender@example.com".to_string();
        session.rcpts.insert("rcpt@example.com".to_string());

        let body = "Subject: Hello\r\n\r\nBody text\r\n.\r\n";

        let (client, server) = duplex(4096);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);

        let write_task = tokio::spawn(async move {
            client_write.write_all(body.as_bytes()).await.unwrap();
            drop(client_write);
        });

        session
            .handle_data(&mut reader, &mut server_write)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);
        write_task.await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("354 End data"));
        assert!(output.contains("250 Message accepted"));

        let messages = handler.messages.lock().unwrap();
        assert_eq!(messages[0].to, "rcpt@example.com");
        assert_eq!(messages[0].from, "sender@example.com");
        assert_eq!(messages[0].body(), b"Body text\r\n");
        assert!(messages[0]
            .header("Received")
            .unwrap()
            .starts_with("from unknown ([unknown]) by localhost (Mailsis) with ESMTP;"));
    }

    #[tokio::test]
    async fn test_handle_data_client_ip() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let client_ip = Some("10.0.0.7".parse().unwrap());
        let mut session = SMTPSession::new(auth_engine, false, router, client_ip);

        // The address of a user who sends as themselves isn't checked, though
        // it is recorded, and the one of a user who sends as another is
        let input = b"Subject: Hi\r\n\r\nBody\r\n.\r\n";
        for (user, expected) in [
            (None, client_ip),
            (Some("other@example.com"), client_ip),
            (Some("sender@example.com"), None),
        ] {
            session.user = user.map(str::to_string);
            send_data(&mut session, &["rcpt@example.com"], input).await;
            let messages = handler.messages.lock().unwrap();
            assert_eq!(messages.last().unwrap().client_ip, expected);
        }
        let messages = handler.messages.lock().unwrap();
        assert!(messages[2]
            .header("Received")
            .unwrap()
            .contains("[10.0.0.7]"));
    }

    #[tokio::test]
    async fn test_handle_data_too_large() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let mut session = SMTPSession::new(auth_engine, false, router, None);

        // The limit itself is taken in, counted without the dots added
        session.max_size = 10;
        let reply = send_data(&mut session, &["a@b.c"], b"..345678\r\n\r\n.\r\n").await;
        assert_eq!(reply, "552 Message exceeds the maximum size");
        let reply = send_data(&mut session, &["a@b.c"], b"..2345678\r\n.\r\n").await;
        assert_eq!(reply, "250 Message accepted");
        assert_eq!(handler.messages.lock().unwrap().len(), 1);
        assert!(session.rcpts.is_empty());
    }

    #[tokio::test]
    async fn test_read_data() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        let long = [b"x".repeat(CHUNK_LENGTH as usize), b".\r\n".to_vec()].concat();
        let split = [b"x".repeat(CHUNK_LENGTH as usize - 1), b"\r\n".to_vec()].concat();
        for (input, content) in [
            // A message with nothing in it
            (&b".\r\n"[..], &b""[..]),
            // The dots added by the sender are taken off
            (b"..\r\n...a\r\nb.\r\n.\r\n", b".\r\n..a\r\nb.\r\n"),
            // Bytes that aren't UTF-8 are kept
            (b"caf\xe9 \x00\xff\r\n.\r\n", b"caf\xe9 \x00\xff\r\n"),
            // Only a dot between two CRLF ends the message
            (
                b"a\n.\nb\n.\r\nc\r\n.\n\r\n.\r\n",
                b"a\n.\nb\n.\r\nc\r\n\n\r\n",
            ),
            (b"a\r.\r\n.\r\n", b"a\r.\r\n"),
            // Lines longer than what is read at once are kept whole, with a
            // dot in the middle of one being no end
            (&[&long[..], b".\r\n"].concat(), &long),
            (&[&split[..], b".\r\n"].concat(), &split),
        ] {
            let mut reader = BufReader::new(input);
            let data = session.read_data(&mut reader).await.unwrap().unwrap();
            assert!(data == content, "{}", input.escape_ascii());
        }

        // What follows the end is left for the next command
        let mut reader = BufReader::new(&b"a\r\n.\r\nQUIT\r\n"[..]);
        session.read_data(&mut reader).await.unwrap();
        let mut line = String::new();
        read_line(&mut reader, &mut line).await;
        assert_eq!(line, "QUIT\r\n");
    }

    #[tokio::test]
    async fn test_read_data_too_costly() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.max_lines = 100;

        let long = "x".repeat(HEADERS_SIZE);
        for (input, fits) in [
            (format!("Subject: Hi\r\n\r\n{long}\r\n"), true),
            (format!("Subject: {long}\r\n\r\nBody\r\n"), false),
            ("\r\n".repeat(100), true),
            ("\r\n".repeat(101), false),
            // The parser takes a bare LF for the end of a line too
            ("\n".repeat(99) + "\r\n", true),
            ("\n".repeat(100) + "\r\n", false),
            (format!("Subject: Hi\n\n{long}\r\n"), true),
        ] {
            let input = format!("{input}.\r\n");
            let mut reader = BufReader::new(input.as_bytes());
            let data = session.read_data(&mut reader).await.unwrap();
            assert_eq!(data.is_some(), fits);
        }
    }

    #[tokio::test]
    async fn test_read_data_cut_short() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let mut session = SMTPSession::new(auth_engine, false, router, None);
        session.rcpts.insert("rcpt@example.com".to_string());

        // A message is never stored in part, not even up to the last line
        for input in [&b""[..], b"Subject: Hi\r\n\r\nHal", b"Hi\r\n.", b"Hi\r\n"] {
            let error = session
                .read_data(&mut BufReader::new(input))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
        let mut output = Vec::new();
        let mut reader = BufReader::new(&b"Subject: Hi\r\n"[..]);
        assert!(session.handle_data(&mut reader, &mut output).await.is_err());
        assert!(handler.messages.lock().unwrap().is_empty());
        assert!(!String::from_utf8(output).unwrap().contains("250"));
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_data_timeout() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, server) = duplex(1024);
        client.write_all(b"Subject: Hi\r\n").await.unwrap();
        let error = session
            .read_data(&mut BufReader::new(server))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn test_route() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let mut session = SMTPSession::new(auth_engine, false, router, None);

        // A message that couldn't be stored for someone is asked for again,
        // and one that is refused for someone is stored for nobody
        for (rcpts, reply, stored) in [
            (
                &["a@example.com", "b@example.com"][..],
                "250 Message accepted",
                2,
            ),
            (
                &["a@full.example.com"],
                "451 Message not stored, try again later",
                0,
            ),
            (
                &["a@example.com", "a@full.example.com"],
                "451 Message not stored, try again later",
                1,
            ),
            (&["a@strict.example.com"], "550 Not wanted", 0),
            (
                &["a@strict.example.com", "a@example.com"],
                "550 Not wanted",
                0,
            ),
        ] {
            let input = b"Subject: Hi\r\n\r\nBody\r\n.\r\n";
            assert_eq!(send_data(&mut session, rcpts, input).await, reply);
            assert_eq!(take(&mut *handler.messages.lock().unwrap()).len(), stored);
        }
    }

    #[tokio::test]
    async fn test_route_signed_in() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config = toml::from_str(
            r#"
            users_only = true

            [handlers.local]
            type = "file_storage"
            "#,
        )
        .unwrap();
        let router = build_router(&config, temp_dir.path())
            .await
            .unwrap()
            .with_users(["ana@example.com", "sender@example.com"].into_iter());
        let router = Arc::new(router);
        let raw = b"From: sender@example.com\r\n\r\nBody\r\n.\r\n";

        // Whoever signs in only sends as themselves, while the sender of
        // everyone else is checked by other means
        for (user, reply) in [
            (Some("sender@example.com"), "250 Message accepted"),
            (
                Some("ana@example.com"),
                "550 Not accepted from the address of somebody else",
            ),
            (None, "250 Message accepted"),
        ] {
            let auth_engine = Arc::new(MemoryAuthEngine::new());
            let mut session = SMTPSession::new(auth_engine, false, router.clone(), None);
            session.user = user.map(str::to_string);
            let answer = send_data(&mut session, &["ana@example.com"], raw).await;
            assert_eq!(answer, reply);
        }
        let folder = temp_dir.path().join("mailbox").join("ana_example_com");
        assert_eq!(std::fs::read_dir(folder).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn test_route_again() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let mut session = SMTPSession::new(auth_engine, false, router, None);

        // The copy already stored is replaced when the message comes again, as
        // it does after it couldn't be stored for the other recipient
        let input = b"Message-ID: <one@example.org>\r\n\r\nBody\r\n.\r\n";
        for _ in 0..2 {
            let rcpts = ["a@example.com", "a@full.example.com"];
            let reply = send_data(&mut session, &rcpts, input).await;
            assert!(reply.starts_with("451"));
        }
        let messages = handler.messages.lock().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].id, messages[1].id);
    }

    #[test]
    fn test_received_header() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(
            auth_engine,
            false,
            test_router(),
            Some("10.0.0.7".parse().unwrap()),
        );
        session.hostname = "mx.example.com".to_string();
        session.port = Some(2525);
        session.helo_domain = Some("client.example.org".to_string());
        assert!(session.received_header().starts_with(
            "from client.example.org ([10.0.0.7]) by mx.example.com (Mailsis port 2525) with ESMTP;"
        ));

        session.starttls = true;
        assert!(session.received_header().contains(" with ESMTPS; "));
        session.authenticated = true;
        assert!(session.received_header().contains(" with ESMTPSA; "));
        session.starttls = false;
        assert!(session.received_header().contains(" with ESMTPA; "));

        // A greeting that tries to break out of the header is cleaned
        session.helo_domain = Some("evil\r\nBcc: x@y (z); w".to_string());
        assert!(session
            .received_header()
            .starts_with("from evilBcc:x@yzw ([10.0.0.7])"));
    }

    #[tokio::test]
    async fn test_handle_rset() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.from = "sender@example.com".to_string();
        session.rcpts.insert("rcpt@example.com".to_string());

        let (mut client, mut server) = duplex(1024);
        session.handle_rset(&mut server).await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "250 OK\r\n");
        assert!(session.from.is_empty());
        assert!(session.rcpts.is_empty());
    }

    #[tokio::test]
    async fn test_handle_quit() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session.handle_quit(&mut server).await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "221 Bye\r\n");
    }

    #[tokio::test]
    async fn test_handle_unknown() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session.handle_unknown(&mut server).await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "502 Command not implemented\r\n");
    }

    #[tokio::test]
    async fn test_handle_command_dispatch_rset() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.from = "test@example.com".to_string();

        let (client, server) = duplex(1024);
        let (mut client_read, _client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let mut line = String::new();

        session
            .handle_command(&mut reader, &mut server_write, &mut line, "RSET", None)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "250 OK\r\n");
        assert!(session.from.is_empty());
    }

    #[tokio::test]
    async fn test_handle_command_dispatch_auth_initial() {
        let mut map = HashMap::new();
        map.insert("admin".to_string(), "secret".to_string());
        let auth_engine = Arc::new(MemoryAuthEngine::from_map(map));
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.starttls = true;

        let encoded_user = STANDARD.encode("admin");
        let encoded_pass = STANDARD.encode("secret");
        let input = format!("{encoded_pass}\r\n");

        let (client, server) = duplex(1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let write_task = tokio::spawn(async move {
            client_write.write_all(input.as_bytes()).await.unwrap();
            drop(client_write);
        });

        let mut line = String::new();
        let arg = format!("LOGIN {encoded_user}");
        session
            .handle_command(
                &mut reader,
                &mut server_write,
                &mut line,
                "AUTH",
                Some(&arg),
            )
            .await
            .unwrap();
        drop(server_write);
        drop(reader);
        write_task.await.unwrap();

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(session.authenticated);
        assert!(output.contains("235 Authentication successful"));
    }

    #[tokio::test]
    async fn test_handle_command_dispatch_auth_unencrypted() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        // The password is refused before it is sent
        for arg in [Some("LOGIN"), Some("LOGIN YWRtaW4="), None] {
            let mut reader = BufReader::new(&b""[..]);
            let mut output = Vec::new();
            session
                .handle_command(&mut reader, &mut output, &mut String::new(), "AUTH", arg)
                .await
                .unwrap();
            assert_eq!(output, b"530 Must issue a STARTTLS command first\r\n");
        }
    }

    #[tokio::test]
    async fn test_handle_command_dispatch_without_argument() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        for command in ["MAIL", "RCPT"] {
            let mut reader = BufReader::new(&b""[..]);
            let mut output = Vec::new();
            session
                .handle_command(&mut reader, &mut output, &mut String::new(), command, None)
                .await
                .unwrap();
            assert_eq!(output, b"501 Syntax error in parameters or arguments\r\n");
        }
    }

    #[tokio::test]
    async fn test_handle_command_dispatch_noop() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
        session.from = "test@example.com".to_string();

        let mut reader = BufReader::new(&b""[..]);
        let mut output = Vec::new();
        session
            .handle_command(&mut reader, &mut output, &mut String::new(), "NOOP", None)
            .await
            .unwrap();
        assert_eq!(output, b"250 OK\r\n");
        assert_eq!(session.from, "test@example.com");
    }

    #[tokio::test]
    async fn test_read_command_preserves_argument_whitespace() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let input = b"AUTH LOGIN YWRtaW4=\r\n";
        let mut reader = BufReader::new(&input[..]);
        let mut line = String::new();

        let (command, argument) = session.read_command(&mut reader, &mut line).await;
        assert_eq!(command, "AUTH");
        assert_eq!(argument.as_deref(), Some("LOGIN YWRtaW4="));
    }

    #[tokio::test]
    async fn test_read_command() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let mut session = SMTPSession::new(auth_engine, false, test_router(), None);

        let input = b"MAIL FROM:<sender@example.com>\r\n";
        let mut reader = BufReader::new(&input[..]);
        let mut line = String::new();

        let (command, argument) = session.read_command(&mut reader, &mut line).await;
        assert_eq!(command, "MAIL");
        assert_eq!(argument.as_deref(), Some("FROM:<sender@example.com>"));
    }

    #[tokio::test]
    async fn test_write_response_format() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        let (mut client, mut server) = duplex(1024);
        session.write_response(&mut server, 250, "OK").await;
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "250 OK\r\n");
    }

    #[tokio::test]
    async fn test_handle_smtp_session() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let mut session = SMTPSession::new(auth_engine, false, router, None);
        session.hostname = "mx.example.com".to_string();

        // The connection is closed after QUIT, without the client doing it
        let output = run_session(
            session,
            "EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n\
             Subject: Hi\r\n\r\nBody\r\n.\r\nQUIT\r\nNOOP\r\n",
        )
        .await;
        assert!(output.starts_with("220 mx.example.com ESMTP Mailsis\r\n250-mx.example.com "));
        assert!(output.ends_with("250 Message accepted\r\n221 Bye\r\n"));
        assert_eq!(handler.messages.lock().unwrap()[0].to, "d@e.f");
    }

    #[tokio::test]
    async fn test_handle_smtp_session_pipelined() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let (router, handler) = test_router_handler();
        let session = SMTPSession::new(auth_engine, false, router, None);

        // The commands sent together are answered in order, and the reply to
        // the last one is sent without waiting for another
        let mut client = start_session(session).await;
        let mut read = async |input: &str, end: &str| {
            client.write_all(input.as_bytes()).await.unwrap();
            let mut output = String::new();
            while !output.ends_with(end) {
                output.push(client.read_u8().await.unwrap() as char);
            }
            output
        };
        read("", "220 localhost ESMTP Mailsis\r\n").await;
        let replies = "250 OK\r\n250 OK\r\n354 End data with <CR><LF>.<CR><LF>\r\n";
        let output = read(
            "MAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n",
            "<CR><LF>\r\n",
        )
        .await;
        assert_eq!(output, replies);

        // Nor is a reply held back by the start of the next command
        let output = read("One\r\n.\r\nNO", "accepted\r\n").await;
        assert_eq!(output, "250 Message accepted\r\n");
        read(
            "OP\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n",
            "<CR><LF>\r\n",
        )
        .await;

        // A message and the commands of the next one can come together too
        let output = read(
            "One\r\n.\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n",
            "<CR><LF>\r\n",
        )
        .await;
        assert_eq!(output, format!("250 Message accepted\r\n{replies}"));
        read("Two\r\n.\r\nQUIT\r\n", "221 Bye\r\n").await;
        assert_eq!(handler.messages.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn test_handle_smtp_session_refusals() {
        let auth_engine = Arc::new(MemoryAuthEngine::new());
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        // The commands accepted in between don't let the others go on
        let input = "NOOP\r\nGUESS\r\n".repeat(REFUSALS + 5);
        let output = run_session(session, &input).await;
        assert_eq!(output.matches("502 ").count(), REFUSALS);
        assert_eq!(output.matches("250 ").count(), REFUSALS);
        assert!(output.ends_with("421 Too many errors, try again later\r\n"));
    }

    #[tokio::test]
    async fn test_handle_smtp_session_too_many() {
        let sessions = Arc::new(Sessions::default());
        let client = "10.0.0.7".parse().unwrap();
        let mut open: Vec<_> = (0..CLIENT_SESSIONS)
            .map(|_| sessions.open(client).unwrap())
            .collect();
        let attempt = || {
            let auth_engine = Arc::new(MemoryAuthEngine::new());
            let mut session = SMTPSession::new(auth_engine, false, test_router(), None);
            session.proxied = true;
            session.sessions = sessions.clone();
            run_session(session, "PROXY TCP4 10.0.0.7 10.0.0.1 51000 25\r\nQUIT\r\n")
        };

        // The client behind the proxy is the one counted
        let output = attempt().await;
        assert_eq!(output, "421 Too many connections, try again later\r\n");
        open.pop();
        let output = attempt().await;
        assert!(output.ends_with("221 Bye\r\n"));
    }

    #[tokio::test]
    async fn test_handle_smtp_session_proxied() {
        let input = |header: &str| {
            format!(
                "{header}EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n\
                 Subject: Hi\r\n\r\nBody\r\n.\r\nQUIT\r\n"
            )
        };
        let proxy = Some("10.0.0.1".parse().unwrap());
        for (proxied, header, client_ip) in [
            (
                true,
                "PROXY TCP4 203.0.113.9 10.0.0.1 51000 25\r\n",
                Some(Some("203.0.113.9".parse().unwrap())),
            ),
            (true, "PROXY UNKNOWN\r\n", Some(None)),
            // Without its header nothing is taken from a proxy
            (true, "", None),
            // The header of anyone else is one more unknown command
            (
                false,
                "PROXY TCP4 203.0.113.9 10.0.0.1 51000 25\r\n",
                Some(proxy),
            ),
        ] {
            let auth_engine = Arc::new(MemoryAuthEngine::new());
            let (router, handler) = test_router_handler();
            let mut session = SMTPSession::new(auth_engine, false, router, proxy);
            session.proxied = proxied;
            let output = run_session(session, &input(header)).await;
            let messages = handler.messages.lock().unwrap();
            let seen = messages.first().map(|message| message.client_ip);
            assert_eq!(seen, client_ip, "{header}");
            assert_eq!(output.is_empty(), client_ip.is_none());
        }
    }

    #[tokio::test]
    async fn test_handle_smtp_session_starttls() {
        let mut map = HashMap::new();
        map.insert("ana".to_string(), "secret".to_string());
        let auth_engine = Arc::new(MemoryAuthEngine::from_map(map));
        let session = SMTPSession::new(auth_engine, false, test_router(), None);

        // A command sent before the encryption is not run after it
        let mut client = start_session(session).await;
        client
            .write_all(
                b"EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nSTARTTLS\r\nRCPT TO:<g@h.i>\r\n",
            )
            .await
            .unwrap();
        let mut plain = Vec::new();
        while !plain.ends_with(b"220 Ready to start TLS\r\n") {
            plain.push(client.read_u8().await.unwrap());
        }

        let connector = TlsConnector::from(Arc::new(load_tls_client_config().unwrap()));
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = connector.connect(name, client).await.unwrap();
        let input = format!(
            "DATA\r\nSTARTTLS\r\nEHLO x\r\nAUTH LOGIN\r\n{}\r\n{}\r\nQUIT\r\n",
            STANDARD.encode("ana"),
            STANDARD.encode("secret")
        );
        client.write_all(input.as_bytes()).await.unwrap();
        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.starts_with("554 No valid recipients\r\n502 Command not implemented\r\n"));
        assert!(output.contains("250 AUTH LOGIN\r\n"));
        assert!(output.ends_with("235 Authentication successful\r\n221 Bye\r\n"));
    }

    #[tokio::test]
    async fn test_read_line() {
        let long = format!("{}\r\n", "x".repeat(LINE_LENGTH as usize));
        for (input, expected) in [
            (&b"NOOP\r\nQUIT\r\n"[..], "NOOP\r\n"),
            (b"", ""),
            (b"RCPT TO:<ana@exam", ""),
            (b"\xff\xfe\r\n", ""),
            (long.as_bytes(), ""),
        ] {
            let mut line = "before".to_string();
            read_line(&mut BufReader::new(input), &mut line).await;
            assert_eq!(line, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_line_timeout() {
        let (mut client, server) = duplex(1024);
        client.write_all(b"NO").await.unwrap();
        let mut line = String::new();
        read_line(&mut BufReader::new(server), &mut line).await;
        assert!(line.is_empty());
    }

    #[test]
    fn test_parse_path() {
        for (value, expected) in [
            ("FROM:<a@b.c>", Some(("a@b.c", ""))),
            (
                "from: <a@b.c>  SIZE=1 BODY=7BIT ",
                Some(("a@b.c", "SIZE=1 BODY=7BIT")),
            ),
            ("FROM:a@b.c SIZE=1", Some(("a@b.c", "SIZE=1"))),
            ("FROM:<>", Some(("", ""))),
            ("FROM:<a@b.c", None),
            ("FROM:<a b@c>", None),
            ("FROM:<a@b.c\rBcc: d@e.f>", None),
            ("TO:<a@b.c>", None),
            ("FRO", None),
            // The name in an address can be anything within quotes
            (
                r#"FROM:<"a > b"@c.d> SIZE=1"#,
                Some((r#""a > b"@c.d"#, "SIZE=1")),
            ),
            (
                r#"FROM:"a \" b"@c.d SIZE=1"#,
                Some((r#""a \" b"@c.d"#, "SIZE=1")),
            ),
            (r#"FROM:<"a b@c.d>"#, None),
            ("FROM:<\"a\tb\"@c.d>", None),
            // The prefix can end in the middle of a character
            ("FROMé", None),
        ] {
            assert_eq!(parse_path(value, "FROM:"), expected, "{value}");
        }
    }

    #[test]
    fn test_parse_proxy() {
        let address = |value: &str| Some(Some(value.parse().unwrap()));
        assert_eq!(
            parse_proxy("PROXY TCP4 203.0.113.9 10.0.0.1 51000 25\r\n"),
            address("203.0.113.9")
        );
        assert_eq!(
            parse_proxy("PROXY TCP6 2001:db8::9 ::1 51000 25\r\n"),
            address("2001:db8::9")
        );
        assert_eq!(
            parse_proxy("PROXY TCP6 ::ffff:203.0.113.9 ::1 51000 25\r\n"),
            address("203.0.113.9")
        );
        assert_eq!(parse_proxy("PROXY UNKNOWN\r\n"), Some(None));
        for line in [
            "PROXY\r\n",
            "PROXY TCP4\r\n",
            "PROXY TCP4 example.com 10.0.0.1 51000 25\r\n",
            "PROXY UDP4 203.0.113.9 10.0.0.1 51000 25\r\n",
            "EHLO example.com\r\n",
        ] {
            assert_eq!(parse_proxy(line), None, "{line}");
        }
    }

    #[test]
    fn test_load_credentials_not_found() {
        let engine = load_credentials("/nonexistent/path.txt").unwrap();
        assert!(engine.is_empty());
    }
}
