//! Sending the emails written in the web interface.
//!
//! An email is built when it is sent and then held for a few seconds, so
//! that Undo really undoes: until the hold ends nothing has left the server.
//! Then it is signed with DKIM, a copy is kept in Sent, the recipients that
//! are Mailsis users get theirs through the routing, as an email received
//! over SMTP would, and the others are queued for delivery to their servers.
//!
//! Only signed-in users send, and only through here, so Mailsis never
//! becomes an open relay.

use std::{error::Error, path::Path, time::Duration};

use axum::{
    extract::{Path as UrlPath, State},
    Json,
};
use chrono::Utc;
use mail_auth::{
    common::{
        crypto::{RsaKey, Sha256},
        headers::HeaderWriter,
    },
    dkim::{DkimSigner, Done},
};
use mail_builder::{headers::address::Address, MessageBuilder};
use mail_parser::MimeHeaders;
use mailsis_utils::{DkimConfig, EmailMessage, Folder, MessageRouter, StorageEngine};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::{sync::Notify, time::sleep};
use tokio_rustls::rustls::pki_types::{pem::PemObject, PrivateKeyDer};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{
    app::{ApiError, SharedState},
    auth::{profile_name, Session},
    compose::{find_upload, read_upload, remove_upload},
    delivery::{record, DeliveryState, Outcome},
    view::{content_type, parse},
};

/// Most recipients of an email, in To, Cc and Bcc together.
const RECIPIENTS: usize = 100;

/// Most bytes of the text of an email.
const BODY_LENGTH: usize = 1024 * 1024;

/// Folder of the mailbox where held emails wait.
const OUTBOX: &str = ".outbox";

/// Time between two looks at the emails whose hold ended.
const TICK: Duration = Duration::from_millis(500);

/// Headers signed with DKIM, those a reader sees and trusts.
const SIGNED: &[&str] = &[
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
];

/// A key that signs the emails of a domain with DKIM.
pub struct Signer {
    pub domain: String,
    signer: DkimSigner<RsaKey<Sha256>, Done>,
}

impl Signer {
    /// Loads the key of a DKIM configuration, an RSA key in PEM, PKCS #1 or #8.
    pub fn load(config: &DkimConfig, root: &Path) -> Result<Self, Box<dyn Error>> {
        let key = PrivateKeyDer::from_pem_file(root.join(&config.key))?;
        let domain = config.domain.to_lowercase();
        let signer = DkimSigner::from_key(RsaKey::<Sha256>::from_key_der(key)?)
            .domain(domain.clone())
            .selector(config.selector.clone())
            .headers(SIGNED.iter().copied());
        Ok(Self { domain, signer })
    }

    /// Signs an email sent from `address`, when the address is of the
    /// domain of the key, prepending its `DKIM-Signature` header.
    pub fn sign(&self, address: &str, raw: &str) -> Option<String> {
        let domain = address.rsplit('@').next()?.to_lowercase();
        if domain != self.domain && !domain.ends_with(&format!(".{}", self.domain)) {
            return None;
        }
        match self.signer.sign(raw.as_bytes()) {
            Ok(signature) => Some(format!("{}{raw}", signature.to_header())),
            Err(failure) => {
                warn!(error = %failure, "Failed to sign email with DKIM");
                None
            }
        }
    }
}

/// What sending needs: the routing of the SMTP server, its name, the
/// domains of its users, the hold, the key that signs and the way to wake
/// the workers.
pub struct Sending {
    pub router: MessageRouter,
    pub hostname: String,
    pub local_domains: Vec<String>,
    /// How long an email is held, in milliseconds.
    pub hold: i64,
    pub signer: Option<Signer>,
    pub wake: Notify,
}

impl Sending {
    /// Tells whether an address is of a Mailsis user, delivered through the routing.
    pub fn is_local(&self, address: &str) -> bool {
        address.rsplit_once('@').is_some_and(|(_, domain)| {
            self.local_domains
                .iter()
                .any(|local| local.eq_ignore_ascii_case(domain))
        })
    }
}

/// Splits a recipient as written, `Name <address>` or the address alone,
/// into its name and address, refusing anything that isn't one address.
pub fn parse_recipient(value: &str) -> Option<(String, String)> {
    let value = value.trim();
    let (name, address) = match (value.rfind('<'), value.ends_with('>')) {
        (Some(start), true) => (
            value[..start].trim().trim_matches('"').trim(),
            value[start + 1..value.len() - 1].trim(),
        ),
        _ => ("", value),
    };
    let (local, domain) = address.split_once('@')?;
    let valid = !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && address.len() <= 254
        && address
            .chars()
            .all(|char| char.is_ascii_graphic() && !"<>()[],;:\"\\".contains(char));
    if !valid || name.chars().any(char::is_control) {
        return None;
    }
    Some((name.to_string(), address.to_lowercase()))
}

/// An email written in the interface, as the browser sends it.
#[derive(Debug, Deserialize)]
pub struct Outgoing {
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
    /// The email answered, which the new one continues the conversation of.
    pub reply_to: Option<String>,
    /// The email forwarded, whose files go with the new one.
    pub forward: Option<String>,
    /// Files uploaded for this email.
    #[serde(default)]
    pub uploads: Vec<String>,
}

/// Turns a list of recipients into the addresses of a header.
fn addresses(people: &[(String, String)]) -> Address<'static> {
    Address::new_list(
        people
            .iter()
            .map(|(name, address)| {
                Address::new_address((!name.is_empty()).then(|| name.clone()), address.clone())
            })
            .collect(),
    )
}

/// Sends an email: builds it and holds it for a few seconds, telling when
/// it leaves, so that it can be undone until then.
pub async fn send(
    State(state): State<SharedState>,
    session: Session,
    Json(outgoing): Json<Outgoing>,
) -> Result<Json<Value>, ApiError> {
    let parse_all = |list: &[String]| {
        list.iter()
            .filter(|value| !value.trim().is_empty())
            .map(|value| parse_recipient(value).ok_or(ApiError::BadRequest("address")))
            .collect::<Result<Vec<_>, _>>()
    };
    let to = parse_all(&outgoing.to)?;
    let cc = parse_all(&outgoing.cc)?;
    let bcc = parse_all(&outgoing.bcc)?;
    let count = to.len() + cc.len() + bcc.len();
    if count == 0 || count > RECIPIENTS {
        return Err(ApiError::BadRequest("address"));
    }
    if outgoing.body.len() > BODY_LENGTH || outgoing.subject.len() > 998 {
        return Err(ApiError::BadRequest("size"));
    }

    let account = session.address.clone();
    let name = profile_name(&state, &account).await?;
    let id = Uuid::new_v4().to_string();
    let domain = account.rsplit('@').next().unwrap_or("localhost");
    let mut builder = MessageBuilder::new()
        .from((name, account.clone()))
        .subject(outgoing.subject.trim().to_string())
        .date(Utc::now().timestamp())
        .message_id(format!("{id}@{domain}"))
        .text_body(outgoing.body.replace("\r\n", "\n"));
    if !to.is_empty() {
        builder = builder.to(addresses(&to));
    }
    if !cc.is_empty() {
        builder = builder.cc(addresses(&cc));
    }

    // A reply continues the conversation of the email it answers
    if let Some(answered) = &outgoing.reply_to {
        let entry = state
            .mailbox
            .entry(&account, answered)
            .await?
            .ok_or(ApiError::BadRequest("reply_to"))?;
        if !entry.message_id.is_empty() {
            let raw = state.mailbox.raw(&account, answered).await?;
            let message = parse(&raw);
            let mut references: Vec<String> = message
                .references()
                .as_text_list()
                .map(|list| list.iter().map(|id| id.to_string()).collect())
                .or_else(|| {
                    message
                        .references()
                        .as_text()
                        .map(|id| vec![id.to_string()])
                })
                .unwrap_or_default();
            references.push(entry.message_id.clone());
            builder = builder
                .in_reply_to(entry.message_id.clone())
                .references(references);
        }
    }

    // A forward carries the files of the email it forwards
    if let Some(forwarded) = &outgoing.forward {
        let raw = state.mailbox.raw(&account, forwarded).await?;
        let message = parse(&raw);
        for part in message.attachments() {
            let name = part
                .attachment_name()
                .map(str::to_string)
                .unwrap_or_else(|| "file".to_string());
            builder = builder.attachment(content_type(part), name, part.contents().to_vec());
        }
    }

    let mut uploads = Vec::with_capacity(outgoing.uploads.len());
    for upload in &outgoing.uploads {
        let upload = find_upload(&state, &account, upload)
            .await?
            .ok_or(ApiError::BadRequest("upload"))?;
        let bytes = read_upload(&state, &upload.id).await?;
        builder = builder.attachment(upload.content_type.clone(), upload.name.clone(), bytes);
        uploads.push(upload.id);
    }

    let raw = builder
        .write_to_string()
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    let path = state.root.join(OUTBOX).join(format!("{id}.eml"));
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|error| ApiError::Internal(error.to_string()))?;
    }
    tokio::fs::write(&path, &raw)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;

    let recipients: Vec<&String> = to
        .iter()
        .chain(&cc)
        .chain(&bcc)
        .map(|(_, address)| address)
        .collect();
    let now = Utc::now().timestamp_millis();
    let send_at = now + state.sending.hold;
    let database = state.mailbox.database();
    sqlx::query(&database.sql(
        "INSERT INTO outbox (id, account, recipients, send_at, state, created) \
         VALUES (?, ?, ?, ?, ?, ?)",
    ))
    .bind(&id)
    .bind(&account)
    .bind(serde_json::to_string(&recipients).unwrap_or_default())
    .bind(send_at)
    .bind("held")
    .bind(now)
    .execute(database.pool())
    .await?;

    // The files are in the email now, and wait no more
    for upload in uploads {
        remove_upload(&state, &upload).await?;
    }
    info!(account = %account, id = %id, recipients = recipients.len(), "Email held");
    Ok(Json(json!({ "id": id, "send_at": send_at })))
}

/// Undoes an email that is still held, so that nothing of it ever leaves.
pub async fn undo(
    State(state): State<SharedState>,
    session: Session,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<Value>, ApiError> {
    let database = state.mailbox.database();
    let changed = sqlx::query(
        &database.sql("UPDATE outbox SET state = ? WHERE id = ? AND account = ? AND state = ?"),
    )
    .bind("undone")
    .bind(&id)
    .bind(&session.address)
    .bind("held")
    .execute(database.pool())
    .await?
    .rows_affected();
    if changed == 0 {
        return Err(ApiError::BadRequest("sent"));
    }
    let _ = tokio::fs::remove_file(state.root.join(OUTBOX).join(format!("{id}.eml"))).await;
    info!(account = %session.address, id = %id, "Email undone");
    Ok(Json(json!({})))
}

/// Releases the emails whose hold ended, until the server stops. An email
/// left half released when the server stopped is released again.
pub fn spawn_outbox(state: SharedState) {
    tokio::spawn(async move {
        let database = state.mailbox.database();
        if let Err(failure) =
            sqlx::query(&database.sql("UPDATE outbox SET state = ? WHERE state = ?"))
                .bind("held")
                .bind("releasing")
                .execute(database.pool())
                .await
        {
            error!(error = %failure, "Failed to read the outbox");
        }
        loop {
            if let Err(failure) = release_due(&state).await {
                error!(error = ?failure, "Failed to release held emails");
            }
            tokio::select! {
                _ = state.sending.wake.notified() => {}
                _ = sleep(TICK) => {}
            }
        }
    });
}

/// Releases the held emails whose time came, each once.
pub async fn release_due(state: &SharedState) -> Result<usize, ApiError> {
    let database = state.mailbox.database();
    let rows = sqlx::query(&database.sql(
        "SELECT id, account, recipients FROM outbox WHERE state = ? AND send_at <= ? \
         ORDER BY send_at LIMIT 20",
    ))
    .bind("held")
    .bind(Utc::now().timestamp_millis())
    .fetch_all(database.pool())
    .await?;
    let mut released = 0;
    for row in rows {
        let id: String = row.try_get("id")?;
        let claimed =
            sqlx::query(&database.sql("UPDATE outbox SET state = ? WHERE id = ? AND state = ?"))
                .bind("releasing")
                .bind(&id)
                .bind("held")
                .execute(database.pool())
                .await?
                .rows_affected();
        if claimed == 0 {
            continue;
        }
        let account: String = row.try_get("account")?;
        let recipients: Vec<String> =
            serde_json::from_str(&row.try_get::<String, _>("recipients")?).unwrap_or_default();
        release(state, &id, &account, &recipients).await?;
        released += 1;
    }
    Ok(released)
}

/// Releases a held email: signs it, keeps it in Sent, gives it to the
/// recipients that are Mailsis users and queues it for the others.
async fn release(
    state: &SharedState,
    id: &str,
    account: &str,
    recipients: &[String],
) -> Result<(), ApiError> {
    let path = state.root.join(OUTBOX).join(format!("{id}.eml"));
    let raw = tokio::fs::read_to_string(&path)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    let raw = match &state.sending.signer {
        Some(signer) => signer.sign(account, &raw).unwrap_or(raw),
        None => raw,
    };

    // The copy in Sent is indexed first, so that the watcher doesn't take it for new mail
    state
        .mailbox
        .index_raw(account, id, &raw, Folder::Sent, true)
        .await?;
    let copy = EmailMessage::with_id(
        id.to_string(),
        account.to_string(),
        account.to_string(),
        String::new(),
        raw.clone(),
    );
    state
        .mailbox
        .storage()
        .store(&copy)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;

    for recipient in recipients {
        if state.sending.is_local(recipient) {
            let mut message = EmailMessage::from_raw(account, recipient, &raw);
            message.received = Some(format!(
                "from web by {} (Mailsis web) with {}; {}",
                state.sending.hostname,
                if state.secure { "HTTPS" } else { "HTTP" },
                Utc::now().to_rfc2822()
            ));
            let routed = state.sending.router.route(&mut message).await;
            let reason = routed
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_default();
            let outcome = Outcome {
                state: if routed.is_ok() {
                    DeliveryState::Delivered
                } else {
                    DeliveryState::Failed
                },
                reason: &reason,
                host: "Mailsis",
                encrypted: true,
            };
            record(state, account, id, recipient, outcome).await?;
        } else {
            let outcome = Outcome {
                state: DeliveryState::Sending,
                reason: "",
                host: "",
                encrypted: false,
            };
            record(state, account, id, recipient, outcome).await?;
        }
    }

    let database = state.mailbox.database();
    sqlx::query(&database.sql("UPDATE outbox SET state = ? WHERE id = ?"))
        .bind("sent")
        .bind(id)
        .execute(database.pool())
        .await?;
    let _ = tokio::fs::remove_file(&path).await;
    state.events.changed(account);
    state.sending.wake.notify_waiters();
    info!(account = %account, id = %id, "Email released");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{borrow::Borrow, hash::Hash, sync::Arc, time::Instant};

    use axum::http::{Method, StatusCode};
    use mail_auth::{
        common::{cache::NoCache, parse::TxtRecordParser, verify::DomainKey},
        AuthenticatedMessage, DkimResult, MessageAuthenticator, Parameters, ResolverCache, Txt,
    };
    use mailsis_utils::Folder;
    use serde_json::json;

    use super::*;
    use crate::{
        app::tests::TestApp,
        auth::CSRF_HEADER,
        delivery::{deliveries_of, DeliveryState},
    };

    /// The public key of `certs/server.key.pem`, which signs in these tests.
    const PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxXTgLS5sxqj2FRwNYrSgMxZAfA04FwTVe1ykFwey3jt9CWamyJkDQaZv0t6rcfqy8db34VVaJ5uFHTMUYd9Z52dMArTXre1BOznDMCi+kt7DHZUpFN0s+UunJTc/tf11s7AQ//tn8brjaAAPyYC9SmsDgy71Iw8OaqEqYp0EsSmnqavpSCVRclv4SOOKT1v7ZTaj87dasGVNeosLwplzLNkpn80s03ChfIl7bN8MzbWycDpr6kT3FRcrQwmkeSg1bl+6HU8lgVdvFTMizjf4GfexNbTMr+FScv88D+C8SlAYEPjnhfsiZBtUSYgDm0NoPHb2zitIIxYVYrox2CbUQQIDAQAB";

    /// Answers every DKIM key lookup with the public key of the tests.
    struct KeyCache;

    impl ResolverCache<String, Txt> for KeyCache {
        fn get<Q>(&self, _name: &Q) -> Option<Txt>
        where
            String: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            let record = format!("v=DKIM1; k=rsa; p={PUBLIC_KEY}");
            Some(Txt::from(DomainKey::parse(record.as_bytes()).unwrap()))
        }

        fn remove<Q>(&self, _name: &Q) -> Option<Txt>
        where
            String: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _key: String, _value: Txt, _valid_until: Instant) {}
    }

    fn signer() -> Signer {
        Signer::load(
            &DkimConfig {
                domain: "Example.com".to_string(),
                selector: "mail".to_string(),
                key: "server.key.pem".to_string(),
            },
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../certs")),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_signer() {
        let signer = signer();
        assert_eq!(signer.domain, "example.com");
        let raw = "From: Nora <nora@example.com>\r\nTo: tomas@northpier.example\r\nSubject: Hi\r\nDate: Mon, 21 Dec 2026 10:00:00 +0000\r\n\r\nHello\r\n";
        let signed = signer.sign("nora@example.com", raw).unwrap();
        assert!(signed.starts_with("DKIM-Signature: v=1; a=rsa-sha256; s=mail; d=example.com;"));
        assert!(signed.ends_with(raw));

        // The signature holds, checked against the public key
        let message = AuthenticatedMessage::parse(signed.as_bytes()).unwrap();
        let authenticator = MessageAuthenticator::new_cloudflare().unwrap();
        let outputs = authenticator
            .verify_dkim(
                Parameters::<_, NoCache<String, Txt>, _, _, _, _>::new(&message)
                    .with_txt_cache(&KeyCache),
            )
            .await;
        assert_eq!(outputs[0].result(), &DkimResult::Pass);

        // A subdomain is signed too, another domain is not
        assert!(signer.sign("alerts@mail.example.com", raw).is_some());
        assert!(signer.sign("nora@other.example", raw).is_none());
        assert!(signer.sign("nobody", raw).is_none());
    }

    #[test]
    fn test_signer_load_missing() {
        let config = DkimConfig {
            domain: "example.com".to_string(),
            selector: "mail".to_string(),
            key: "missing.pem".to_string(),
        };
        assert!(Signer::load(&config, Path::new("/nonexistent")).is_err());
    }

    #[tokio::test]
    async fn test_sending_is_local() {
        let app = TestApp::new().await;
        assert!(app.state.sending.is_local("ravi@example.com"));
        assert!(app.state.sending.is_local("ravi@EXAMPLE.com"));
        assert!(!app.state.sending.is_local("tomas@northpier.example"));
        assert!(!app.state.sending.is_local("ravi@sub.example.com"));
        assert!(!app.state.sending.is_local("nobody"));
    }

    #[test]
    fn test_parse_recipient() {
        assert_eq!(
            parse_recipient("Tomás Reis <Tomas@NorthPier.example>"),
            Some((
                "Tomás Reis".to_string(),
                "tomas@northpier.example".to_string()
            ))
        );
        assert_eq!(
            parse_recipient("\"Reis, Tomás\" <tomas@northpier.example>"),
            Some((
                "Reis, Tomás".to_string(),
                "tomas@northpier.example".to_string()
            ))
        );
        assert_eq!(
            parse_recipient("  ravi@menon.example "),
            Some((String::new(), "ravi@menon.example".to_string()))
        );
        for invalid in [
            "",
            "ravi",
            "@menon.example",
            "ravi@",
            "ravi@a@b",
            "ravi menon@example.com",
            "ravi@example.com\r\nBcc: x@y.z",
            "a,b@example.com",
            "Evil\r\nBcc: x <ravi@example.com>",
        ] {
            assert_eq!(parse_recipient(invalid), None, "{invalid:?}");
        }
        assert_eq!(parse_recipient(&format!("{}@x.com", "a".repeat(260))), None);
    }

    /// Signs in as Nora, returning her headers.
    async fn nora(app: &TestApp) -> (String, String) {
        app.sign_in("nora@example.com", "secret").await
    }

    async fn send_json(
        app: &TestApp,
        session: &(String, String),
        body: Value,
    ) -> (StatusCode, String) {
        let (status, _, response) = app
            .request(
                Method::POST,
                "/api/send",
                &[
                    ("Cookie", session.0.as_str()),
                    (CSRF_HEADER, session.1.as_str()),
                ],
                Some(body),
            )
            .await;
        (status, response)
    }

    #[tokio::test]
    async fn test_send() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let (status, body) = send_json(
            &app,
            &session,
            json!({
                "to": ["Tomás Reis <tomas@northpier.example>"],
                "cc": ["ravi@example.com", " "],
                "bcc": ["sofia@marchetti.example"],
                "subject": " Menu for Saturday ",
                "body": "Hi Tomás,\r\nEveryone eats fish."
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let sent: Value = serde_json::from_str(&body).unwrap();
        let id = sent["id"].as_str().unwrap();
        assert!(sent["send_at"].as_i64().unwrap() > 0);

        // The email waits in the outbox, with its recipients, Bcc included
        let raw = tokio::fs::read_to_string(app.state.root.join(OUTBOX).join(format!("{id}.eml")))
            .await
            .unwrap();
        assert!(raw.contains("From: \"Nora\" <nora@example.com>"));
        assert!(raw.contains("To: \"=?utf-8?Q?Tom=C3=A1s_Reis?=\" <tomas@northpier.example>"));
        assert!(raw.contains("Cc: <ravi@example.com>"));
        assert!(!raw.contains("sofia@marchetti.example"));
        assert!(raw.contains("Subject: Menu for Saturday\r\n"));
        assert!(raw.contains(&format!("Message-ID: <{id}@example.com>")));
        let row = sqlx::query("SELECT recipients, state FROM outbox WHERE id = ?")
            .bind(id)
            .fetch_one(app.state.mailbox.database().pool())
            .await
            .unwrap();
        let recipients: Vec<String> =
            serde_json::from_str(&row.try_get::<String, _>(0).unwrap()).unwrap();
        assert_eq!(
            recipients,
            vec![
                "tomas@northpier.example",
                "ravi@example.com",
                "sofia@marchetti.example"
            ]
        );
        assert_eq!(row.try_get::<String, _>(1).unwrap(), "held");
    }

    #[tokio::test]
    async fn test_send_invalid() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let many: Vec<String> = (0..=RECIPIENTS)
            .map(|index| format!("p{index}@x.com"))
            .collect();
        for (body, code) in [
            (json!({ "to": [] }), "address"),
            (json!({ "to": ["nobody"] }), "address"),
            (json!({ "to": ["a@b.c"], "cc": ["broken"] }), "address"),
            (json!({ "to": many }), "address"),
            (
                json!({ "to": ["a@b.c"], "body": "x".repeat(BODY_LENGTH + 1) }),
                "size",
            ),
            (
                json!({ "to": ["a@b.c"], "subject": "x".repeat(999) }),
                "size",
            ),
            (
                json!({ "to": ["a@b.c"], "reply_to": "unknown" }),
                "reply_to",
            ),
            (json!({ "to": ["a@b.c"], "uploads": ["unknown"] }), "upload"),
        ] {
            let (status, response) = send_json(&app, &session, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
            assert_eq!(response, format!("{{\"error\":\"{code}\"}}"));
        }
        let (status, _) = send_json(
            &app,
            &session,
            json!({ "to": ["a@b.c"], "forward": "unknown" }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_send_reply_and_forward() {
        let app = TestApp::new().await;
        app.store(
            "nora@example.com",
            "menu-2",
            "From: Tomás <tomas@northpier.example>\r\nSubject: Re: Menu\r\nMessage-ID: <menu-2@northpier.example>\r\nReferences: <menu-1@northpier.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nFish\r\n--b\r\nContent-Type: application/pdf; name=\"menu.pdf\"\r\nContent-Disposition: attachment; filename=\"menu.pdf\"\r\n\r\n%PDF-1.4\r\n--b--\r\n",
        )
        .await;
        let session = nora(&app).await;
        app.state
            .events
            .ensure_synced(&app.state, "nora@example.com")
            .await
            .unwrap();
        let (_, _, body) = app
            .request_bytes(
                Method::POST,
                "/api/uploads?name=notes.txt",
                &[
                    ("Cookie", session.0.as_str()),
                    (CSRF_HEADER, session.1.as_str()),
                ],
                b"notes".to_vec(),
            )
            .await;
        let upload: Value = serde_json::from_str(&body).unwrap();

        let (status, body) = send_json(
            &app,
            &session,
            json!({
                "to": ["tomas@northpier.example"],
                "subject": "Re: Menu",
                "body": "Yes",
                "reply_to": "menu-2",
                "forward": "menu-2",
                "uploads": [upload["id"]]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let raw = tokio::fs::read_to_string(app.state.root.join(OUTBOX).join(format!("{id}.eml")))
            .await
            .unwrap();
        assert!(raw.contains("In-Reply-To: <menu-2@northpier.example>"));
        assert!(raw.contains("References: <menu-1@northpier.example> <menu-2@northpier.example>"));
        assert!(raw.contains("menu.pdf"));
        assert!(raw.contains("notes.txt"));

        // The uploaded file is in the email now, and waits no more
        let upload_id = upload["id"].as_str().unwrap();
        assert!(find_upload(&app.state, "nora@example.com", upload_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_undo() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let headers = [
            ("Cookie", session.0.as_str()),
            (CSRF_HEADER, session.1.as_str()),
        ];
        let (_, body) = send_json(&app, &session, json!({ "to": ["a@b.c"], "body": "Oops" })).await;
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Someone else can't undo it
        let (other, other_csrf) = app.sign_in("ravi@example.com", "other").await;
        let (status, _, _) = app
            .request(
                Method::POST,
                &format!("/api/send/{id}/undo"),
                &[
                    ("Cookie", other.as_str()),
                    (CSRF_HEADER, other_csrf.as_str()),
                ],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, _) = app
            .request(
                Method::POST,
                &format!("/api/send/{id}/undo"),
                &headers,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!app
            .state
            .root
            .join(OUTBOX)
            .join(format!("{id}.eml"))
            .exists());

        // Nothing of it leaves, and it can't be undone twice
        assert_eq!(release_due(&app.state).await.unwrap(), 0);
        let (status, _, body) = app
            .request(
                Method::POST,
                &format!("/api/send/{id}/undo"),
                &headers,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "{\"error\":\"sent\"}");
        assert!(app
            .state
            .mailbox
            .entries("nora@example.com", Folder::Sent)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn test_release_due() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let (_, body) = send_json(
            &app,
            &session,
            json!({ "to": ["ravi@example.com", "tomas@northpier.example"], "subject": "Plan", "body": "Hi" }),
        )
        .await;
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        assert_eq!(release_due(&app.state).await.unwrap(), 1);

        // A copy is kept in Sent, read
        let sent = app
            .state
            .mailbox
            .entries("nora@example.com", Folder::Sent)
            .await
            .unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].id, id);
        assert!(sent[0].seen);
        assert!(app
            .state
            .mailbox
            .raw("nora@example.com", &id)
            .await
            .unwrap()
            .contains("Subject: Plan"));

        // The user of Mailsis got it through the routing, as from the web
        app.state.mailbox.sync("ravi@example.com").await.unwrap();
        let inbox = app
            .state
            .mailbox
            .entries("ravi@example.com", Folder::Inbox)
            .await
            .unwrap();
        assert_eq!(inbox.len(), 1);
        let raw = app
            .state
            .mailbox
            .raw("ravi@example.com", &inbox[0].id)
            .await
            .unwrap();
        assert!(raw.starts_with("Received: from web by localhost (Mailsis web) with HTTP; "));
        assert!(raw.contains("X-Mailsis-Route: default; handler = file_storage"));

        // The other waits for its server
        let deliveries = deliveries_of(&app.state, "nora@example.com", std::slice::from_ref(&id))
            .await
            .unwrap()
            .remove(&id)
            .unwrap();
        let states: Vec<(&str, DeliveryState)> = deliveries
            .iter()
            .map(|delivery| (delivery.recipient.as_str(), delivery.state))
            .collect();
        assert_eq!(
            states,
            vec![
                ("ravi@example.com", DeliveryState::Delivered),
                ("tomas@northpier.example", DeliveryState::Sending),
            ]
        );

        // It was released once, and left the outbox
        assert_eq!(release_due(&app.state).await.unwrap(), 0);
        assert!(!app
            .state
            .root
            .join(OUTBOX)
            .join(format!("{id}.eml"))
            .exists());
    }

    #[tokio::test]
    async fn test_release_due_signed_and_refused() {
        let app = TestApp::with(|state| {
            state.sending.signer = Some(signer());
            state.sending.router = MessageRouter::new(
                vec![],
                Arc::new(mailsis_utils::RejectHandler::new(
                    550,
                    "No such user".to_string(),
                )),
                vec![],
            );
        })
        .await;
        let session = nora(&app).await;
        let (_, body) = send_json(
            &app,
            &session,
            json!({ "to": ["ravi@example.com"], "body": "Hi" }),
        )
        .await;
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        release_due(&app.state).await.unwrap();

        assert!(app
            .state
            .mailbox
            .raw("nora@example.com", &id)
            .await
            .unwrap()
            .starts_with("DKIM-Signature: "));
        let deliveries = deliveries_of(&app.state, "nora@example.com", std::slice::from_ref(&id))
            .await
            .unwrap()
            .remove(&id)
            .unwrap();
        assert_eq!(deliveries[0].state, DeliveryState::Failed);
        assert_eq!(deliveries[0].reason, "Rejected: No such user");
    }

    #[tokio::test]
    async fn test_spawn_outbox() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let (_, body) = send_json(
            &app,
            &session,
            json!({ "to": ["ravi@example.com"], "body": "Hi" }),
        )
        .await;
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // An email left half released when the server stopped is released again
        sqlx::query("UPDATE outbox SET state = 'releasing'")
            .execute(app.state.mailbox.database().pool())
            .await
            .unwrap();
        spawn_outbox(app.state.clone());
        for _ in 0..100 {
            app.state.sending.wake.notify_waiters();
            if app
                .state
                .mailbox
                .entry("nora@example.com", &id)
                .await
                .unwrap()
                .is_some()
            {
                return;
            }
            tokio::task::yield_now().await;
            sleep(Duration::from_millis(20)).await;
        }
        panic!("The held email was never released");
    }
}
