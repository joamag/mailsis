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

use std::{collections::HashSet, error::Error, path::Path, time::Duration};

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
use tokio::{sync::Notify, time::sleep};
use tokio_rustls::rustls::pki_types::{pem::PemObject, PrivateKeyDer};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{
    app::{ApiError, SharedState},
    data::{DeliveryState, HeldEmail, Outcome},
    services::{
        auth::{digest, profile_name},
        uploads::{read_upload, remove_upload, ACCOUNT_UPLOADS},
        view::{content_type, parse},
    },
};

/// Most recipients of an email, in To, Cc and Bcc together.
pub const RECIPIENTS: usize = 100;

/// Most bytes of the text of an email.
pub const BODY_LENGTH: usize = 1024 * 1024;

/// Folder of the mailbox where held emails wait.
pub const OUTBOX: &str = ".outbox";

/// Time between two looks at the emails whose hold ended.
const TICK: Duration = Duration::from_millis(500);

/// Held emails released in one look at the outbox.
const RELEASES: i64 = 20;

/// Time a release keeps an email, in milliseconds, after which another one
/// may take it, as when the server stopped in the middle.
const LEASE: i64 = 60 * 1000;

/// Most bytes of the files of one email, uploaded and forwarded together.
pub const EMAIL_FILES: i64 = 50 * 1024 * 1024;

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
            unquote(value[..start].trim()),
            value[start + 1..value.len() - 1].trim(),
        ),
        _ => (String::new(), value),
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
    Some((name.trim().to_string(), address.to_lowercase()))
}

/// Reads a name as written, taking off its quotes when it has them, inside
/// which a backslash escapes the character after it (RFC 5322).
fn unquote(name: &str) -> String {
    let Some(quoted) = name
        .strip_prefix('"')
        .and_then(|name| name.strip_suffix('"'))
    else {
        return name.to_string();
    };
    let mut unquoted = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();
    while let Some(char) = chars.next() {
        match char {
            '\\' => unquoted.extend(chars.next()),
            char => unquoted.push(char),
        }
    }
    unquoted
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

/// An email held, and when it leaves, in milliseconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub id: String,
    pub send_at: i64,
}

/// Sends an email of `account`, asked for over HTTPS when `secure`: builds
/// it and holds it for a few seconds, telling when it leaves, so that it
/// can be undone until then.
pub async fn hold(
    state: &SharedState,
    account: &str,
    outgoing: &Outgoing,
    secure: bool,
) -> Result<Held, ApiError> {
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
    if outgoing.uploads.len() > ACCOUNT_UPLOADS {
        return Err(ApiError::BadRequest("upload"));
    }

    let account = account.to_string();
    let name = profile_name(state, &account).await?;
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

    // Continue the conversation of the email that a reply answers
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

    // Weigh the files from their records before reading any of them
    let mut uploads = Vec::with_capacity(outgoing.uploads.len());
    for upload in &outgoing.uploads {
        let upload = state
            .data
            .uploads
            .find(&account, upload)
            .await?
            .ok_or(ApiError::BadRequest("upload"))?;
        uploads.push(upload);
    }
    let mut files: i64 = uploads.iter().map(|upload| upload.size).sum();
    if files > EMAIL_FILES {
        return Err(ApiError::BadRequest("size"));
    }

    // Attach the files of the email that a forward carries on
    if let Some(forwarded) = &outgoing.forward {
        let raw = state.mailbox.raw(&account, forwarded).await?;
        let message = parse(&raw);
        for part in message.attachments() {
            files += part.contents().len() as i64;
            if files > EMAIL_FILES {
                return Err(ApiError::BadRequest("size"));
            }
            let name = part
                .attachment_name()
                .map(str::to_string)
                .unwrap_or_else(|| "file".to_string());
            builder = builder.attachment(content_type(part), name, part.contents().to_vec());
        }
    }

    for upload in &uploads {
        let bytes = read_upload(state, &upload.id).await?;
        builder = builder.attachment(upload.content_type.clone(), upload.name.clone(), bytes);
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
    if let Err(failure) = tokio::fs::write(&path, &raw).await {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(ApiError::Internal(failure.to_string()));
    }

    // Reach each address once, however many times it is written
    let mut reached = HashSet::new();
    let recipients: Vec<String> = to
        .iter()
        .chain(&cc)
        .chain(&bcc)
        .map(|(_, address)| address.clone())
        .filter(|address| reached.insert(address.clone()))
        .collect();
    let count = recipients.len();
    let now = Utc::now().timestamp_millis();
    let send_at = now + state.sending.hold;
    let held = HeldEmail {
        id: id.clone(),
        account: account.clone(),
        recipients,
        uploads: uploads.into_iter().map(|upload| upload.id).collect(),
        secure,
    };
    if let Err(failure) = state.data.outbox.hold(&held, send_at, now).await {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(failure.into());
    }

    // Let go of the draft that became this email, which is on its way now
    if let Err(failure) = state.data.drafts.delete(&account).await {
        warn!(account = %account, error = %failure, "Failed to remove a draft");
    }
    info!(account = %account, id = %id, recipients = count, "Email held");
    Ok(Held { id, send_at })
}

/// Undoes an email of `account` that is still held, so that nothing of it
/// ever leaves.
pub async fn undo(state: &SharedState, account: &str, id: &str) -> Result<(), ApiError> {
    if !state.data.outbox.undo(account, id).await? {
        return Err(ApiError::BadRequest("sent"));
    }
    let _ = tokio::fs::remove_file(state.root.join(OUTBOX).join(format!("{id}.eml"))).await;
    info!(account = %account, id = %id, "Email undone");
    Ok(())
}

/// Releases the emails whose hold ended, until the server stops. An email
/// left half released when the server stopped is released again once its
/// lease ends.
pub fn spawn_outbox(state: SharedState) {
    tokio::spawn(async move {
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
    let now = Utc::now().timestamp_millis();
    let due = state.data.outbox.due(now, RELEASES).await?;
    let mut released = 0;
    for held in due {
        // Skip an email that another release claimed in the meantime
        if !state.data.outbox.claim(&held.id, now, now + LEASE).await? {
            continue;
        }
        release(state, &held).await?;
        released += 1;
    }
    Ok(released)
}

/// Releases a held email: signs it, keeps it in Sent, gives it to the
/// recipients that are Mailsis users and queues it for the others.
///
/// A release that stopped halfway can run again: the recipients that the
/// email already reached, or was queued for, are left out.
async fn release(state: &SharedState, held: &HeldEmail) -> Result<(), ApiError> {
    let HeldEmail {
        id,
        account,
        recipients,
        uploads,
        secure,
    } = held;
    let path = state.root.join(OUTBOX).join(format!("{id}.eml"));
    let raw = tokio::fs::read_to_string(&path)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    let raw = match &state.sending.signer {
        Some(signer) => signer.sign(account, &raw).unwrap_or(raw),
        None => raw,
    };

    // Index the copy in Sent once it is stored, so that it ends there even
    // when a sync took it for new mail in between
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
    state
        .mailbox
        .index_raw(account, id, &raw, Folder::Sent, true)
        .await?;

    let done: Vec<String> = state
        .data
        .deliveries
        .of(account, std::slice::from_ref(id))
        .await?
        .remove(id)
        .unwrap_or_default()
        .into_iter()
        .map(|delivery| delivery.recipient)
        .collect();
    for recipient in recipients {
        if done.contains(recipient) {
            continue;
        }
        if state.sending.is_local(recipient) {
            // Name the copy after the email and its recipient, so that a
            // release that runs again replaces it rather than add another
            let mut message = EmailMessage::with_id(
                digest(&format!("{id}:{recipient}")),
                account.to_string(),
                state.sending.router.resolve_recipient(recipient),
                String::new(),
                raw.clone(),
            );
            message.received = Some(format!(
                "from web by {} (Mailsis web) with {}; {}",
                state.sending.hostname,
                if *secure { "HTTPS" } else { "HTTP" },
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
            state
                .data
                .deliveries
                .create(
                    account,
                    id,
                    recipient,
                    &outcome,
                    Utc::now().timestamp_millis(),
                )
                .await?;
        } else {
            let outcome = Outcome {
                state: DeliveryState::Sending,
                reason: "",
                host: "",
                encrypted: false,
            };
            state
                .data
                .deliveries
                .create(
                    account,
                    id,
                    recipient,
                    &outcome,
                    Utc::now().timestamp_millis(),
                )
                .await?;
        }
    }

    state.data.outbox.sent(id).await?;
    let _ = tokio::fs::remove_file(&path).await;

    // Let go of the files uploaded for the email, which carries them now
    for upload in uploads {
        if let Err(failure) = remove_upload(state, upload).await {
            warn!(id = %upload, error = ?failure, "Failed to remove an upload");
        }
    }
    state.events.changed(account);
    state.sending.wake.notify_waiters();
    info!(account = %account, id = %id, "Email released");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{borrow::Borrow, hash::Hash, sync::Arc, time::Instant};

    use mail_auth::{
        common::{cache::NoCache, parse::TxtRecordParser, verify::DomainKey},
        AuthenticatedMessage, DkimResult, MessageAuthenticator, Parameters, ResolverCache, Txt,
    };
    use mailsis_utils::{build_router, Folder};
    use serde_json::{json, Value};
    use sqlx::Row;
    use tempfile::TempDir;

    use super::*;
    use crate::{
        app::tests::TestApp,
        data::{DeliveryState, Upload},
        services::{delivery::deliveries_of, uploads::store},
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
            parse_recipient(r#""Reis, \"Tomás\" \\ Co" <tomas@northpier.example>"#),
            Some((
                r#"Reis, "Tomás" \ Co"#.to_string(),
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

    /// Makes the database refuse new rows of `table`.
    async fn refuse(app: &TestApp, table: &str) {
        sqlx::query(&format!(
            "CREATE TRIGGER refuse BEFORE INSERT ON {table} \
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
        ))
        .execute(app.state.mailbox.database().pool())
        .await
        .unwrap();
    }

    /// Holds an email of Nora, as the browser would send it.
    async fn held(app: &TestApp, outgoing: Value) -> Held {
        let outgoing: Outgoing = serde_json::from_value(outgoing).unwrap();
        hold(&app.state, "nora@example.com", &outgoing, false)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_hold() {
        let app = TestApp::new().await;
        let before = Utc::now().timestamp_millis();
        let held = held(&app, json!({ "to": ["Tomás Reis <tomas@northpier.example>"], "bcc": ["sofia@marchetti.example"], "subject": " Menu ", "body": "Fish" })).await;
        assert!(held.send_at >= before + app.state.sending.hold);

        // The email waits in the outbox, with every recipient but no Bcc header
        let raw =
            std::fs::read_to_string(app.state.root.join(OUTBOX).join(format!("{}.eml", held.id)))
                .unwrap();
        assert!(raw.contains("Subject: Menu\r\n"));
        assert!(!raw.contains("sofia@marchetti.example"));
        let row = sqlx::query("SELECT recipients FROM outbox WHERE id = ?")
            .bind(&held.id)
            .fetch_one(app.state.mailbox.database().pool())
            .await
            .unwrap();
        let recipients: Vec<String> =
            serde_json::from_str(&row.try_get::<String, _>(0).unwrap()).unwrap();
        assert_eq!(
            recipients,
            vec!["tomas@northpier.example", "sofia@marchetti.example"]
        );
    }

    #[tokio::test]
    async fn test_hold_invalid() {
        let app = TestApp::new().await;
        for (outgoing, code) in [
            (json!({ "to": [] }), "address"),
            (json!({ "to": ["nobody"] }), "address"),
            (
                json!({ "to": ["a@b.c"], "subject": "x".repeat(999) }),
                "size",
            ),
            (
                json!({ "to": ["a@b.c"], "reply_to": "unknown" }),
                "reply_to",
            ),
            (json!({ "to": ["a@b.c"], "uploads": ["unknown"] }), "upload"),
            (
                json!({ "to": ["a@b.c"], "uploads": vec!["x"; ACCOUNT_UPLOADS + 1] }),
                "upload",
            ),
        ] {
            let outgoing: Outgoing = serde_json::from_value(outgoing).unwrap();
            match hold(&app.state, "nora@example.com", &outgoing, false).await {
                Err(ApiError::BadRequest(found)) => assert_eq!(found, code),
                other => panic!("{other:?}"),
            }
        }

        // The files of an email are weighed before any is read
        let huge = Upload {
            id: "huge".to_string(),
            name: "huge.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            size: EMAIL_FILES + 1,
        };
        app.state
            .data
            .uploads
            .create("nora@example.com", &huge, Utc::now().timestamp_millis())
            .await
            .unwrap();
        let outgoing: Outgoing =
            serde_json::from_value(json!({ "to": ["a@b.c"], "uploads": ["huge"] })).unwrap();
        assert!(matches!(
            hold(&app.state, "nora@example.com", &outgoing, false).await,
            Err(ApiError::BadRequest("size"))
        ));
    }

    #[tokio::test]
    async fn test_hold_repeated() {
        let app = TestApp::new().await;
        held(
            &app,
            json!({
                "to": ["Ravi <Ravi@example.com>", "tomas@northpier.example"],
                "cc": ["ravi@example.com"],
                "bcc": ["Tomas@NorthPier.example", "sofia@marchetti.example"],
            }),
        )
        .await;

        // An address is reached once, however many times it is written
        let due = app.state.data.outbox.due(i64::MAX, 10).await.unwrap();
        assert_eq!(
            due[0].recipients,
            vec![
                "ravi@example.com",
                "tomas@northpier.example",
                "sofia@marchetti.example"
            ]
        );
    }

    #[tokio::test]
    async fn test_hold_draft() {
        let app = TestApp::new().await;
        let drafts = &app.state.data.drafts;
        drafts.save("nora@example.com", "{}", 1).await.unwrap();
        drafts.save("ravi@example.com", "{}", 1).await.unwrap();
        held(&app, json!({ "to": ["a@b.c"], "body": "Hi" })).await;

        // The draft became the email, and those of the others stay
        assert_eq!(drafts.find("nora@example.com").await.unwrap(), None);
        assert!(drafts.find("ravi@example.com").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_hold_refused() {
        let app = TestApp::new().await;
        app.state
            .data
            .drafts
            .save("nora@example.com", "{}", 1)
            .await
            .unwrap();
        refuse(&app, "outbox").await;
        let outgoing: Outgoing =
            serde_json::from_value(json!({ "to": ["a@b.c"], "body": "Hi" })).unwrap();
        assert!(hold(&app.state, "nora@example.com", &outgoing, false)
            .await
            .is_err());

        // Nothing of an email that couldn't be held stays, but its draft
        let files = std::fs::read_dir(app.state.root.join(OUTBOX)).unwrap();
        assert_eq!(files.count(), 0);
        assert!(app
            .state
            .data
            .drafts
            .find("nora@example.com")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn test_undo() {
        let app = TestApp::new().await;
        let oops = held(&app, json!({ "to": ["a@b.c"], "body": "Oops" })).await;

        // Someone else can't undo it
        assert!(matches!(
            undo(&app.state, "ravi@example.com", &oops.id).await,
            Err(ApiError::BadRequest("sent"))
        ));

        undo(&app.state, "nora@example.com", &oops.id)
            .await
            .unwrap();
        assert!(!app
            .state
            .root
            .join(OUTBOX)
            .join(format!("{}.eml", oops.id))
            .exists());

        // Nothing of it leaves, and it can't be undone twice
        assert_eq!(release_due(&app.state).await.unwrap(), 0);
        assert!(undo(&app.state, "nora@example.com", &oops.id)
            .await
            .is_err());

        // The files of an email undone wait for it to be sent again
        let upload = store(&app.state, "nora@example.com", "notes.txt", None, b"notes")
            .await
            .unwrap();
        let outgoing = json!({ "to": ["a@b.c"], "body": "Notes", "uploads": [upload.id] });
        let first = held(&app, outgoing.clone()).await;
        undo(&app.state, "nora@example.com", &first.id)
            .await
            .unwrap();
        let again = held(&app, outgoing).await;
        assert_ne!(again.id, first.id);
    }

    #[tokio::test]
    async fn test_release_due() {
        let app = TestApp::new().await;
        let id = held(&app, json!({ "to": ["ravi@example.com", "tomas@northpier.example"], "subject": "Plan", "body": "Hi" })).await.id;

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
        let raw = app
            .state
            .mailbox
            .raw("nora@example.com", &id)
            .await
            .unwrap();
        assert!(String::from_utf8(raw).unwrap().contains("Subject: Plan"));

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
        let raw = String::from_utf8(raw).unwrap();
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
        let id = held(&app, json!({ "to": ["ravi@example.com"], "body": "Hi" }))
            .await
            .id;
        release_due(&app.state).await.unwrap();

        assert!(app
            .state
            .mailbox
            .raw("nora@example.com", &id)
            .await
            .unwrap()
            .starts_with(b"DKIM-Signature: "));
        let deliveries = deliveries_of(&app.state, "nora@example.com", std::slice::from_ref(&id))
            .await
            .unwrap()
            .remove(&id)
            .unwrap();
        assert_eq!(deliveries[0].state, DeliveryState::Failed);
        assert_eq!(deliveries[0].reason, "Rejected: No such user");
    }

    #[tokio::test]
    async fn test_release_due_users_only() {
        let temp_dir = TempDir::new().unwrap();
        let config = toml::from_str(
            r#"
            users_only = true
            aliases = { "abuse@example.com" = "ravi@example.com" }

            [handlers.local]
            type = "file_storage"
            metadata = false
            "#,
        )
        .unwrap();
        let router = build_router(&config, temp_dir.path()).await.unwrap();
        let app = TestApp::with(|state| {
            state.sending.router = router.with_users(state.auth.users());
        })
        .await;
        let id = held(
            &app,
            json!({ "to": ["Ravi@Example.com", "typo@example.com", "abuse@example.com"], "body": "Hi" }),
        )
        .await
        .id;
        release_due(&app.state).await.unwrap();

        // An address of the domain without a user is told to the sender,
        // rather than left in a mailbox that nobody reads
        let deliveries = deliveries_of(&app.state, "nora@example.com", std::slice::from_ref(&id))
            .await
            .unwrap()
            .remove(&id)
            .unwrap();
        let failed: Vec<(&str, &str)> = deliveries
            .iter()
            .filter(|delivery| delivery.state == DeliveryState::Failed)
            .map(|delivery| (delivery.recipient.as_str(), delivery.reason.as_str()))
            .collect();
        assert_eq!(
            failed,
            vec![("typo@example.com", "Rejected: No such user here")]
        );
        let mut folders: Vec<_> = std::fs::read_dir(temp_dir.path().join("mailbox"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(folders.len(), 1);
        let folder = folders.remove(0);
        assert!(folder.ends_with("ravi_example_com"));
        assert_eq!(std::fs::read_dir(folder).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn test_release_due_again() {
        let app = TestApp::new().await;
        let upload = store(&app.state, "nora@example.com", "notes.txt", None, b"notes")
            .await
            .unwrap();
        let id = held(
            &app,
            json!({ "to": ["ravi@example.com", "tomas@northpier.example"], "body": "Hi", "uploads": [upload.id] }),
        )
        .await
        .id;
        let path = app.state.root.join(OUTBOX).join(format!("{id}.eml"));
        let raw = std::fs::read_to_string(&path).unwrap();
        let email = app
            .state
            .data
            .outbox
            .due(i64::MAX, 1)
            .await
            .unwrap()
            .remove(0);

        // The files wait until the email leaves
        assert!(read_upload(&app.state, &upload.id).await.is_ok());
        release_due(&app.state).await.unwrap();
        assert!(read_upload(&app.state, &upload.id).await.is_err());

        // A release that stopped halfway runs again once its lease ends,
        // and leaves out the recipients that the email already reached
        std::fs::write(&path, &raw).unwrap();
        app.state.data.outbox.hold(&email, 0, 0).await.unwrap();
        assert_eq!(release_due(&app.state).await.unwrap(), 1);
        app.state.mailbox.sync("ravi@example.com").await.unwrap();
        assert_eq!(
            app.state
                .mailbox
                .entries("ravi@example.com", Folder::Inbox)
                .await
                .unwrap()
                .len(),
            1
        );
        let deliveries = deliveries_of(&app.state, "nora@example.com", std::slice::from_ref(&id))
            .await
            .unwrap()
            .remove(&id)
            .unwrap();
        assert_eq!(deliveries.len(), 2);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn test_release_due_unrecorded() {
        let app = TestApp::new().await;
        held(&app, json!({ "to": ["ravi@example.com"], "body": "Hi" })).await;
        refuse(&app, "deliveries").await;
        assert!(release_due(&app.state).await.is_err());

        // A copy that was stored but not recorded is replaced by the next release
        for sql in ["DROP TRIGGER refuse", "UPDATE outbox SET send_at = 0"] {
            sqlx::query(sql)
                .execute(app.state.mailbox.database().pool())
                .await
                .unwrap();
        }
        assert_eq!(release_due(&app.state).await.unwrap(), 1);
        app.state.mailbox.sync("ravi@example.com").await.unwrap();
        let inbox = app
            .state
            .mailbox
            .entries("ravi@example.com", Folder::Inbox)
            .await
            .unwrap();
        assert_eq!(inbox.len(), 1);
    }

    #[tokio::test]
    async fn test_release_due_while_syncing() {
        let app = TestApp::new().await;
        app.store("nora@example.com", "other", "Subject: Other\r\n\r\nHi")
            .await;
        let upload = store(
            &app.state,
            "nora@example.com",
            "photo.png",
            None,
            &vec![7; 4 * 1024 * 1024],
        )
        .await
        .unwrap();
        let id = held(
            &app,
            json!({ "to": ["a@b.c"], "body": "Hi", "uploads": [upload.id] }),
        )
        .await
        .id;

        // The copy ends in Sent even when syncs run while it is stored
        let state = app.state.clone();
        let syncs = tokio::spawn(async move {
            loop {
                state.mailbox.sync("nora@example.com").await.unwrap();
                sleep(Duration::from_millis(1)).await;
            }
        });
        release_due(&app.state).await.unwrap();
        syncs.abort();
        app.state.mailbox.sync("nora@example.com").await.unwrap();
        let entry = app
            .state
            .mailbox
            .entry("nora@example.com", &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.folder, Folder::Sent);
        assert!(entry.seen);
    }

    #[tokio::test]
    async fn test_spawn_outbox() {
        let app = TestApp::new().await;
        let id = held(&app, json!({ "to": ["ravi@example.com"], "body": "Hi" }))
            .await
            .id;

        // An email left half released when the server stopped is released
        // again once its lease ends
        sqlx::query("UPDATE outbox SET state = 'releasing', send_at = 0")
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
