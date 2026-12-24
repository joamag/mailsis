//! Core email message types used throughout the mail pipeline.
//!
//! This module defines [`EmailMessage`], the central representation of an
//! email with structured [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322)
//! headers, cached serialization, and connection metadata. It also defines
//! [`IncomingMessage`], the SMTP envelope wrapper received before
//! per-recipient routing.

use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{Arc, OnceLock},
};

use mail_parser::{HeaderName, MessageParser};
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::{parse_raw_headers, HandlerError};

/// Outcome of the checks of who sent a message, the same for all of its
/// recipients.
#[derive(Debug, Clone)]
pub struct SenderChecks {
    /// The results, as written in the `Authentication-Results` header.
    pub results: String,

    /// Why the message is not taken in where the ones that fail the checks
    /// are refused, or nothing when it is.
    pub refusal: Option<HandlerError>,
}

/// Represents an email message for storage operations.
///
/// Headers are stored as an ordered `Vec` (preserving RFC 5322 order and
/// supporting duplicate headers such as `Received`). The message is kept byte
/// for byte as it was received, shared by its recipients, and the headers
/// prepended to it are kept apart; call [`rebuild`](Self::rebuild) after
/// prepending headers so that [`raw`](Self::raw) reflects the changes.
#[derive(Debug, Clone)]
pub struct EmailMessage {
    /// Identifier under which the message is stored, never one that the
    /// sender can choose, as it would name the file of another message.
    pub id: String,

    /// Unique message identifier, RFC 5322 message-id format.
    pub message_id: String,

    /// Sender address, RFC 5322 address format.
    pub from: String,

    /// Recipient address, RFC 5322 address format.
    pub to: String,

    /// IP address of the connecting SMTP client (for SPF verification).
    pub client_ip: Option<IpAddr>,

    /// HELO/EHLO domain presented by the connecting client (for SPF verification).
    pub helo_domain: Option<String>,

    /// Value of the `Received` trace header that tells how the message was
    /// received, prepended by the router when the message is routed.
    pub received: Option<String>,

    /// Why a transformer refused the message, which the router then doesn't
    /// deliver.
    pub refused: Option<HandlerError>,

    /// Outcome of the checks of the sender, made once for the message and
    /// shared by its recipients.
    pub checks: Arc<OnceCell<SenderChecks>>,

    /// Ordered list of MIME headers (case-preserved keys, trimmed values).
    headers: Vec<(String, String)>,

    /// Number of headers prepended to the ones of the message as received.
    prepended: usize,

    /// Cached serialization of the prepended headers. Rebuilt via
    /// [`rebuild`](Self::rebuild) after header mutations.
    prefix: Vec<u8>,

    /// Message as received, never modified after construction.
    /// Used for byte-exact operations such as DKIM signature verification.
    original: Arc<Vec<u8>>,

    /// Where the body starts in the message as received, after the
    /// blank-line separator (RFC 5322 body).
    body: usize,
}

impl EmailMessage {
    pub fn new(from: String, to: String, raw: impl Into<Vec<u8>>) -> Self {
        Self::shared(from, to, Arc::new(raw.into()))
    }

    /// Creates a message whose content is shared with others, such as the
    /// same message for other recipients.
    fn shared(from: String, to: String, original: Arc<Vec<u8>>) -> Self {
        let message_id = Uuid::new_v4().to_string();
        let (headers, content) = parse_raw_headers(&original);
        Self {
            id: message_id.clone(),
            message_id,
            from,
            to,
            headers,
            prepended: 0,
            prefix: Vec::new(),
            body: original.len() - content.len(),
            original,
            client_ip: None,
            helo_domain: None,
            received: None,
            refused: None,
            checks: Arc::default(),
        }
    }

    pub fn from_raw(from: &str, to: &str, raw: &str) -> Self {
        Self::new(from.to_string(), to.to_string(), raw.to_string())
    }

    pub fn with_id(
        message_id: String,
        from: String,
        to: String,
        subject: String,
        raw: impl Into<Vec<u8>>,
    ) -> Self {
        let mut msg = Self {
            id: message_id.clone(),
            message_id,
            ..Self::new(from, to, raw)
        };
        if msg.header("Subject").is_none() && !subject.is_empty() {
            msg.prepend_header("Subject", &subject);
            msg.rebuild();
        }
        msg
    }

    /// Returns the first header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the email subject (convenience for `header("Subject")`).
    pub fn subject(&self) -> &str {
        self.header("Subject").unwrap_or_default()
    }

    /// Returns the addresses of every `From` header, in lowercase, with an
    /// empty one for whoever is only given by name, or for a header with nobody.
    pub fn authors(&self) -> Vec<String> {
        let Some(message) = MessageParser::default().parse_headers(self.original_raw()) else {
            return Vec::new();
        };
        message
            .headers()
            .iter()
            .filter(|header| header.name == HeaderName::From)
            .flat_map(|header| {
                let addresses: Vec<String> = header
                    .value
                    .as_address()
                    .into_iter()
                    .flat_map(|address| address.iter())
                    .map(|address| address.address().unwrap_or_default().to_lowercase())
                    .collect();
                if addresses.is_empty() {
                    return vec![String::new()];
                }
                addresses
            })
            .collect()
    }

    /// Returns the full serialized email (headers + blank line + content).
    ///
    /// Call [`rebuild`](Self::rebuild) after modifying headers to ensure this
    /// is up to date.
    pub fn raw(&self) -> Vec<u8> {
        [self.prefix(), self.original_raw()].concat()
    }

    /// Returns the full serialized email as text, for where bytes can't be
    /// held, with whatever is not UTF-8 replaced.
    pub fn raw_text(&self) -> String {
        String::from_utf8_lossy(&self.raw()).into_owned()
    }

    /// Returns the serialized headers prepended to the email as received.
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Returns the original raw email as received, before any transformer modifications.
    ///
    /// Use this for byte-exact operations such as DKIM signature verification,
    /// where the original byte sequence must be preserved.
    pub fn original_raw(&self) -> &[u8] {
        &self.original
    }

    /// Returns the email as received, shared rather than copied.
    pub fn original(&self) -> Arc<Vec<u8>> {
        self.original.clone()
    }

    /// Returns the message body after the header section (RFC 5322 body).
    pub fn body(&self) -> &[u8] {
        &self.original[self.body..]
    }

    /// Returns whether the message has any MIME headers.
    pub fn has_headers(&self) -> bool {
        !self.headers.is_empty()
    }

    /// Returns a reference to the ordered header list.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Prepends a header to the beginning of the header list.
    ///
    /// The cached [`prefix`](Self::prefix) is **not** updated automatically, call
    /// [`rebuild`](Self::rebuild) once after all header modifications are done
    /// (e.g. after running all transformers via [`MessageTransformer::apply`]).
    pub fn prepend_header(&mut self, name: &str, value: &str) {
        self.headers
            .insert(0, (name.to_string(), value.to_string()));
        self.prepended += 1;
    }

    /// Rebuilds the cached [`prefix`](Self::prefix) from the prepended headers, as
    /// the message as received is never rewritten.
    ///
    /// Call this once after all header modifications are complete so that
    /// [`raw()`](Self::raw) returns the up-to-date serialized form.
    pub fn rebuild(&mut self) {
        let mut prefix = String::new();
        for (key, value) in &self.headers[..self.prepended] {
            prefix.push_str(key);
            prefix.push_str(": ");
            prefix.push_str(value);
            prefix.push_str("\r\n");
        }

        // Separate the headers from a message that came without any, nor the
        // blank line after them
        if self.prepended > 0 && self.body == 0 {
            prefix.push_str("\r\n");
        }

        self.prefix = prefix.into_bytes();
    }
}

/// An incoming email message with connection metadata.
///
/// Represents a message received over SMTP before it is split into
/// per-recipient [`EmailMessage`] instances for routing.
#[derive(Debug, Clone, Default)]
pub struct IncomingMessage {
    /// Envelope sender address.
    pub from: String,

    /// Set of envelope recipient addresses.
    pub rcpts: HashSet<String>,

    /// Raw message data (headers + content).
    pub raw: Arc<Vec<u8>>,

    /// IP address of the connecting SMTP client.
    pub client_ip: Option<IpAddr>,

    /// HELO/EHLO domain presented by the connecting client.
    pub helo_domain: Option<String>,

    /// Value of the `Received` trace header for this message.
    pub received: Option<String>,

    /// Outcome of the checks of the sender, shared by the recipients.
    pub checks: Arc<OnceCell<SenderChecks>>,

    /// Digest of the content, computed once for the recipients.
    pub digest: OnceLock<String>,
}

impl IncomingMessage {
    /// Creates an [`EmailMessage`] for a specific recipient from this incoming message.
    ///
    /// A message that names itself with a `Message-ID` is stored under a digest
    /// of its content, sender and recipient, so that when a client sends it again,
    /// as it does after a failure, it replaces the copy already stored.
    pub fn to_email_message(&self, rcpt: &str) -> EmailMessage {
        let mut message =
            EmailMessage::shared(self.from.clone(), rcpt.to_string(), self.raw.clone());
        if message.header("Message-ID").is_some() {
            let digest = self
                .digest
                .get_or_init(|| format!("{:x}", Sha256::digest(self.raw.as_slice())));
            let copy = format!("{digest}\n{}\n{rcpt}", self.from);
            message.id = format!("{:x}", Sha256::digest(copy));
        }
        message.client_ip = self.client_ip;
        message.helo_domain = self.helo_domain.clone();
        message.received = self.received.clone();
        message.checks = self.checks.clone();
        message
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn test_email_message_new() {
        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "Subject: Hello\r\n\r\nBody text".to_string(),
        );

        assert_eq!(message.from, "sender@example.com");
        assert_eq!(message.to, "recipient@example.com");
        assert_eq!(message.subject(), "Hello");
        assert_eq!(message.body(), b"Body text");
        assert_eq!(message.raw_text(), "Subject: Hello\r\n\r\nBody text");
    }

    #[test]
    fn test_email_message_from_raw() {
        let message = EmailMessage::from_raw(
            "sender@example.com",
            "recipient@example.com",
            "Subject: Test\r\n\r\nContent",
        );

        assert_eq!(message.subject(), "Test");
        assert_eq!(message.body(), b"Content");
    }

    #[test]
    fn test_email_message_with_id() {
        let message = EmailMessage::with_id(
            "custom-id".to_string(),
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "My Subject".to_string(),
            "Body only".to_string(),
        );

        assert_eq!(message.message_id, "custom-id");
        assert_eq!(message.subject(), "My Subject");
        assert!(message.raw_text().contains("Subject: My Subject"));
        assert!(message.raw_text().contains("Body only"));
    }

    #[test]
    fn test_email_message_with_id_existing_subject() {
        let message = EmailMessage::with_id(
            "id".to_string(),
            "from@test.com".to_string(),
            "to@test.com".to_string(),
            "Ignored".to_string(),
            "Subject: Existing\r\n\r\nBody".to_string(),
        );

        assert_eq!(message.subject(), "Existing");
    }

    #[test]
    fn test_email_message_no_headers() {
        let message = EmailMessage::from_raw("from@test.com", "to@test.com", "Plain text body");

        assert!(!message.has_headers());
        assert_eq!(message.subject(), "");
        assert_eq!(message.body(), b"Plain text body");
    }

    #[test]
    fn test_email_message_prepend_header_and_rebuild() {
        let mut message =
            EmailMessage::from_raw("from@test.com", "to@test.com", "Subject: Test\r\n\r\nBody");

        message.prepend_header("X-Custom", "value");
        message.rebuild();

        assert!(message.raw_text().starts_with("X-Custom: value\r\n"));
        assert!(message.raw_text().contains("Subject: Test"));
        assert!(message.raw_text().ends_with("Body"));
    }

    #[test]
    fn test_email_message_rebuild_keeps_received() {
        // Folded headers, odd spacing and bytes that aren't UTF-8 are all
        // kept as they came, or the signature of the sender would break
        let raw = b"Received: by mx.example.com\r\n\twith SMTP id abc\r\nSubject:Hi \r\n\
            Content-Type: multipart/mixed;\r\n boundary=\"b1\"\r\n\r\n--b1\r\ncaf\xe9\r\n";
        let mut message =
            EmailMessage::new("from@test.com".to_string(), "to@test.com".to_string(), raw);
        assert_eq!(message.body(), b"--b1\r\ncaf\xe9\r\n");

        message.prepend_header("X-One", "1");
        message.rebuild();
        message.prepend_header("X-Two", "2");
        message.rebuild();
        message.rebuild();
        assert_eq!(
            message.raw(),
            [b"X-Two: 2\r\nX-One: 1\r\n", &raw[..]].concat()
        );
        assert_eq!(message.original_raw(), raw);
        assert_eq!(message.body(), b"--b1\r\ncaf\xe9\r\n");
        assert!(message.raw_text().ends_with("caf\u{fffd}\r\n"));
    }

    #[test]
    fn test_email_message_rebuild_without_headers() {
        // One blank line follows the headers, the one of the message if it
        // came with it
        for raw in ["Body\r\n", "\r\nBody\r\n"] {
            let mut message = EmailMessage::from_raw("from@test.com", "to@test.com", raw);
            message.prepend_header("X-One", "1");
            message.rebuild();
            assert_eq!(message.raw_text(), "X-One: 1\r\n\r\nBody\r\n");
            assert_eq!(message.body(), b"Body\r\n");
        }
    }

    #[test]
    fn test_email_message_original_raw_preserved() {
        let mut message =
            EmailMessage::from_raw("from@test.com", "to@test.com", "Subject: Test\r\n\r\nBody");
        let original = message.original_raw().to_vec();

        message.prepend_header("X-New", "header");
        message.rebuild();

        assert_eq!(message.original_raw(), original);
        assert_ne!(message.raw(), message.original_raw());
    }

    #[test]
    fn test_email_message_authors() {
        let authors = |headers: &str| {
            let raw = format!("{headers}\r\n\r\nFrom: body@test.com\r\n");
            EmailMessage::from_raw("a@test.com", "b@test.com", &raw).authors()
        };
        assert_eq!(authors("From: Ana <Ana@Test.com>"), ["ana@test.com"]);
        assert_eq!(
            authors("From: a@test.com,\r\n \"b, c\" <b@test.com>\r\nfrom: c@test.com"),
            ["a@test.com", "b@test.com", "c@test.com"]
        );
        assert_eq!(
            authors("From: Team: a@test.com, b@test.com;"),
            ["a@test.com", "b@test.com"]
        );
        assert_eq!(authors("From: The boss"), [""]);
        assert_eq!(authors("From: The bosses:;"), [""]);
        assert_eq!(authors("From:"), [""]);
        assert!(authors("Subject: Hi").is_empty());
        assert!(EmailMessage::from_raw("a@test.com", "b@test.com", "")
            .authors()
            .is_empty());
    }

    #[test]
    fn test_email_message_headers_accessor() {
        let message = EmailMessage::from_raw(
            "from@test.com",
            "to@test.com",
            "From: a@b.com\r\nTo: c@d.com\r\n\r\nBody",
        );

        assert_eq!(message.headers().len(), 2);
        assert_eq!(message.headers()[0].0, "From");
        assert_eq!(message.headers()[1].0, "To");
    }

    #[test]
    fn test_incoming_message_to_email_message() {
        let incoming = IncomingMessage {
            from: "sender@example.com".to_string(),
            rcpts: HashSet::from(["rcpt@example.com".to_string()]),
            raw: Arc::new(b"Subject: Test\r\n\r\nBody".to_vec()),
            client_ip: Some("127.0.0.1".parse().unwrap()),
            helo_domain: Some("mail.example.com".to_string()),
            received: Some("from mail.example.com by localhost with ESMTPS".to_string()),
            ..Default::default()
        };

        let message = incoming.to_email_message("rcpt@example.com");

        assert_eq!(message.from, "sender@example.com");
        assert_eq!(message.to, "rcpt@example.com");
        assert_eq!(message.raw_text(), "Subject: Test\r\n\r\nBody");
        assert_eq!(message.client_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(message.helo_domain, Some("mail.example.com".to_string()));
        assert_eq!(
            message.received.as_deref(),
            Some("from mail.example.com by localhost with ESMTPS")
        );
    }

    #[test]
    fn test_incoming_message_to_email_message_without_metadata() {
        let incoming = IncomingMessage {
            from: "sender@example.com".to_string(),
            rcpts: HashSet::from(["rcpt@example.com".to_string()]),
            raw: Arc::new(b"Hello".to_vec()),
            client_ip: None,
            helo_domain: None,
            received: None,
            ..Default::default()
        };

        let message = incoming.to_email_message("rcpt@example.com");

        assert_eq!(message.from, "sender@example.com");
        assert_eq!(message.to, "rcpt@example.com");
        assert_eq!(message.raw_text(), "Hello");
        assert!(message.client_ip.is_none());
        assert!(message.helo_domain.is_none());
        assert!(message.received.is_none());
    }

    #[test]
    fn test_incoming_message_to_email_message_different_recipient() {
        let incoming = IncomingMessage {
            from: "sender@example.com".to_string(),
            rcpts: HashSet::from([
                "alice@example.com".to_string(),
                "bob@example.com".to_string(),
            ]),
            raw: Arc::new(b"Subject: Multi\r\n\r\nBody".to_vec()),
            client_ip: Some("10.0.0.1".parse().unwrap()),
            helo_domain: Some("smtp.example.com".to_string()),
            received: None,
            ..Default::default()
        };

        let msg_alice = incoming.to_email_message("alice@example.com");
        let msg_bob = incoming.to_email_message("bob@example.com");

        assert_eq!(msg_alice.to, "alice@example.com");
        assert_eq!(msg_bob.to, "bob@example.com");
        assert_eq!(msg_alice.from, msg_bob.from);
        assert_eq!(msg_alice.raw_text(), msg_bob.raw_text());
        assert_ne!(msg_alice.message_id, msg_bob.message_id);
    }

    #[test]
    fn test_incoming_message_to_email_message_parses_subject() {
        let incoming = IncomingMessage {
            from: "sender@example.com".to_string(),
            rcpts: HashSet::from(["rcpt@example.com".to_string()]),
            raw: Arc::new(b"Subject: Important Update\r\n\r\nBody content".to_vec()),
            client_ip: None,
            helo_domain: None,
            received: None,
            ..Default::default()
        };

        let message = incoming.to_email_message("rcpt@example.com");

        assert_eq!(message.subject(), "Important Update");
    }

    #[test]
    fn test_incoming_message_to_email_message_same_content() {
        let incoming = |from: &str, raw: &str| IncomingMessage {
            from: from.to_string(),
            raw: Arc::new(raw.as_bytes().to_vec()),
            ..Default::default()
        };
        let raw = "Message-ID: <../one@example.org>\r\n\r\nBody";
        let first = incoming("a@example.org", raw);
        let id = first.to_email_message("b@example.com").id;

        // The same message sent again is stored in place of the first
        let again = incoming("a@example.org", raw).to_email_message("b@example.com");
        assert_eq!(again.id, id);
        assert!(id.chars().all(|char| char.is_ascii_hexdigit()));

        // Another one is not, even with the same identifier
        let other = incoming("a@example.org", &raw.replace("Body", "Else"));
        assert_ne!(other.to_email_message("b@example.com").id, id);
        assert_ne!(first.to_email_message("c@example.com").id, id);
        let sender = incoming("x@example.org", raw);
        assert_ne!(sender.to_email_message("b@example.com").id, id);
    }

    #[test]
    fn test_incoming_message_to_email_message_generates_unique_ids() {
        let incoming = IncomingMessage {
            from: "sender@example.com".to_string(),
            rcpts: HashSet::from(["rcpt@example.com".to_string()]),
            raw: Arc::new(b"Body".to_vec()),
            client_ip: None,
            helo_domain: None,
            received: None,
            ..Default::default()
        };

        let msg1 = incoming.to_email_message("rcpt@example.com");
        let msg2 = incoming.to_email_message("rcpt@example.com");

        assert_ne!(msg1.message_id, msg2.message_id);
    }
}
