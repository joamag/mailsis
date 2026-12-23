//! Core email message types used throughout the mail pipeline.
//!
//! This module defines [`EmailMessage`], the central representation of an
//! email with structured [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322)
//! headers, cached serialization, and connection metadata. It also defines
//! [`IncomingMessage`], the SMTP envelope wrapper received before
//! per-recipient routing.

use std::{borrow::Cow, collections::HashSet, net::IpAddr};

use uuid::Uuid;

use crate::parse_raw_headers;

/// Represents an email message for storage operations.
///
/// Headers are stored as an ordered `Vec` (preserving RFC 5322 order and
/// supporting duplicate headers such as `Received`). A cached `raw` field
/// holds the full serialized form, with the message kept byte for byte as
/// it was received; call [`rebuild`](Self::rebuild) after prepending headers
/// so that [`raw`](Self::raw) reflects the changes.
#[derive(Debug, Clone)]
pub struct EmailMessage {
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

    /// Reason why a transformer refused the message, which the router then
    /// doesn't deliver.
    pub refused: Option<String>,

    /// Ordered list of MIME headers (case-preserved keys, trimmed values).
    headers: Vec<(String, String)>,

    /// Number of headers prepended to the ones of the message as received.
    prepended: usize,

    /// Cached full serialization (prepended headers + message as received).
    /// Rebuilt via [`rebuild`](Self::rebuild) after header mutations.
    raw: Vec<u8>,

    /// Where the message as received starts in `raw`, never modified itself.
    /// Used for byte-exact operations such as DKIM signature verification.
    original: usize,

    /// Where the body starts in `raw`, after the blank-line separator
    /// (RFC 5322 body).
    body: usize,
}

impl EmailMessage {
    pub fn new(from: String, to: String, raw: impl Into<Vec<u8>>) -> Self {
        let message_id = Uuid::new_v4().to_string();
        let raw = raw.into();
        let (headers, content) = parse_raw_headers(&raw);
        Self {
            message_id,
            from,
            to,
            headers,
            prepended: 0,
            body: raw.len() - content.len(),
            raw,
            original: 0,
            client_ip: None,
            helo_domain: None,
            received: None,
            refused: None,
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

    /// Returns the full serialized email (headers + blank line + content).
    ///
    /// Returns the cached [`Self::raw`] field. Call [`rebuild`](Self::rebuild) after
    /// modifying headers to ensure this is up to date.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Returns the full serialized email as text, for where bytes can't be
    /// held, with whatever is not UTF-8 replaced.
    pub fn raw_text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.raw)
    }

    /// Returns the original raw email as received, before any transformer modifications.
    ///
    /// Use this for byte-exact operations such as DKIM signature verification,
    /// where the original byte sequence must be preserved.
    pub fn original_raw(&self) -> &[u8] {
        &self.raw[self.original..]
    }

    /// Returns the message body after the header section (RFC 5322 body).
    pub fn body(&self) -> &[u8] {
        &self.raw[self.body..]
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
    /// The cached [`raw`](Self::raw) field is **not** updated automatically, call
    /// [`rebuild`](Self::rebuild) once after all header modifications are done
    /// (e.g. after running all transformers via [`MessageTransformer::apply`]).
    pub fn prepend_header(&mut self, name: &str, value: &str) {
        self.headers
            .insert(0, (name.to_string(), value.to_string()));
        self.prepended += 1;
    }

    /// Rebuilds the cached [`raw`](Self::raw) field from the prepended headers and
    /// the message as received, which is never rewritten.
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

        // Separate the headers from a message that came without any
        if self.prepended > 0 && self.prepended == self.headers.len() {
            prefix.push_str("\r\n");
        }

        self.body = self.body - self.original + prefix.len();
        let start = prefix.len();
        self.raw.splice(..self.original, prefix.into_bytes());
        self.original = start;
    }
}

/// An incoming email message with connection metadata.
///
/// Represents a message received over SMTP before it is split into
/// per-recipient [`EmailMessage`] instances for routing.
#[derive(Debug, Clone)]
pub struct IncomingMessage {
    /// Envelope sender address.
    pub from: String,

    /// Set of envelope recipient addresses.
    pub rcpts: HashSet<String>,

    /// Raw message data (headers + content).
    pub raw: Vec<u8>,

    /// IP address of the connecting SMTP client.
    pub client_ip: Option<IpAddr>,

    /// HELO/EHLO domain presented by the connecting client.
    pub helo_domain: Option<String>,

    /// Value of the `Received` trace header for this message.
    pub received: Option<String>,
}

impl IncomingMessage {
    /// Creates an [`EmailMessage`] for a specific recipient from this incoming message.
    pub fn to_email_message(&self, rcpt: &str) -> EmailMessage {
        let mut message = EmailMessage::new(self.from.clone(), rcpt.to_string(), self.raw.clone());
        message.client_ip = self.client_ip;
        message.helo_domain = self.helo_domain.clone();
        message.received = self.received.clone();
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
            raw: b"Subject: Test\r\n\r\nBody".to_vec(),
            client_ip: Some("127.0.0.1".parse().unwrap()),
            helo_domain: Some("mail.example.com".to_string()),
            received: Some("from mail.example.com by localhost with ESMTPS".to_string()),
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
            raw: b"Hello".to_vec(),
            client_ip: None,
            helo_domain: None,
            received: None,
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
            raw: b"Subject: Multi\r\n\r\nBody".to_vec(),
            client_ip: Some("10.0.0.1".parse().unwrap()),
            helo_domain: Some("smtp.example.com".to_string()),
            received: None,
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
            raw: b"Subject: Important Update\r\n\r\nBody content".to_vec(),
            client_ip: None,
            helo_domain: None,
            received: None,
        };

        let message = incoming.to_email_message("rcpt@example.com");

        assert_eq!(message.subject(), "Important Update");
    }

    #[test]
    fn test_incoming_message_to_email_message_generates_unique_ids() {
        let incoming = IncomingMessage {
            from: "sender@example.com".to_string(),
            rcpts: HashSet::from(["rcpt@example.com".to_string()]),
            raw: b"Body".to_vec(),
            client_ip: None,
            helo_domain: None,
            received: None,
        };

        let msg1 = incoming.to_email_message("rcpt@example.com");
        let msg2 = incoming.to_email_message("rcpt@example.com");

        assert_ne!(msg1.message_id, msg2.message_id);
    }
}
