//! How a stored email is shown in the browser.
//!
//! Emails are written by strangers, so nothing from them reaches the page
//! as it is: the text is sent as text, the HTML is cleaned here and served
//! on its own, to a sandboxed frame, and the files are listed by position
//! and served with a type that can't run in the page.
//!
//! The delivery details (how the email was received, checked and routed)
//! are read from the headers that Mailsis prepends when it receives an
//! email. Only the headers above the first `X-Mailsis-Route` are trusted,
//! as anything below it was written by the sender.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use ammonia::Builder;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use mail_parser::{Message, MessageParser, MimeHeaders};
use mailsis_utils::{people, MessageEntry, Person, ROUTE_HEADER};
use serde::Serialize;

use crate::services::delivery::DeliveryView;

/// Most bytes of text sent for an email, the rest is cut.
const TEXT_LENGTH: usize = 1024 * 1024;

/// Most bytes of pictures embedded in the HTML of an email.
const INLINE_LENGTH: usize = 8 * 1024 * 1024;

/// Types of pictures that are shown, as they can't carry scripts.
const IMAGE_TYPES: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp"];

/// An email, ready to be shown.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MessageView {
    #[serde(flatten)]
    pub entry: MessageEntry,

    /// The text of the email, from its text part or from its HTML.
    pub text: String,

    /// Whether the email has an HTML part, served apart.
    pub html: bool,

    /// Whether the HTML has pictures from other sites, blocked until asked.
    pub remote: bool,

    pub attachments: Vec<FileView>,

    /// The people that replies go to, when the email names them apart
    /// from its sender.
    pub reply_to: Vec<Person>,

    /// The sender checks, when Mailsis ran them on arrival.
    pub checks: Option<Checks>,

    /// How the email reached Mailsis, when it went through its SMTP server.
    pub received: Option<Received>,

    /// The routing rule and handler that took the email.
    pub route: Option<Route>,

    /// The domain that signed the email with DKIM, when one did.
    pub signed: Option<String>,

    /// Where the email stands with each of its recipients, for the user's own.
    pub deliveries: Vec<DeliveryView>,
}

/// A file attached to an email.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileView {
    /// Position among the attachments, used to fetch the file.
    pub index: usize,
    pub name: String,
    pub content_type: String,
    pub size: usize,

    /// Whether it is a picture that can be shown.
    pub image: bool,
}

/// The results of the SPF, DKIM and DMARC checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Checks {
    pub spf: String,
    pub dkim: String,
    pub dmarc: String,
}

/// How an email was received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Received {
    pub protocol: String,
    pub port: Option<u16>,
    pub encrypted: bool,
}

/// The routing rule and handler that took an email.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    pub rule: String,
    pub handler: String,
}

/// Parses a raw email.
pub fn parse(raw: &(impl AsRef<[u8]> + ?Sized)) -> Message<'_> {
    MessageParser::default()
        .parse(raw.as_ref())
        .unwrap_or_default()
}

impl MessageView {
    /// Builds the view of an email from its entry and its raw content.
    pub fn new(entry: MessageEntry, raw: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        let message = parse(raw);
        let mut text = message
            .body_text(0)
            .map(Cow::into_owned)
            .unwrap_or_default();
        if text.len() > TEXT_LENGTH {
            let mut end = TEXT_LENGTH;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            // Give back the memory of the rest, as long as the email itself
            text.shrink_to_fit();
        }
        let html =
            message.html_body_count() > 0 && message.html_bodies().any(|part| part.is_text_html());
        let remote = html
            && message
                .body_html(0)
                .map(|html| has_remote_pictures(&html))
                .unwrap_or(false);
        let (checks, received, route) = trace(&message);
        let signed = message
            .header_raw("DKIM-Signature")
            .and_then(|value| tag(value, "d"));
        Self {
            entry,
            text,
            html,
            remote,
            attachments: attachments(&message),
            reply_to: people(message.reply_to()),
            checks,
            received,
            route,
            signed,
            deliveries: Vec::new(),
        }
    }
}

/// Lists the attachments of an email.
pub fn attachments(message: &Message) -> Vec<FileView> {
    message
        .attachments()
        .enumerate()
        .map(|(index, part)| {
            let content_type = content_type(part);
            FileView {
                index,
                name: part
                    .attachment_name()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("file-{}", index + 1)),
                image: IMAGE_TYPES.contains(&content_type.as_str()),
                content_type,
                size: part.contents().len(),
            }
        })
        .collect()
}

/// Returns the lowercase content type of a part, such as `image/png`.
pub fn content_type<'x>(part: &impl MimeHeaders<'x>) -> String {
    part.content_type()
        .map(|content_type| match content_type.subtype() {
            Some(subtype) => format!("{}/{}", content_type.ctype(), subtype),
            None => content_type.ctype().to_string(),
        })
        .unwrap_or_else(|| "application/octet-stream".to_string())
        .to_ascii_lowercase()
}

/// Reads the trusted trace headers of an email: the checks, how it was
/// received and how it was routed.
fn trace(message: &Message) -> (Option<Checks>, Option<Received>, Option<Route>) {
    let mut checks = None;
    let mut received = None;
    for (name, value) in message.headers_raw() {
        if name.eq_ignore_ascii_case(ROUTE_HEADER) {
            let route = value
                .trim()
                .rsplit_once("; handler = ")
                .map(|(rule, handler)| Route {
                    rule: rule.trim().to_string(),
                    handler: handler.trim().to_string(),
                });
            return (checks, received, route);
        }
        if name.eq_ignore_ascii_case("Authentication-Results") && checks.is_none() {
            checks = Some(Checks {
                spf: result(value, "spf"),
                dkim: result(value, "dkim"),
                dmarc: result(value, "dmarc"),
            });
        }
        if name.eq_ignore_ascii_case("Received") && received.is_none() {
            received = parse_received(value);
        }
    }
    (None, None, None)
}

/// Returns the result of a method in an `Authentication-Results` value,
/// such as `pass` for `dkim=pass`, or `none` when it is missing.
fn result(value: &str, method: &str) -> String {
    let key = format!("{method}=");
    value
        .split(|char: char| char == ';' || char.is_whitespace())
        .find_map(|part| part.trim().strip_prefix(&key))
        .map(|result| result.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string())
}

/// Returns a tag of a header made of tags, such as `d` of a DKIM signature.
fn tag(value: &str, name: &str) -> Option<String> {
    value
        .split(';')
        .filter_map(|part| part.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.split_whitespace().collect::<String>())
        .filter(|value| !value.is_empty())
}

/// Reads a `Received` header written by Mailsis, such as
/// `from a ([1.2.3.4]) by mx (Mailsis port 2525) with ESMTPS; date`.
fn parse_received(value: &str) -> Option<Received> {
    let comment = value.split("(Mailsis").nth(1)?;
    let port = comment
        .split(')')
        .next()
        .and_then(|inside| inside.trim().strip_prefix("port "))
        .and_then(|port| port.trim().parse().ok());
    let protocol = value
        .split(" with ")
        .nth(1)?
        .split(|char: char| char == ';' || char.is_whitespace())
        .next()?
        .to_ascii_uppercase();
    if protocol == "HTTP" || protocol == "HTTPS" {
        return Some(Received {
            protocol: "Web".to_string(),
            port: None,
            encrypted: protocol == "HTTPS",
        });
    }
    if !protocol.starts_with("ESMTP") && protocol != "SMTP" {
        return None;
    }
    Some(Received {
        protocol: "SMTP".to_string(),
        port,
        encrypted: protocol.starts_with("ESMTPS"),
    })
}

/// Tells whether an HTML body loads pictures from other sites.
fn has_remote_pictures(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    ["src=\"", "src='", "src=", "url(", "url(\"", "url('"]
        .iter()
        .flat_map(|open| ["http", "//"].map(|address| format!("{open}{address}")))
        .any(|pattern| lower.contains(&pattern))
}

/// Cleans the HTML of an email into a document of its own, for a frame.
///
/// Scripts, forms, frames and anything that could act on the page are
/// removed. Pictures attached to the email are embedded, and pictures from
/// other sites are dropped unless `pictures` is set. The document is shown
/// on a light card in every theme, as it was designed.
pub fn clean_html(message: &Message, pictures: bool) -> String {
    let html = message.body_html(0).unwrap_or_default();
    let inline = inline_pictures(message);

    let mut builder = Builder::default();
    builder
        .add_tags(["style", "center", "font"])
        .rm_clean_content_tags(["style"])
        .add_generic_attributes([
            "style",
            "align",
            "valign",
            "bgcolor",
            "width",
            "height",
            "border",
            "cellpadding",
            "cellspacing",
            "color",
            "face",
            "size",
        ])
        .add_tag_attributes("img", ["src", "alt", "width", "height"])
        .url_schemes(HashSet::from([
            "http", "https", "mailto", "tel", "data", "cid",
        ]))
        .link_rel(Some("noopener noreferrer"))
        .set_tag_attribute_value("a", "target", "_blank")
        .attribute_filter(move |element, attribute, value| {
            if element == "img" && attribute == "src" {
                if let Some(id) = value.strip_prefix("cid:") {
                    return inline.get(id).map(|data| Cow::Owned(data.clone()));
                }
                let lower = value.to_ascii_lowercase();
                if lower.starts_with("data:") {
                    return IMAGE_TYPES
                        .iter()
                        .any(|image| lower.starts_with(&format!("data:{image}")))
                        .then(|| Cow::Owned(value.to_string()));
                }
                if !pictures {
                    return None;
                }
            }
            Some(Cow::Owned(value.to_string()))
        });
    let body = builder.clean(&html).to_string();

    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">\
         <meta name=\"color-scheme\" content=\"light\">\
         <style>html{{background:#fff;color:#2a1712}}\
         body{{margin:0;padding:20px;font:16px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}}\
         img{{max-width:100%;height:auto}}a{{color:#b23a0b}}</style>\
         </head><body>{body}</body></html>"
    )
}

/// Returns the pictures attached to an email by their `Content-ID`, as
/// `data:` URLs, up to [`INLINE_LENGTH`] bytes in all.
fn inline_pictures(message: &Message) -> HashMap<String, String> {
    let mut pictures = HashMap::new();
    let mut total = 0;
    for part in message.attachments() {
        let Some(id) = part.content_id() else {
            continue;
        };
        let content_type = content_type(part);
        if !IMAGE_TYPES.contains(&content_type.as_str()) {
            continue;
        }
        let contents = part.contents();
        total += contents.len();
        if total > INLINE_LENGTH {
            break;
        }
        let id = id.trim_start_matches('<').trim_end_matches('>').to_string();
        pictures.insert(
            id,
            format!("data:{content_type};base64,{}", STANDARD.encode(contents)),
        );
    }
    pictures
}

/// Builds a `Content-Disposition` value with a file name that can't break
/// out of the header, encoded as in RFC 6266 for names that aren't ASCII.
pub fn disposition(kind: &str, name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|char| {
            if char.is_ascii_graphic() && !matches!(char, '"' | '\\' | ';' | '%') || char == ' ' {
                char
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    format!("{kind}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

#[cfg(test)]
mod tests {
    use mailsis_utils::Folder;

    use super::*;

    const TRUSTED: &str = "Authentication-Results: mx.example.com;\r\n\
        \tspf=pass smtp.mailfrom=a@example.com;\r\n\
        \tdkim=fail header.from=example.com;\r\n\
        \tdmarc=fail (p=Reject) header.from=example.com\r\n\
        Received: from client.example.com ([10.0.0.1]) by localhost \
        (Mailsis port 2525) with ESMTPS; Sat, 19 Dec 2026 09:12:00 +0000\r\n\
        X-Mailsis-Route: domain = \"example.com\"; handler = file_storage\r\n";

    fn build(raw: &str) -> MessageView {
        let entry = MessageEntry::parse("id", raw, Folder::Inbox, &[]).entry;
        MessageView::new(entry, raw)
    }

    #[test]
    fn test_message_view_new() {
        let raw = format!(
            "{TRUSTED}From: a@example.com\r\nSubject: Hello\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nHello there\r\n\
             --b\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=\"dot.png\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n\
             --b\r\nContent-Type: image/svg+xml\r\nContent-Disposition: attachment; filename=\"x.svg\"\r\n\r\n<svg/>\r\n\
             --b--\r\n"
        );
        let view = build(&raw);
        assert_eq!(view.text.trim(), "Hello there");
        assert!(view.reply_to.is_empty());
        assert!(!view.html);
        assert!(!view.remote);
        assert_eq!(view.attachments.len(), 2);
        assert_eq!(view.attachments[0].name, "dot.png");
        assert_eq!(view.attachments[0].content_type, "image/png");
        assert_eq!(view.attachments[0].size, 8);
        assert!(view.attachments[0].image);
        assert_eq!(view.attachments[1].index, 1);
        assert!(!view.attachments[1].image);

        let checks = view.checks.unwrap();
        assert_eq!(checks.spf, "pass");
        assert_eq!(checks.dkim, "fail");
        assert_eq!(checks.dmarc, "fail");
        assert_eq!(
            view.received,
            Some(Received {
                protocol: "SMTP".to_string(),
                port: Some(2525),
                encrypted: true,
            })
        );
        assert_eq!(
            view.route,
            Some(Route {
                rule: "domain = \"example.com\"".to_string(),
                handler: "file_storage".to_string(),
            })
        );
    }

    #[test]
    fn test_message_view_new_reply_to() {
        let view = build(
            "From: noreply@shop.example\r\nReply-To: \"Doe, Jane\" <Jane@Example.org>, b@example.org\r\n\
             Subject: Order\r\n\r\nThanks",
        );
        assert_eq!(
            view.reply_to,
            vec![
                Person {
                    name: "Doe, Jane".to_string(),
                    address: "jane@example.org".to_string(),
                },
                Person {
                    name: String::new(),
                    address: "b@example.org".to_string(),
                },
            ]
        );
    }

    #[test]
    fn test_message_view_new_html() {
        let raw = "From: a@example.com\r\nMIME-Version: 1.0\r\n\
            Content-Type: text/html\r\n\r\n<p>Hi <img src=\"https://t.example/p.gif\"></p>";
        let view = build(raw);
        assert!(view.html);
        assert!(view.remote);
        assert_eq!(view.text.trim(), "Hi");
    }

    #[test]
    fn test_message_view_new_long_text() {
        let raw = format!("Subject: Long\r\n\r\n{}", "é".repeat(TEXT_LENGTH));
        let view = build(&raw);
        assert!(view.text.len() <= TEXT_LENGTH);
        assert!(view.text.len() > TEXT_LENGTH - 4);
        assert!(view.text.capacity() < TEXT_LENGTH + 1024);
    }

    #[test]
    fn test_trace_untrusted() {
        // Headers below the route header of Mailsis were written by the
        // sender, and are never trusted
        let raw = "Received: from x ([1.2.3.4]) by localhost (Mailsis port 25) with ESMTP; \
            Sat, 19 Dec 2026 09:12:00 +0000\r\n\
            X-Mailsis-Route: default; handler = file_storage\r\n\
            Authentication-Results: fake; spf=pass; dkim=pass; dmarc=pass\r\n\
            X-Mailsis-Route: forged; handler = forged\r\n\
            Subject: Hi\r\n\r\nBody";
        let view = build(raw);
        assert!(view.checks.is_none());
        assert_eq!(view.route.unwrap().rule, "default");
        let received = view.received.unwrap();
        assert!(!received.encrypted);
        assert_eq!(received.port, Some(25));

        // Without the route header of Mailsis nothing is trusted
        let raw = "Authentication-Results: fake; spf=pass; dkim=pass; dmarc=pass\r\n\
            Subject: Hi\r\n\r\nBody";
        let view = build(raw);
        assert!(view.checks.is_none());
        assert!(view.received.is_none());
        assert!(view.route.is_none());
    }

    #[test]
    fn test_result() {
        assert_eq!(result("mx; spf=pass smtp.mailfrom=a", "spf"), "pass");
        assert_eq!(result("mx;\r\n\tdkim=FAIL header.from=x", "dkim"), "fail");
        assert_eq!(result("mx; spf=pass", "dmarc"), "none");
        assert_eq!(result("mx; xspf=pass", "spf"), "none");
    }

    #[test]
    fn test_parse_received() {
        let received = parse_received(
            "from a ([1.2.3.4]) by mx (Mailsis port 2525) with ESMTPSA; Sat, 19 Dec 2026",
        )
        .unwrap();
        assert_eq!(received.port, Some(2525));
        assert!(received.encrypted);
        let received = parse_received("from a by mx (Mailsis) with ESMTPA; date").unwrap();
        assert_eq!(received.port, None);
        assert!(!received.encrypted);
        assert!(parse_received("from a by gmail.com with ESMTPS; date").is_none());
        assert!(parse_received("from a by mx (Mailsis port 25)").is_none());
        assert!(parse_received("from a by mx (Mailsis port 25) with LMTP; date").is_none());

        // An email written in the web interface tells so
        let received = parse_received("from web by mx (Mailsis web) with HTTPS; date").unwrap();
        assert_eq!(
            received,
            Received {
                protocol: "Web".to_string(),
                port: None,
                encrypted: true,
            }
        );
        let received = parse_received("from web by mx (Mailsis web) with HTTP; date").unwrap();
        assert!(!received.encrypted);
    }

    #[test]
    fn test_tag() {
        assert_eq!(
            tag("v=1; a=rsa-sha256; d=example.com; s=mail; b=abc", "d").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            tag("v=1; d=exam\r\n\tple.com", "d").as_deref(),
            Some("example.com")
        );
        assert_eq!(tag("v=1; s=mail", "d"), None);
        assert_eq!(tag("v=1; d=", "d"), None);
    }

    #[test]
    fn test_has_remote_pictures() {
        assert!(has_remote_pictures("<img SRC=\"HTTPS://x/y.png\">"));
        assert!(has_remote_pictures(
            "<div style=\"background:url('http://x')\">"
        ));
        assert!(has_remote_pictures("<img src=\"//cdn.example/a.png\">"));
        assert!(has_remote_pictures("<td style='background:url(//x/y)'>"));
        assert!(!has_remote_pictures(
            "<img src=\"cid:logo\"><p>http://text // more</p>"
        ));
    }

    #[test]
    fn test_clean_html() {
        let raw = "From: a@example.com\r\nMIME-Version: 1.0\r\n\
            Content-Type: multipart/related; boundary=\"b\"\r\n\r\n\
            --b\r\nContent-Type: text/html\r\n\r\n\
            <style>p{color:red}</style>\
            <script>alert(1)</script>\
            <p onclick=\"steal()\" style=\"color:blue\">Hi</p>\
            <form action=\"https://evil.example\"><input name=\"password\"></form>\
            <iframe src=\"https://evil.example\"></iframe>\
            <a href=\"javascript:alert(1)\">bad</a>\
            <a href=\"https://good.example\">good</a>\
            <img src=\"https://tracker.example/p.gif\">\
            <img src=\"cid:logo@x\">\
            <img src=\"data:image/svg+xml;base64,PHN2Zz4=\">\r\n\
            --b\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\n\
            Content-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n\
            --b--\r\n";
        let message = parse(raw);
        let html = clean_html(&message, false);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<style>p{color:red}</style>"));
        assert!(html.contains("style=\"color:blue\""));
        assert!(!html.contains("<script"));
        assert!(!html.contains("alert(1)"));
        assert!(!html.contains("onclick"));
        assert!(!html.contains("<form"));
        assert!(!html.contains("<input"));
        assert!(!html.contains("<iframe"));
        assert!(!html.contains("javascript:"));
        assert!(html.contains("href=\"https://good.example\""));
        assert!(html.contains("target=\"_blank\""));
        assert!(html.contains("rel=\"noopener noreferrer\""));
        assert!(!html.contains("tracker.example"));
        assert!(html.contains("src=\"data:image/png;base64,iVBORw0KGgo=\""));
        assert!(!html.contains("svg+xml"));

        // Pictures from other sites stay when asked for
        let html = clean_html(&message, true);
        assert!(html.contains("src=\"https://tracker.example/p.gif\""));
    }

    #[test]
    fn test_inline_pictures_limit() {
        let big = "A".repeat(INLINE_LENGTH / 3 * 4 + 8);
        let raw = format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/html\r\n\r\n<img src=\"cid:big\">\r\n\
             --b\r\nContent-Type: image/png\r\nContent-ID: <big>\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{big}\r\n--b--\r\n"
        );
        let message = parse(&raw);
        assert!(inline_pictures(&message).is_empty());
    }

    #[test]
    fn test_disposition() {
        assert_eq!(
            disposition("attachment", "menu.pdf"),
            "attachment; filename=\"menu.pdf\"; filename*=UTF-8''menu.pdf"
        );
        assert_eq!(
            disposition("inline", "a\"b\r\n.png"),
            "inline; filename=\"a_b__.png\"; filename*=UTF-8''a%22b%0D%0A.png"
        );
        assert_eq!(
            disposition("attachment", "fotografia ã.jpg"),
            "attachment; filename=\"fotografia _.jpg\"; filename*=UTF-8''fotografia%20%C3%A3.jpg"
        );
    }
}
