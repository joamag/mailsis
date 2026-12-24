//! SPF, DKIM, and DMARC verification for incoming emails.
//!
//! Checks each message against the sender's published DNS policies and
//! prepends an `Authentication-Results` header with the outcome. Results
//! are informational, unless the transformer is told to refuse the messages
//! that fail DMARC when the domain of their sender asks for that.
//! Feature-gated behind `email-auth`.

use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    time::{Duration, Instant},
};

use mail_auth::{
    common::{parse::TxtRecordParser, resolver::UnwrapTxtRecord},
    dmarc::{verify::DmarcParameters, Dmarc, Policy},
    hickory_resolver::proto::op::ResponseCode,
    spf::{verify::SpfParameters, Spf},
    AuthenticatedMessage, DkimOutput, DkimResult, DmarcOutput, DmarcResult, Error,
    MessageAuthenticator, Parameters, ResolverCache, SpfOutput, SpfResult, Txt,
};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::{EmailMessage, HandlerError, MessageTransformer, SenderChecks, TransformFuture};

/// Time each of the checks has, as the sender chooses the servers they ask.
const CHECK_TIME: Duration = Duration::from_secs(15);

/// Most DKIM signatures checked of the domain of the sender, and as many of
/// other domains.
const SIGNATURES: usize = 5;

/// Records that answer in place of the DNS, for the tests to give.
#[derive(Default)]
struct Records(Option<HashMap<String, Txt>>);

impl ResolverCache<String, Txt> for Records {
    fn get<Q>(&self, name: &Q) -> Option<Txt>
    where
        String: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let missing = || Txt::Error(Error::DnsRecordNotFound(ResponseCode::NXDomain));
        let records = self.0.as_ref()?;
        Some(records.get(name).cloned().unwrap_or_else(missing))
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

/// Transformer that verifies SPF, DKIM, and DMARC authentication for incoming emails.
///
/// An `Authentication-Results` header is prepended to the message and the results
/// are logged. Messages are only refused by [`with_reject`](Self::with_reject).
pub struct EmailAuthTransformer {
    /// The authserv-id used in the Authentication-Results header (typically the server hostname).
    authserv_id: String,
    /// DNS resolver/authenticator for performing verification lookups.
    authenticator: MessageAuthenticator,
    /// Records looked up before asking the DNS.
    records: Records,
    /// Whether the messages that fail DMARC are refused when their sender asks for that.
    reject: bool,
}

impl EmailAuthTransformer {
    /// Creates a new [`EmailAuthTransformer`] with the given authserv-id.
    ///
    /// Initializes a DNS resolver from the system configuration,
    /// falling back to Cloudflare DNS-over-TLS if system config is unavailable.
    pub async fn new(authserv_id: String) -> Self {
        let authenticator = MessageAuthenticator::new_system_conf().unwrap_or_else(|_| {
            warn!("Failed to load system DNS config, falling back to Cloudflare TLS");
            MessageAuthenticator::new_cloudflare_tls()
                .expect("Failed to create Cloudflare TLS resolver")
        });
        info!(authserv_id = %authserv_id, "Email auth transformer initialized");
        Self {
            authserv_id,
            authenticator,
            records: Records::default(),
            reject: false,
        }
    }

    /// Sets whether the messages that fail DMARC are refused when the domain
    /// of their sender asks for that.
    pub fn with_reject(mut self, reject: bool) -> Self {
        self.reject = reject;
        self
    }

    /// Checks who sent a message, from the client at `client_ip`.
    async fn check(&self, message: &EmailMessage, client_ip: IpAddr) -> SenderChecks {
        let helo_domain = message.helo_domain.as_deref().unwrap_or("unknown");

        // A bounce has no sender, and is checked by the greeting instead
        let from_domain = message
            .from
            .rsplit_once('@')
            .map_or(helo_domain, |(_, domain)| domain)
            .to_lowercase();

        // Use the original raw body to preserve the exact byte sequence the
        // sender signed.
        let mail_from = header_token(&message.from);
        let Some(authenticated_message) = AuthenticatedMessage::parse(message.original_raw())
        else {
            debug!("Failed to parse message for DKIM verification");
            let spf_output = self.verify_spf(message, client_ip, helo_domain).await;
            let spf_str = format_spf_result(spf_output.result());
            return SenderChecks {
                results: format!("spf={spf_str} smtp.mailfrom={mail_from};\r\n\tdkim=none"),
                refusal: None,
            };
        };

        // Check the signatures of the domain of the sender apart from the
        // others, which can't tell who sent the message
        let sender_domain = authenticated_message
            .froms()
            .iter()
            .find_map(|from| from.rsplit_once('@'))
            .map_or(String::new(), |(_, domain)| domain.to_string());
        let own = with_signatures(&authenticated_message, |domain| {
            is_aligned(domain, &sender_domain)
        });
        let others = with_signatures(&authenticated_message, |domain| {
            !is_aligned(domain, &sender_domain)
        });

        // Ask the DNS for everything at once, looking for the DMARC record on
        // its own too, as the library takes a failure of the DNS for no record
        let (spf_output, (own_output, own_late), (others_output, _), dmarc_record) = tokio::join!(
            self.verify_spf(message, client_ip, helo_domain),
            self.verify_dkim(&own),
            self.verify_dkim(&others),
            self.find_dmarc(&sender_domain),
        );
        let spf_str = format_spf_result(spf_output.result());
        info!(
            from = %message.from,
            client_ip = %client_ip,
            result = %spf_str,
            "SPF verification"
        );
        let outputs = || own_output.iter().chain(&others_output);
        let dkim_str = outputs()
            .find(|output| output.result() == &DkimResult::Pass)
            .or(outputs().next())
            .map_or("none", |output| format_dkim_result(output.result()));
        info!(
            from = %message.from,
            result = %dkim_str,
            "DKIM verification"
        );

        // DMARC verification (requires SPF + DKIM results)
        let dmarc_parameters = DmarcParameters::new(&own, &own_output, &from_domain, &spf_output)
            .with_domain_suffix_fn(organization);
        let dmarc_output = timeout(
            CHECK_TIME,
            self.authenticator
                .verify_dmarc(Parameters::new(dmarc_parameters).with_txt_cache(&self.records)),
        )
        .await
        .unwrap_or_else(|_| {
            let late = DmarcResult::TempError(Error::DnsError("timeout".to_string()));
            DmarcOutput::new(sender_domain.clone())
                .with_dkim_result(late.clone())
                .with_spf_result(late)
        });

        // Tell a check that failed from one that couldn't be made for now, only
        // where it could have passed for the domain of the sender
        let mut dmarc_str = dmarc_verdict(&dmarc_output);
        if dmarc_str == "fail"
            && (own_late
                || own_output.iter().any(|output| is_late(output.result()))
                || is_aligned(&from_domain, &sender_domain)
                    && self.is_spf_late(spf_output.result(), &from_domain).await)
        {
            dmarc_str = "temperror";
        }

        // The record is unknown when the DNS failed to give it, in either of the
        // two times it was looked for, which only matters to a message that
        // isn't shown to be from the domain
        let own_pass = own_output
            .iter()
            .any(|output| output.result() == &DkimResult::Pass)
            || is_aligned(&from_domain, &sender_domain) && spf_output.result() == SpfResult::Pass;
        let found = dmarc_output.dmarc_record().is_some();
        let unknown = dmarc_record
            .as_ref()
            .map_or(true, |domain| domain.is_some() && !found);
        if unknown && !own_pass && matches!(dmarc_str, "none" | "fail") {
            dmarc_str = "temperror";
        }
        info!(
            from = %message.from,
            domain = %sender_domain,
            result = %dmarc_str,
            "DMARC verification"
        );

        let several = authenticated_message.froms().iter().any(|from| {
            from.rsplit_once('@')
                .is_some_and(|(_, domain)| domain != sender_domain)
        });
        let refusal = if several {
            Some(HandlerError::Rejected(
                "Not accepted with senders of several domains".to_string(),
            ))
        } else {
            // The record of a domain above has a policy of its own for the ones
            // below that have none
            let own = matches!(&dmarc_record, Ok(Some(domain)) if *domain == sender_domain);
            let asked = match dmarc_output.dmarc_record() {
                Some(record) if !unknown => asks_rejection(record, own),
                _ => true,
            };
            asked.then(|| refusal(&sender_domain, dmarc_str)).flatten()
        };

        let header_domain = header_token(&sender_domain);
        SenderChecks {
            results: format!(
                "spf={spf_str} smtp.mailfrom={mail_from};\r\n\tdkim={dkim_str} header.from={header_domain};\r\n\tdmarc={dmarc_str} (p={:?}) header.from={header_domain}",
                dmarc_output.policy(),
            ),
            refusal,
        }
    }

    /// Verifies SPF for the sender of a message, or for the greeting when it
    /// has none.
    async fn verify_spf(
        &self,
        message: &EmailMessage,
        client_ip: IpAddr,
        helo_domain: &str,
    ) -> SpfOutput {
        let parameters =
            SpfParameters::verify_mail_from(client_ip, helo_domain, helo_domain, &message.from);
        let verification = self
            .authenticator
            .verify_spf(Parameters::new(parameters).with_txt_cache(&self.records));
        timeout(CHECK_TIME, verification).await.unwrap_or_else(|_| {
            SpfOutput::new(helo_domain.to_string()).with_result(SpfResult::TempError)
        })
    }

    /// Verifies the DKIM signatures of a message, telling also whether that
    /// took too long, in which case nothing is known of them.
    async fn verify_dkim<'a>(
        &'a self,
        message: &'a AuthenticatedMessage<'a>,
    ) -> (Vec<DkimOutput<'a>>, bool) {
        let verification = self
            .authenticator
            .verify_dkim(Parameters::new(message).with_txt_cache(&self.records));
        match timeout(CHECK_TIME, verification).await {
            Ok(outputs) => (outputs, false),
            Err(_) => (Vec::new(), true),
        }
    }

    /// Looks up a record of a type in the DNS.
    async fn lookup<T: TxtRecordParser + Into<Txt> + UnwrapTxtRecord>(
        &self,
        name: String,
    ) -> mail_auth::Result<()> {
        let lookup = self
            .authenticator
            .txt_lookup::<T>(name, Some(&self.records));
        match timeout(CHECK_TIME, lookup).await {
            Ok(result) => result.map(|_| ()),
            Err(_) => Err(Error::DnsError("timeout".to_string())),
        }
    }

    /// Tells whether SPF said nothing of a domain because the DNS failed.
    ///
    /// A record that isn't there is told apart from one that couldn't be read by
    /// looking it up again, and an invalid one is taken for the latter, as
    /// it may be another it includes that couldn't be read.
    async fn is_spf_late(&self, result: SpfResult, domain: &str) -> bool {
        match result {
            SpfResult::TempError | SpfResult::PermError => true,
            SpfResult::None => self
                .lookup::<Spf>(domain.to_string())
                .await
                .is_err_and(|error| is_dns_failure(&error)),
            _ => false,
        }
    }

    /// Finds the domain whose DMARC record is the one of the given domain, which
    /// is the domain itself or one above it, or nothing when there is none.
    ///
    /// Returns an error when the DNS failed to tell.
    async fn find_dmarc(&self, domain: &str) -> mail_auth::Result<Option<String>> {
        // Leave out the domains between a long one and its last 4 labels, as
        // the standard and the library do
        let labels: Vec<&str> = domain.split('.').collect();
        let above = (2..labels.len().min(5)).rev();
        let above = above.map(|count| labels[labels.len() - count..].join("."));
        let search = async {
            for name in std::iter::once(domain.to_string()).chain(above) {
                match self.lookup::<Dmarc>(format!("_dmarc.{name}")).await {
                    Ok(()) => return Ok(Some(name)),
                    Err(error) if is_dns_failure(&error) => return Err(error),
                    Err(_) => {}
                }
            }
            Ok(None)
        };
        timeout(CHECK_TIME, search)
            .await
            .unwrap_or_else(|_| Err(Error::DnsError("timeout".to_string())))
    }
}

impl MessageTransformer for EmailAuthTransformer {
    fn transform<'a>(&'a self, message: &'a mut EmailMessage) -> TransformFuture<'a> {
        Box::pin(async move {
            let client_ip = match message.client_ip {
                Some(ip) => ip,
                None => {
                    debug!("No client IP available, skipping email auth checks");
                    return;
                }
            };

            let checks = message.checks.clone();
            let checks = checks.get_or_init(|| self.check(message, client_ip)).await;
            if self.reject {
                message.refused = checks.refusal.clone();
            }
            let auth_value = format!("{};\r\n\t{}", self.authserv_id, checks.results);
            message.prepend_header("Authentication-Results", &auth_value);
        })
    }

    fn name(&self) -> &str {
        "email_auth"
    }
}

/// Returns the domain that an organization registered, such as `example.co.uk`
/// for `mail.example.co.uk`, from the list of the public suffixes.
fn organization(domain: &str) -> &str {
    psl::domain_str(domain).unwrap_or(domain)
}

/// Tells whether two domains are of the same organization, as the relaxed
/// alignment of DMARC asks for.
fn is_aligned(domain: &str, sender_domain: &str) -> bool {
    organization(&domain.to_lowercase()) == organization(&sender_domain.to_lowercase())
}

/// Returns a message with only the first valid DKIM signatures of the domains
/// that match.
fn with_signatures<'a>(
    message: &AuthenticatedMessage<'a>,
    matches: impl Fn(&str) -> bool,
) -> AuthenticatedMessage<'a> {
    let mut message = message.clone();
    message
        .dkim_headers
        .retain(|header| matches!(&header.header, Ok(signature) if matches(&signature.d)));
    message.dkim_headers.truncate(SIGNATURES);
    message
}

/// Tells whether an error comes from the DNS not working, rather than from a
/// record that isn't there.
fn is_dns_failure(error: &Error) -> bool {
    match error {
        Error::DnsError(_) => true,
        Error::DnsRecordNotFound(code) => {
            !matches!(code, ResponseCode::NXDomain | ResponseCode::NoError)
        }
        _ => false,
    }
}

/// Tells whether a DKIM signature couldn't be checked for now.
fn is_late(result: &DkimResult) -> bool {
    match result {
        DkimResult::TempError(_) => true,
        DkimResult::PermError(error) | DkimResult::Neutral(error) | DkimResult::Fail(error) => {
            is_dns_failure(error)
        }
        _ => false,
    }
}

/// Returns an address or domain given by the sender without the characters
/// that would add results of its own to the header.
fn header_token(value: &str) -> String {
    value
        .chars()
        .filter(|char| char.is_ascii_graphic() && !matches!(char, ';' | '(' | ')' | '"' | '='))
        .collect()
}

/// Returns the DMARC result of a message, which passes when either SPF or DKIM
/// passes for the domain of its sender.
fn dmarc_verdict(output: &DmarcOutput) -> &'static str {
    let results = [output.dkim_result(), output.spf_result()];
    if results.contains(&&DmarcResult::Pass) {
        return "pass";
    }
    if let Some(result) = results.iter().find(|result| {
        matches!(
            result,
            DmarcResult::TempError(_) | DmarcResult::PermError(_)
        )
    }) {
        return format_dmarc_result(result);
    }
    match output.dmarc_record() {
        Some(_) => "fail",
        None => "none",
    }
}

/// Returns why a message with the given DMARC result is refused where the ones
/// that fail are, or nothing when it is taken in.
///
/// A message that couldn't be checked for now is refused for now too, so that
/// it is sent again.
fn refusal(domain: &str, result: &str) -> Option<HandlerError> {
    let domain = header_token(domain);
    match result {
        "fail" => Some(HandlerError::Rejected(format!(
            "Not accepted due to the DMARC policy of {domain}"
        ))),
        "temperror" => Some(HandlerError::Connection(format!(
            "Failed to check the sender from {domain}"
        ))),
        _ => None,
    }
}

/// Tells whether a DMARC record asks for the messages that fail to be refused,
/// all of them, whether it is the domain's `own` or of one above it.
fn asks_rejection(record: &Dmarc, own: bool) -> bool {
    let policy = if own { record.p } else { record.sp };
    policy == Policy::Reject && record.pct == 100 && !record.t
}

fn format_spf_result(result: SpfResult) -> &'static str {
    match result {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::None => "none",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
    }
}

fn format_dkim_result(result: &DkimResult) -> &'static str {
    match result {
        DkimResult::Pass => "pass",
        DkimResult::Fail(_) => "fail",
        DkimResult::Neutral(_) => "neutral",
        DkimResult::None => "none",
        DkimResult::TempError(_) => "temperror",
        DkimResult::PermError(_) => "permerror",
    }
}

fn format_dmarc_result(result: &DmarcResult) -> &'static str {
    match result {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    use mail_auth::{
        common::{
            crypto::{RsaKey, Sha256},
            headers::HeaderWriter,
            verify::DomainKey,
        },
        dkim::DkimSigner,
    };
    use rustls::pki_types::{pem::PemObject, PrivateKeyDer};

    use super::*;
    use crate::get_crate_root;

    /// The public key of `certs/server.key.pem`, which signs in these tests.
    const PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxXTgLS5sxqj2FRwNYrSgMxZAfA04FwTVe1ykFwey3jt9CWamyJkDQaZv0t6rcfqy8db34VVaJ5uFHTMUYd9Z52dMArTXre1BOznDMCi+kt7DHZUpFN0s+UunJTc/tf11s7AQ//tn8brjaAAPyYC9SmsDgy71Iw8OaqEqYp0EsSmnqavpSCVRclv4SOOKT1v7ZTaj87dasGVNeosLwplzLNkpn80s03ChfIl7bN8MzbWycDpr6kT3FRcrQwmkeSg1bl+6HU8lgVdvFTMizjf4GfexNbTMr+FScv88D+C8SlAYEPjnhfsiZBtUSYgDm0NoPHb2zitIIxYVYrox2CbUQQIDAQAB";

    /// Address of the client that the SPF records of these tests allow.
    const ALLOWED: &str = "203.0.113.5";

    /// Creates a transformer that refuses messages, and that finds the given
    /// records alone in the DNS.
    async fn strict_transformer(records: &[(&str, Txt)]) -> EmailAuthTransformer {
        let mut transformer = EmailAuthTransformer::new("mx.local".to_string())
            .await
            .with_reject(true);
        transformer.records = Records(Some(
            records
                .iter()
                .map(|(name, record)| (format!("{name}."), record.clone()))
                .collect(),
        ));
        transformer
    }

    fn spf(text: &str) -> Txt {
        Txt::Spf(Arc::new(Spf::parse(text.as_bytes()).unwrap()))
    }

    fn dmarc(text: &str) -> Txt {
        Txt::Dmarc(record(text))
    }

    fn record(text: &str) -> Arc<Dmarc> {
        Arc::new(Dmarc::parse(text.as_bytes()).unwrap())
    }

    /// Returns the answer of a DNS server that is not working.
    fn failure() -> Txt {
        Txt::Error(Error::DnsRecordNotFound(ResponseCode::ServFail))
    }

    /// Signs a message with DKIM as a domain.
    fn sign(domain: &str, raw: &str) -> String {
        let path = get_crate_root()
            .unwrap()
            .join("certs")
            .join("server.key.pem");
        let key = PrivateKeyDer::from_pem_file(path).unwrap();
        let signature = DkimSigner::from_key(RsaKey::<Sha256>::from_key_der(key).unwrap())
            .domain(domain)
            .selector("mail")
            .headers(["From", "Subject"])
            .sign(raw.as_bytes())
            .unwrap();
        format!("{}{raw}", signature.to_header())
    }

    /// Checks a message sent from `sender`, returning its DMARC result and why
    /// it is refused.
    async fn check(
        transformer: &EmailAuthTransformer,
        sender: &str,
        client_ip: &str,
        raw: &str,
    ) -> (String, Option<HandlerError>) {
        let mut message = EmailMessage::from_raw(sender, "rcpt@example.com", raw);
        message.client_ip = Some(client_ip.parse().unwrap());
        transformer.transform(&mut message).await;
        let results = message.header("Authentication-Results").unwrap();
        let start = results.find("dmarc=").unwrap() + "dmarc=".len();
        let result = results[start..].split(' ').next().unwrap().to_string();
        (result, message.refused)
    }

    fn rejected(domain: &str) -> Option<HandlerError> {
        Some(HandlerError::Rejected(format!(
            "Not accepted due to the DMARC policy of {domain}"
        )))
    }

    fn deferred(domain: &str) -> Option<HandlerError> {
        Some(HandlerError::Connection(format!(
            "Failed to check the sender from {domain}"
        )))
    }

    #[tokio::test]
    async fn test_check_aligned() {
        let key = Txt::from(
            DomainKey::parse(format!("v=DKIM1; k=rsa; p={PUBLIC_KEY}").as_bytes()).unwrap(),
        );
        let transformer = strict_transformer(&[
            ("shop.example", spf("v=spf1 ip4:203.0.113.5 -all")),
            ("bounce.shop.example", spf("v=spf1 ip4:203.0.113.5 -all")),
            ("_dmarc.shop.example", dmarc("v=DMARC1; p=reject")),
            ("mail._domainkey.shop.example", key.clone()),
            ("mail._domainkey.lists.example", key),
        ])
        .await;

        // Either check is enough, for any domain of the organization, however
        // it is written
        let raw = "From: News <news@shop.example>\r\nSubject: Hi\r\n\r\nBody\r\n";
        let nested = "From: News <news@eu.shop.example>\r\nSubject: Hi\r\n\r\nBody\r\n";
        let relayed = "198.51.100.7";
        for (sender, client_ip, raw) in [
            ("news@shop.example", ALLOWED, raw.to_string()),
            ("news@Shop.Example", ALLOWED, raw.to_string()),
            ("x@bounce.shop.example", ALLOWED, raw.to_string()),
            ("list@lists.example", relayed, sign("shop.example", raw)),
            ("list@lists.example", relayed, sign("shop.example", nested)),
            ("", relayed, sign("shop.example", raw)),
            (
                "list@lists.example",
                relayed,
                sign("lists.example", &sign("shop.example", raw)),
            ),
        ] {
            let outcome = check(&transformer, sender, client_ip, &raw).await;
            assert_eq!(outcome, ("pass".to_string(), None), "{sender}: {raw}");
        }

        // The signature or address of somebody else is not
        for (sender, client_ip, raw) in [
            ("x@evil.example", relayed, raw.to_string()),
            ("news@shop.example", relayed, raw.to_string()),
            ("x@lists.example", relayed, sign("lists.example", raw)),
            (
                "x@evil.example",
                relayed,
                sign("shop.example", raw).replace("Hi", "Ho"),
            ),
        ] {
            let outcome = check(&transformer, sender, client_ip, &raw).await;
            assert_eq!(outcome, ("fail".to_string(), rejected("shop.example")));
        }
    }

    #[tokio::test]
    async fn test_check_several_senders() {
        let transformer = strict_transformer(&[
            ("evil.example", spf("v=spf1 ip4:203.0.113.5 -all")),
            ("_dmarc.shop.example", dmarc("v=DMARC1; p=reject")),
        ])
        .await;
        let refused = Some(HandlerError::Rejected(
            "Not accepted with senders of several domains".to_string(),
        ));
        for from in [
            "From: ceo@shop.example, x@evil.example",
            "From: x@evil.example, ceo@shop.example",
            "From: x@evil.example\r\nFrom: ceo@shop.example",
            "From: ceo@shop.example\r\nFrom: x@evil.example",
        ] {
            let raw = format!("{from}\r\nSubject: Hi\r\n\r\nBody\r\n");
            let (_, refusal) = check(&transformer, "x@evil.example", ALLOWED, &raw).await;
            assert_eq!(refusal, refused, "{from}");
        }

        // Several people of a domain are one sender
        let raw = "From: a@evil.example, b@evil.example\r\nSubject: Hi\r\n\r\nBody\r\n";
        let (_, refusal) = check(&transformer, "x@evil.example", ALLOWED, raw).await;
        assert_eq!(refusal, None);
    }

    #[tokio::test]
    async fn test_check_late() {
        let transformer = strict_transformer(&[
            (
                "silent.example",
                Txt::Error(Error::DnsError("timeout".to_string())),
            ),
            ("mail._domainkey.silent.example", failure()),
            ("_dmarc.shop.example", dmarc("v=DMARC1; p=reject")),
            ("late.example", failure()),
            ("_dmarc.late.example", dmarc("v=DMARC1; p=reject")),
            ("nested.example", spf("v=spf1 include:late.example -all")),
            ("_dmarc.nested.example", dmarc("v=DMARC1; p=reject")),
            ("mail._domainkey.signed.example", failure()),
            ("_dmarc.signed.example", dmarc("v=DMARC1; p=reject")),
            ("_dmarc.lax.example", dmarc("v=DMARC1; p=none")),
            ("lax.example", failure()),
            (
                "_dmarc.lost.example",
                Txt::Error(Error::DnsError("timeout".to_string())),
            ),
            ("_dmarc.failed.example", failure()),
            ("proven.example", spf("v=spf1 ip4:203.0.113.5 -all")),
            ("_dmarc.proven.example", failure()),
        ])
        .await;
        let raw = |domain: &str| format!("From: a@{domain}\r\nSubject: Hi\r\n\r\nBody\r\n");

        // A domain that can't be looked up, chosen by the sender, doesn't get a
        // forged message in
        let forged = raw("shop.example");
        for (sender, raw) in [
            ("x@silent.example", forged.clone()),
            ("x@evil.example", sign("silent.example", &forged)),
        ] {
            let outcome = check(&transformer, sender, ALLOWED, &raw).await;
            assert_eq!(outcome, ("fail".to_string(), rejected("shop.example")));
        }

        // The message of a domain that can't be looked up for now is asked for
        // again, rather than refused for good
        for domain in [
            "late.example",
            "nested.example",
            "lost.example",
            "failed.example",
        ] {
            let sender = format!("a@{domain}");
            let outcome = check(&transformer, &sender, ALLOWED, &raw(domain)).await;
            assert_eq!(outcome, ("temperror".to_string(), deferred(domain)));
        }
        let signed = sign("signed.example", &raw("signed.example"));
        let outcome = check(&transformer, "x@evil.example", ALLOWED, &signed).await;
        assert_eq!(
            outcome,
            ("temperror".to_string(), deferred("signed.example"))
        );

        // A message that is from the domain anyway needs no record
        let raw_proven = raw("proven.example");
        let outcome = check(&transformer, "a@proven.example", ALLOWED, &raw_proven).await;
        assert_eq!(outcome, ("none".to_string(), None));

        // Nor is it asked for when its domain wouldn't have it refused
        let outcome = check(&transformer, "a@lax.example", ALLOWED, &raw("lax.example")).await;
        assert_eq!(outcome, ("temperror".to_string(), None));
    }

    #[tokio::test]
    async fn test_check_shared() {
        let transformer = strict_transformer(&[
            ("shop.example", spf("v=spf1 ip4:203.0.113.5 -all")),
            ("_dmarc.shop.example", dmarc("v=DMARC1; p=reject")),
        ])
        .await;
        let raw = "From: a@shop.example\r\n\r\nBody\r\n";
        let mut first = EmailMessage::from_raw("a@shop.example", "b@example.com", raw);
        first.client_ip = Some(ALLOWED.parse().unwrap());
        transformer.transform(&mut first).await;

        // The other recipients get the same results, without checking again
        let mut second = EmailMessage::from_raw("a@shop.example", "c@example.com", raw);
        second.client_ip = Some("198.51.100.7".parse().unwrap());
        second.checks = first.checks.clone();
        transformer.transform(&mut second).await;
        assert_eq!(second.refused, None);
        assert_eq!(
            second.header("Authentication-Results"),
            first.header("Authentication-Results")
        );
    }

    #[tokio::test]
    async fn test_check_policy() {
        let transformer = strict_transformer(&[
            ("_dmarc.shop.example", dmarc("v=DMARC1; p=reject; sp=none")),
            ("_dmarc.own.shop.example", dmarc("v=DMARC1; p=reject")),
            ("_dmarc.lax.example", dmarc("v=DMARC1; p=none; sp=reject")),
            (
                "_dmarc.own.lax.example",
                dmarc("v=DMARC1; p=none; sp=reject"),
            ),
            ("_dmarc.broken.example", failure()),
            ("_dmarc.lost.shop.example", failure()),
        ])
        .await;

        // The policy for the subdomains is only for the ones without a record
        for (domain, expected) in [
            ("shop.example", rejected("shop.example")),
            ("eu.shop.example", None),
            ("own.shop.example", rejected("own.shop.example")),
            ("lax.example", None),
            ("eu.lax.example", rejected("eu.lax.example")),
            ("own.lax.example", None),
            ("free.example", None),
            // A record that the DNS fails to give may be the one that counts
            ("eu.broken.example", deferred("eu.broken.example")),
            ("lost.shop.example", deferred("lost.shop.example")),
        ] {
            let raw = format!("From: a@{domain}\r\n\r\nBody\r\n");
            let (_, refusal) = check(&transformer, "x@evil.example", ALLOWED, &raw).await;
            assert_eq!(refusal, expected, "{domain}");
        }
    }

    #[tokio::test]
    async fn test_find_dmarc() {
        let transformer = strict_transformer(&[
            ("_dmarc.shop.example", dmarc("v=DMARC1; p=reject")),
            ("_dmarc.d.e.f.shop.example", dmarc("v=DMARC1; p=reject")),
            ("_dmarc.broken.example", failure()),
        ])
        .await;
        for (domain, expected) in [
            ("shop.example", Some("shop.example")),
            ("eu.shop.example", Some("shop.example")),
            // The ones between a long domain and its last 4 labels are left out
            ("a.b.c.d.e.f.shop.example", Some("shop.example")),
            ("other.example", None),
            ("", None),
        ] {
            let found = transformer.find_dmarc(domain).await.unwrap();
            assert_eq!(found.as_deref(), expected, "{domain}");
        }
        assert!(transformer.find_dmarc("eu.broken.example").await.is_err());
    }

    #[test]
    fn test_asks_rejection() {
        for (text, own, expected) in [
            ("v=DMARC1; p=reject", true, true),
            ("v=DMARC1; p=reject", false, true),
            ("v=DMARC1; p=quarantine", true, false),
            ("v=DMARC1; p=none", true, false),
            ("v=DMARC1; p=reject; pct=10", true, false),
            ("v=DMARC1; p=reject; t=y", true, false),
            ("v=DMARC1; p=reject; sp=none", true, true),
            ("v=DMARC1; p=reject; sp=none", false, false),
            ("v=DMARC1; p=none; sp=reject", true, false),
            ("v=DMARC1; p=none; sp=reject", false, true),
        ] {
            assert_eq!(asks_rejection(&record(text), own), expected, "{text} {own}");
        }
    }

    #[test]
    fn test_organization() {
        assert_eq!(organization("example.com"), "example.com");
        assert_eq!(organization("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(organization("com"), "com");
        assert!(is_aligned("Bounce.Example.com", "example.com"));
        assert!(!is_aligned("example.co.uk", "other.co.uk"));
        assert!(!is_aligned("example.com", ""));
    }

    #[test]
    fn test_with_signatures() {
        let mut raw = "From: a@shop.example\r\nSubject: Hi\r\n\r\nBody\r\n".to_string();
        for _ in 0..SIGNATURES + 2 {
            raw = sign("evil.example", &raw);
        }
        let raw = format!("DKIM-Signature: nonsense\r\n{}", sign("shop.example", &raw));
        let message = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
        let count = |domain: &str| {
            with_signatures(&message, |found| found == domain)
                .dkim_headers
                .len()
        };

        // However many others there are, the one of the sender is checked
        assert_eq!(count("shop.example"), 1);
        assert_eq!(count("evil.example"), SIGNATURES);
        assert_eq!(count("other.example"), 0);
    }

    #[test]
    fn test_is_late() {
        assert!(is_late(&DkimResult::TempError(Error::DnsError(
            "timeout".to_string()
        ))));
        assert!(is_late(&DkimResult::PermError(Error::DnsRecordNotFound(
            ResponseCode::ServFail
        ))));
        assert!(!is_late(&DkimResult::PermError(Error::DnsRecordNotFound(
            ResponseCode::NXDomain
        ))));
        assert!(!is_late(&DkimResult::Fail(Error::FailedVerification)));
        assert!(!is_late(&DkimResult::Pass));
    }

    #[test]
    fn test_header_token() {
        assert_eq!(header_token("ana+x@example.com"), "ana+x@example.com");
        assert_eq!(
            header_token("a;dkim=pass;\r\n\tdmarc=pass (p) \"@evil.example"),
            "adkimpassdmarcpassp@evil.example"
        );
    }

    #[test]
    fn test_dmarc_verdict() {
        let failed = || DmarcResult::Fail(Error::NotAligned);
        let output = DmarcOutput::default;
        let record = record("v=DMARC1; p=reject");

        // Either check is enough to pass
        for (dkim, spf) in [
            (DmarcResult::Pass, failed()),
            (failed(), DmarcResult::Pass),
            (DmarcResult::Pass, DmarcResult::None),
        ] {
            let output = output()
                .with_dkim_result(dkim)
                .with_spf_result(spf)
                .with_record(record.clone());
            assert_eq!(dmarc_verdict(&output), "pass");
        }

        // Nothing that passes is a failure, once the domain has a record
        assert_eq!(dmarc_verdict(&output()), "none");
        let unproven = output().with_record(record);
        assert_eq!(dmarc_verdict(&unproven), "fail");
        let unaligned = unproven.with_spf_result(failed());
        assert_eq!(dmarc_verdict(&unaligned), "fail");

        // A record that couldn't be looked up leaves it untold
        let late = DmarcResult::TempError(Error::DnsError("timeout".to_string()));
        let unknown = output()
            .with_dkim_result(late.clone())
            .with_spf_result(late);
        assert_eq!(dmarc_verdict(&unknown), "temperror");
    }

    #[test]
    fn test_format_spf_result() {
        assert_eq!(format_spf_result(SpfResult::Pass), "pass");
        assert_eq!(format_spf_result(SpfResult::Fail), "fail");
        assert_eq!(format_spf_result(SpfResult::SoftFail), "softfail");
        assert_eq!(format_spf_result(SpfResult::Neutral), "neutral");
        assert_eq!(format_spf_result(SpfResult::None), "none");
        assert_eq!(format_spf_result(SpfResult::TempError), "temperror");
        assert_eq!(format_spf_result(SpfResult::PermError), "permerror");
    }

    #[test]
    fn test_format_dkim_result() {
        assert_eq!(format_dkim_result(&DkimResult::Pass), "pass");
        assert_eq!(
            format_dkim_result(&DkimResult::Fail(mail_auth::Error::FailedVerification)),
            "fail"
        );
        assert_eq!(
            format_dkim_result(&DkimResult::Neutral(mail_auth::Error::RevokedPublicKey)),
            "neutral"
        );
        assert_eq!(format_dkim_result(&DkimResult::None), "none");
        assert_eq!(
            format_dkim_result(&DkimResult::TempError(mail_auth::Error::DnsError(
                "timeout".to_string()
            ))),
            "temperror"
        );
        assert_eq!(
            format_dkim_result(&DkimResult::PermError(mail_auth::Error::ParseError)),
            "permerror"
        );
    }

    #[test]
    fn test_format_dmarc_result() {
        assert_eq!(format_dmarc_result(&DmarcResult::Pass), "pass");
        assert_eq!(
            format_dmarc_result(&DmarcResult::Fail(mail_auth::Error::NotAligned)),
            "fail"
        );
        assert_eq!(
            format_dmarc_result(&DmarcResult::TempError(mail_auth::Error::DnsError(
                "timeout".to_string()
            ))),
            "temperror"
        );
        assert_eq!(
            format_dmarc_result(&DmarcResult::PermError(mail_auth::Error::ParseError)),
            "permerror"
        );
        assert_eq!(format_dmarc_result(&DmarcResult::None), "none");
    }

    #[tokio::test]
    async fn test_transformer_name() {
        let transformer = EmailAuthTransformer::new("mail.example.com".to_string()).await;
        assert_eq!(transformer.name(), "email_auth");
    }

    #[tokio::test]
    async fn test_skip_without_client_ip() {
        let transformer = EmailAuthTransformer::new("mail.example.com".to_string()).await;
        let original_body = "Subject: Test\r\n\r\nHello";
        let mut message =
            EmailMessage::from_raw("sender@example.com", "rcpt@example.com", original_body);

        transformer.transform(&mut message).await;

        assert_eq!(message.raw_text(), original_body);
    }

    #[tokio::test]
    async fn test_skip_preserves_fields() {
        let transformer = EmailAuthTransformer::new("mail.example.com".to_string()).await;
        let mut message = EmailMessage::from_raw(
            "sender@example.com",
            "rcpt@example.com",
            "Subject: Preserve\r\n\r\nBody",
        );
        let original_from = message.from.clone();
        let original_to = message.to.clone();
        let original_id = message.message_id.clone();

        transformer.transform(&mut message).await;

        assert_eq!(message.from, original_from);
        assert_eq!(message.to, original_to);
        assert_eq!(message.message_id, original_id);
    }

    #[tokio::test]
    async fn test_adds_auth_results_header() {
        let transformer = EmailAuthTransformer::new("mail.test.local".to_string()).await;
        let mut message = EmailMessage::from_raw(
            "sender@example.com",
            "rcpt@example.com",
            "Subject: Test\r\n\r\nBody content",
        );
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        message.helo_domain = Some("localhost".to_string());

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message
            .raw_text()
            .starts_with("Authentication-Results: mail.test.local;"));
    }

    #[tokio::test]
    async fn test_auth_results_contains_spf() {
        let transformer = EmailAuthTransformer::new("mx.local".to_string()).await;
        let mut message = EmailMessage::from_raw(
            "sender@example.com",
            "rcpt@example.com",
            "Subject: Test\r\n\r\nBody",
        );
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        message.helo_domain = Some("localhost".to_string());

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message.raw_text().contains("spf="));
    }

    #[tokio::test]
    async fn test_preserves_original_body() {
        let transformer = EmailAuthTransformer::new("mx.local".to_string()).await;
        let original_body = "Subject: Hello\r\n\r\nOriginal body content here";
        let mut message =
            EmailMessage::from_raw("sender@example.com", "rcpt@example.com", original_body);
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message.raw_text().contains(original_body));
    }

    #[tokio::test]
    async fn test_missing_helo_domain() {
        let transformer = EmailAuthTransformer::new("mx.local".to_string()).await;
        let mut message = EmailMessage::from_raw(
            "sender@example.com",
            "rcpt@example.com",
            "Subject: Test\r\n\r\nBody",
        );
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message.raw_text().starts_with("Authentication-Results:"));
    }

    #[tokio::test]
    async fn test_plain_text_body() {
        let transformer = EmailAuthTransformer::new("mx.local".to_string()).await;
        let mut message =
            EmailMessage::from_raw("sender@example.com", "rcpt@example.com", "Just plain text");
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        message.helo_domain = Some("mail.example.com".to_string());

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message.raw_text().starts_with("Authentication-Results:"));
        assert!(message.raw_text().contains("spf="));
        assert!(message.raw_text().contains("dkim="));
        assert!(message.raw_text().ends_with("Just plain text"));
    }

    #[tokio::test]
    async fn test_authserv_id_in_header() {
        let transformer =
            EmailAuthTransformer::new("custom.authserv.example.org".to_string()).await;
        let mut message = EmailMessage::from_raw(
            "sender@example.com",
            "rcpt@example.com",
            "Subject: Test\r\n\r\nBody",
        );
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message.raw_text().contains("custom.authserv.example.org"));
    }

    #[tokio::test]
    async fn test_mime_body_full_results() {
        let transformer = EmailAuthTransformer::new("mx.local".to_string()).await;
        let mime_body = "From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: Test\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nBody content";
        let mut message =
            EmailMessage::from_raw("sender@example.com", "rcpt@example.com", mime_body);
        message.client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        message.helo_domain = Some("localhost".to_string());

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message
            .raw_text()
            .starts_with("Authentication-Results: mx.local;"));
        assert!(message.raw_text().contains("spf="));
        assert!(message.raw_text().contains("dkim="));
        assert!(message.raw_text().contains("dmarc="));
    }

    #[tokio::test]
    async fn test_ipv6_client_ip() {
        let transformer = EmailAuthTransformer::new("mx.local".to_string()).await;
        let mut message = EmailMessage::from_raw(
            "sender@example.com",
            "rcpt@example.com",
            "Subject: IPv6 Test\r\n\r\nBody",
        );
        message.client_ip = Some("::1".parse().unwrap());
        message.helo_domain = Some("localhost".to_string());

        transformer.transform(&mut message).await;
        message.rebuild();

        assert!(message.raw_text().starts_with("Authentication-Results:"));
    }
}
