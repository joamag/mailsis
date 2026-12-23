//! Recipient-based message routing for the SMTP pipeline.
//!
//! When an email arrives, the router decides which delivery handler should
//! process it by matching the recipient address against a prioritized list
//! of rules (exact address, domain, wildcard domain, catch-all). Unmatched
//! recipients fall through to a configurable default handler.

use std::{collections::HashMap, error::Error, path::Path, sync::Arc};

use tracing::info;

use crate::{
    handler::{HandlerResult, MessageHandler},
    transformer::MessageTransformer,
    EmailMessage, FileStorageHandler, HandlerConfig, MessageIdTransformer, RejectHandler,
    SmtpConfig, TransformerConfig,
};

/// Header that records which routing rule and handler took a message.
pub const ROUTE_HEADER: &str = "X-Mailsis-Route";

/// The type of match for a routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchType {
    /// Matches an exact email address (e.g. "admin@example.com").
    ExactAddress,
    /// Matches all users at a domain (e.g. "example.com").
    Domain,
    /// Matches all subdomains (e.g. "*.example.com").
    WildcardDomain,
    /// Matches any recipient (e.g. "*").
    CatchAll,
}

/// A single routing rule that maps a pattern to a handler.
pub struct RoutingRule {
    pub match_type: MatchType,
    pub pattern: String,
    pub handler: Arc<dyn MessageHandler>,
    pub transformers: Vec<Box<dyn MessageTransformer>>,
    pub auth_required: Option<bool>,
}

impl RoutingRule {
    /// Tests if this rule matches the given recipient address.
    pub fn matches(&self, address: &str) -> bool {
        matches_address(&self.match_type, &self.pattern, address)
    }
}

/// Tests if an address matches a pattern of the given match type.
///
/// Shared by the routing rules and by the rules that set the type of an
/// email from its sender.
pub fn matches_address(match_type: &MatchType, pattern: &str, address: &str) -> bool {
    match match_type {
        MatchType::ExactAddress => address.eq_ignore_ascii_case(pattern),
        MatchType::Domain => {
            if let Some(domain) = address.rsplit('@').next() {
                domain.eq_ignore_ascii_case(pattern)
            } else {
                false
            }
        }
        MatchType::WildcardDomain => {
            let wildcard = pattern.strip_prefix("*.").unwrap_or(pattern);
            if let Some(domain) = address.rsplit('@').next() {
                // Match the domain itself or any subdomain
                domain.eq_ignore_ascii_case(wildcard)
                    || domain
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{}", wildcard.to_ascii_lowercase()))
            } else {
                false
            }
        }
        MatchType::CatchAll => true,
    }
}

/// Routes incoming email messages to handlers based on recipient address rules.
///
/// Rules are evaluated in specificity order: exact address > domain > wildcard domain > catch-all.
/// If no rule matches, the default handler is used.
pub struct MessageRouter {
    rules: Vec<RoutingRule>,
    default_handler: Arc<dyn MessageHandler>,
    default_transformers: Vec<Box<dyn MessageTransformer>>,
}

impl std::fmt::Debug for MessageRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageRouter")
            .field("rules", &self.rules.len())
            .finish()
    }
}

impl MessageRouter {
    /// Creates a new [`MessageRouter`] with the given rules, default handler, and
    /// default transformers.
    ///
    /// Rules are automatically sorted by specificity (exact > domain > wildcard > catch-all).
    pub fn new(
        mut rules: Vec<RoutingRule>,
        default_handler: Arc<dyn MessageHandler>,
        default_transformers: Vec<Box<dyn MessageTransformer>>,
    ) -> Self {
        // Sort by specificity: ExactAddress first, then Domain, then WildcardDomain, then CatchAll
        rules.sort_by_key(|r| match r.match_type {
            MatchType::ExactAddress => 0,
            MatchType::Domain => 1,
            MatchType::WildcardDomain => 2,
            MatchType::CatchAll => 3,
        });
        Self {
            rules,
            default_handler,
            default_transformers,
        }
    }

    /// Resolves which handler should process a message for the given recipient.
    pub fn resolve(&self, recipient: &str) -> &Arc<dyn MessageHandler> {
        for rule in &self.rules {
            if rule.matches(recipient) {
                return &rule.handler;
            }
        }
        &self.default_handler
    }

    /// Resolves the transformers for a given recipient.
    ///
    /// Returns rule-specific transformers if the matching rule defines them,
    /// otherwise falls back to the default transformers.
    fn resolve_transformers(&self, recipient: &str) -> &[Box<dyn MessageTransformer>] {
        for rule in &self.rules {
            if rule.matches(recipient) {
                if !rule.transformers.is_empty() {
                    return &rule.transformers;
                }
                return &self.default_transformers;
            }
        }
        &self.default_transformers
    }

    /// Describes the rule that routes the given recipient, in the way it is
    /// written in the configuration, such as `domain = "example.com"`, or
    /// `default` when no rule matches.
    pub fn describe_rule(&self, recipient: &str) -> String {
        for rule in &self.rules {
            if rule.matches(recipient) {
                return match rule.match_type {
                    MatchType::ExactAddress => format!("address = \"{}\"", rule.pattern),
                    _ => format!("domain = \"{}\"", rule.pattern),
                };
            }
        }
        "default".to_string()
    }

    /// Routes a message to the appropriate handler based on the recipient address.
    ///
    /// Records how the message was received and which rule routed it, in the
    /// `Received` and `X-Mailsis-Route` headers, and applies transformers
    /// before dispatching to the handler. A message without any header is
    /// left as it is, so that the storage still gives it its minimal headers.
    pub async fn route(&self, message: &mut EmailMessage) -> HandlerResult<()> {
        let handler = self.resolve(&message.to);
        if message.has_headers() {
            let route = format!(
                "{}; handler = {}",
                self.describe_rule(&message.to),
                handler.name()
            );
            message.prepend_header(ROUTE_HEADER, &route);
            if let Some(received) = message.received.take() {
                message.prepend_header("Received", &received);
            }
        }

        let transformers = self.resolve_transformers(&message.to);
        <crate::MessageIdTransformer as MessageTransformer>::apply(transformers, message).await;

        handler.handle(message).await
    }

    /// Resolves whether authentication is required for a recipient.
    ///
    /// Returns the rule's [`RoutingRule::auth_required`] if the matching rule defines it,
    /// otherwise returns the provided global default.
    pub fn resolve_auth_required(&self, recipient: &str, global_default: bool) -> bool {
        for rule in &self.rules {
            if rule.matches(recipient) {
                if let Some(auth_req) = rule.auth_required {
                    return auth_req;
                }
                break;
            }
        }
        global_default
    }

    /// Probes the handler that would process `recipient` and, if that handler
    /// refuses every delivery, returns the SMTP reply `(code, message)` it
    /// would emit.
    ///
    /// Used by SMTP front-ends to short-circuit at `RCPT TO` time so the
    /// client receives a proper rejection instead of a post-`DATA` bounce.
    pub fn rejection_for(&self, recipient: &str) -> Option<(u16, String)> {
        self.resolve(recipient).reject_reply()
    }

    /// Returns a reference to the default handler.
    pub fn default_handler(&self) -> &Arc<dyn MessageHandler> {
        &self.default_handler
    }
}

/// Determines the match type from a routing rule configuration.
///
/// Returns [`ExactAddress`](MatchType::ExactAddress) if an address field is present,
/// [`CatchAll`](MatchType::CatchAll) if the domain is exactly `"*"`,
/// [`WildcardDomain`](MatchType::WildcardDomain) if the domain starts with `*.`,
/// or [`Domain`](MatchType::Domain) otherwise.
pub fn determine_match_type(address: &Option<String>, domain: &Option<String>) -> MatchType {
    if address.is_some() {
        MatchType::ExactAddress
    } else if let Some(d) = domain {
        if d == "*" {
            MatchType::CatchAll
        } else if d.starts_with("*.") {
            MatchType::WildcardDomain
        } else {
            MatchType::Domain
        }
    } else {
        MatchType::Domain
    }
}

/// Extracts the pattern string from a routing rule configuration.
pub fn extract_pattern(address: &Option<String>, domain: &Option<String>) -> String {
    address
        .as_ref()
        .or(domain.as_ref())
        .cloned()
        .unwrap_or_default()
}

/// Builds a message router from the SMTP configuration.
///
/// Creates handler instances from the config and wires up routing rules.
pub async fn build_router(
    config: &SmtpConfig,
    crate_root: &Path,
) -> Result<MessageRouter, Box<dyn Error>> {
    let mut handlers: HashMap<String, Arc<dyn MessageHandler>> = HashMap::new();

    // Build handler instances from config
    for (name, handler_config) in &config.handlers {
        let handler: Arc<dyn MessageHandler> = match handler_config {
            HandlerConfig::FileStorage { path, metadata } => {
                let base_path = crate_root.join(path);
                Arc::new(FileStorageHandler::new(base_path, *metadata)) as Arc<dyn MessageHandler>
            }
            #[cfg(feature = "redis")]
            HandlerConfig::Redis { url, queue } => {
                Arc::new(crate::RedisQueueHandler::new(url, queue.clone())?)
                    as Arc<dyn MessageHandler>
            }
            #[cfg(not(feature = "redis"))]
            HandlerConfig::Redis { .. } => {
                return Err(
                    format!("Handler '{name}' requires the 'redis' feature to be enabled").into(),
                );
            }
            HandlerConfig::Reject { code, message } => {
                Arc::new(RejectHandler::new(*code, message.clone())) as Arc<dyn MessageHandler>
            }
        };
        info!(name = %name, "Registered handler");
        handlers.insert(name.clone(), handler);
    }

    // Resolve default handler
    let default_handler = handlers
        .get(&config.routing.default)
        .cloned()
        .ok_or_else(|| {
            format!(
                "Default handler '{}' not found in handlers config",
                config.routing.default
            )
        })?;

    // Build default transformers from config
    let default_transformers =
        build_transformers(&config.routing.transformers, &config.hostname).await;

    // Build routing rules
    let mut rules = Vec::new();
    for rule_config in &config.routing.rules {
        let handler = handlers.get(&rule_config.handler).cloned().ok_or_else(|| {
            format!(
                "Handler '{}' referenced in routing rule not found",
                rule_config.handler
            )
        })?;

        let match_type = determine_match_type(&rule_config.address, &rule_config.domain);
        let pattern = extract_pattern(&rule_config.address, &rule_config.domain);
        let transformers = rule_config
            .transformers
            .as_ref()
            .map(|configs| build_transformers(configs, &config.hostname));
        let transformers = match transformers {
            Some(fut) => fut.await,
            None => Vec::new(),
        };

        rules.push(RoutingRule {
            match_type,
            pattern,
            handler,
            transformers,
            auth_required: rule_config.auth_required,
        });
    }

    info!(
        rules = rules.len(),
        default = %config.routing.default,
        "Router configured"
    );
    Ok(MessageRouter::new(
        rules,
        default_handler,
        default_transformers,
    ))
}

/// Builds transformer instances from their configuration.
///
/// The `hostname` parameter is used as the default `authserv_id` for the
/// `email_auth` transformer when none is explicitly configured.
pub async fn build_transformers(
    configs: &[TransformerConfig],
    hostname: &str,
) -> Vec<Box<dyn MessageTransformer>> {
    let mut transformers: Vec<Box<dyn MessageTransformer>> = Vec::with_capacity(configs.len());
    for config in configs {
        let transformer: Box<dyn MessageTransformer> = match config {
            TransformerConfig::MessageId { domain } => {
                Box::new(MessageIdTransformer::new(domain.clone()))
            }
            #[cfg(feature = "email-auth")]
            TransformerConfig::EmailAuth { authserv_id } => {
                let id = if authserv_id.is_empty() {
                    hostname.to_string()
                } else {
                    authserv_id.clone()
                };
                Box::new(crate::EmailAuthTransformer::new(id).await)
            }
            #[cfg(not(feature = "email-auth"))]
            TransformerConfig::EmailAuth { .. } => {
                let _ = hostname;
                tracing::warn!("email_auth transformer requires the 'email-auth' feature to be enabled, skipping");
                continue;
            }
        };
        transformers.push(transformer);
    }
    transformers
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::handler::HandlerFuture;

    struct CountingHandler {
        name: &'static str,
        count: AtomicUsize,
    }

    impl CountingHandler {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                count: AtomicUsize::new(0),
            }
        }

        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    impl MessageHandler for CountingHandler {
        fn handle<'a>(&'a self, _message: &'a EmailMessage) -> HandlerFuture<'a> {
            Box::pin(async move {
                self.count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn name(&self) -> &str {
            self.name
        }
    }

    #[test]
    fn test_exact_address_match() {
        let handler = Arc::new(CountingHandler::new("test"));
        let rule = RoutingRule {
            match_type: MatchType::ExactAddress,
            pattern: "admin@example.com".to_string(),
            handler,
            transformers: vec![],
            auth_required: None,
        };

        assert!(rule.matches("admin@example.com"));
        assert!(rule.matches("ADMIN@EXAMPLE.COM"));
        assert!(!rule.matches("user@example.com"));
        assert!(!rule.matches("admin@other.com"));
    }

    #[test]
    fn test_domain_match() {
        let handler = Arc::new(CountingHandler::new("test"));
        let rule = RoutingRule {
            match_type: MatchType::Domain,
            pattern: "example.com".to_string(),
            handler,
            transformers: vec![],
            auth_required: None,
        };

        assert!(rule.matches("user@example.com"));
        assert!(rule.matches("admin@example.com"));
        assert!(rule.matches("user@EXAMPLE.COM"));
        assert!(!rule.matches("user@other.com"));
        assert!(!rule.matches("user@sub.example.com"));
    }

    #[test]
    fn test_wildcard_domain_match() {
        let handler = Arc::new(CountingHandler::new("test"));
        let rule = RoutingRule {
            match_type: MatchType::WildcardDomain,
            pattern: "*.example.com".to_string(),
            handler,
            transformers: vec![],
            auth_required: None,
        };

        assert!(rule.matches("user@sub.example.com"));
        assert!(rule.matches("user@deep.sub.example.com"));
        assert!(rule.matches("user@example.com"));
        assert!(!rule.matches("user@other.com"));
    }

    #[test]
    fn test_catch_all_match() {
        let handler = Arc::new(CountingHandler::new("test"));
        let rule = RoutingRule {
            match_type: MatchType::CatchAll,
            pattern: "*".to_string(),
            handler,
            transformers: vec![],
            auth_required: None,
        };

        assert!(rule.matches("user@example.com"));
        assert!(rule.matches("user@other.com"));
        assert!(rule.matches("admin@deep.sub.example.com"));
        assert!(rule.matches("malformed-no-at-sign"));
        assert!(rule.matches(""));
    }

    #[test]
    fn test_matches_address() {
        assert!(matches_address(
            &MatchType::ExactAddress,
            "admin@example.com",
            "Admin@Example.com"
        ));
        assert!(!matches_address(
            &MatchType::ExactAddress,
            "admin@example.com",
            "admin@example.com.evil.org"
        ));
        assert!(matches_address(
            &MatchType::Domain,
            "example.com",
            "user@example.com"
        ));
        assert!(!matches_address(
            &MatchType::Domain,
            "example.com",
            "user@notexample.com"
        ));
        assert!(matches_address(
            &MatchType::WildcardDomain,
            "*.example.com",
            "user@a.example.com"
        ));
        assert!(!matches_address(
            &MatchType::WildcardDomain,
            "*.example.com",
            "user@notexample.com"
        ));
        assert!(matches_address(&MatchType::CatchAll, "*", "anyone"));
    }

    #[tokio::test]
    async fn test_router_specificity_order() {
        let exact_handler = Arc::new(CountingHandler::new("exact"));
        let domain_handler = Arc::new(CountingHandler::new("domain"));
        let default_handler = Arc::new(CountingHandler::new("default"));

        let rules = vec![
            RoutingRule {
                match_type: MatchType::Domain,
                pattern: "example.com".to_string(),
                handler: domain_handler.clone(),
                transformers: vec![],
                auth_required: None,
            },
            RoutingRule {
                match_type: MatchType::ExactAddress,
                pattern: "admin@example.com".to_string(),
                handler: exact_handler.clone(),
                transformers: vec![],
                auth_required: None,
            },
        ];

        let router = MessageRouter::new(rules, default_handler.clone(), vec![]);

        // Verify exact match takes priority over domain match
        let mut msg = EmailMessage::from_raw("sender@test.com", "admin@example.com", "test");
        router.route(&mut msg).await.unwrap();
        assert_eq!(exact_handler.count(), 1);
        assert_eq!(domain_handler.count(), 0);

        // Verify domain match for other users
        let mut msg = EmailMessage::from_raw("sender@test.com", "user@example.com", "test");
        router.route(&mut msg).await.unwrap();
        assert_eq!(domain_handler.count(), 1);

        // Verify default handler for unmatched domains
        let mut msg = EmailMessage::from_raw("sender@test.com", "user@other.com", "test");
        router.route(&mut msg).await.unwrap();
        assert_eq!(default_handler.count(), 1);
    }

    #[tokio::test]
    async fn test_router_catch_all_fallback() {
        let domain_handler = Arc::new(CountingHandler::new("domain"));
        let catch_all_handler = Arc::new(CountingHandler::new("catch_all"));
        let default_handler = Arc::new(CountingHandler::new("default"));

        let rules = vec![
            RoutingRule {
                match_type: MatchType::CatchAll,
                pattern: "*".to_string(),
                handler: catch_all_handler.clone(),
                transformers: vec![],
                auth_required: None,
            },
            RoutingRule {
                match_type: MatchType::Domain,
                pattern: "example.com".to_string(),
                handler: domain_handler.clone(),
                transformers: vec![],
                auth_required: None,
            },
        ];

        let router = MessageRouter::new(rules, default_handler.clone(), vec![]);

        // Specific rule wins over catch-all
        let mut msg = EmailMessage::from_raw("sender@test.com", "user@example.com", "test");
        router.route(&mut msg).await.unwrap();
        assert_eq!(domain_handler.count(), 1);
        assert_eq!(catch_all_handler.count(), 0);

        // Catch-all picks up everything else, default never fires
        let mut msg = EmailMessage::from_raw("sender@test.com", "user@other.com", "test");
        router.route(&mut msg).await.unwrap();
        assert_eq!(catch_all_handler.count(), 1);
        assert_eq!(default_handler.count(), 0);
    }

    #[test]
    fn test_describe_rule() {
        let handler: Arc<dyn MessageHandler> = Arc::new(CountingHandler::new("test"));
        let rule = |match_type, pattern: &str| RoutingRule {
            match_type,
            pattern: pattern.to_string(),
            handler: handler.clone(),
            transformers: vec![],
            auth_required: None,
        };
        let router = MessageRouter::new(
            vec![
                rule(MatchType::ExactAddress, "admin@example.com"),
                rule(MatchType::Domain, "example.com"),
                rule(MatchType::WildcardDomain, "*.example.org"),
            ],
            handler.clone(),
            vec![],
        );
        assert_eq!(
            router.describe_rule("admin@example.com"),
            "address = \"admin@example.com\""
        );
        assert_eq!(
            router.describe_rule("user@example.com"),
            "domain = \"example.com\""
        );
        assert_eq!(
            router.describe_rule("user@a.example.org"),
            "domain = \"*.example.org\""
        );
        assert_eq!(router.describe_rule("user@other.com"), "default");
    }

    #[tokio::test]
    async fn test_route_records_headers() {
        let handler = Arc::new(CountingHandler::new("file_storage"));
        let router = MessageRouter::new(
            vec![RoutingRule {
                match_type: MatchType::Domain,
                pattern: "example.com".to_string(),
                handler: handler.clone(),
                transformers: vec![],
                auth_required: None,
            }],
            handler.clone(),
            vec![],
        );

        let mut message = EmailMessage::from_raw(
            "sender@test.com",
            "user@example.com",
            "Subject: Hi\r\n\r\nBody",
        );
        message.received = Some("from test.com by localhost with ESMTPS".to_string());
        router.route(&mut message).await.unwrap();
        assert_eq!(
            message.raw(),
            "Received: from test.com by localhost with ESMTPS\r\n\
             X-Mailsis-Route: domain = \"example.com\"; handler = file_storage\r\n\
             Subject: Hi\r\n\r\nBody"
        );
        assert!(message.received.is_none());

        // A message without any header is routed as it came
        let mut message = EmailMessage::from_raw("sender@test.com", "user@example.com", "Hello");
        message.received = Some("from test.com by localhost with ESMTP".to_string());
        router.route(&mut message).await.unwrap();
        assert_eq!(message.raw(), "Hello");
        assert_eq!(handler.count(), 2);
    }

    #[test]
    fn test_resolve_auth_required() {
        let handler = Arc::new(CountingHandler::new("test"));
        let rules = vec![
            RoutingRule {
                match_type: MatchType::ExactAddress,
                pattern: "secure@example.com".to_string(),
                handler: handler.clone(),
                transformers: vec![],
                auth_required: Some(true),
            },
            RoutingRule {
                match_type: MatchType::Domain,
                pattern: "open.com".to_string(),
                handler: handler.clone(),
                transformers: vec![],
                auth_required: Some(false),
            },
            RoutingRule {
                match_type: MatchType::Domain,
                pattern: "default.com".to_string(),
                handler: handler.clone(),
                transformers: vec![],
                auth_required: None,
            },
        ];

        let router = MessageRouter::new(rules, handler, vec![]);

        // Rule with auth_required=true overrides global
        assert!(router.resolve_auth_required("secure@example.com", false));

        // Rule with auth_required=false overrides global
        assert!(!router.resolve_auth_required("user@open.com", true));

        // Rule with auth_required=None falls back to global
        assert!(router.resolve_auth_required("user@default.com", true));
        assert!(!router.resolve_auth_required("user@default.com", false));

        // No matching rule falls back to global
        assert!(router.resolve_auth_required("user@unknown.com", true));
        assert!(!router.resolve_auth_required("user@unknown.com", false));
    }

    #[test]
    fn test_catch_all_auth_required_override() {
        let handler = Arc::new(CountingHandler::new("test"));
        let rules = vec![RoutingRule {
            match_type: MatchType::CatchAll,
            pattern: "*".to_string(),
            handler: handler.clone(),
            transformers: vec![],
            auth_required: Some(true),
        }];

        let router = MessageRouter::new(rules, handler, vec![]);

        // Catch-all rule forces auth even when global default is false
        assert!(router.resolve_auth_required("user@whatever.com", false));
        assert!(router.resolve_auth_required("someone@else.net", false));
    }

    #[test]
    fn test_determine_match_type() {
        assert_eq!(
            determine_match_type(&Some("user@test.com".to_string()), &None),
            MatchType::ExactAddress
        );
        assert_eq!(
            determine_match_type(&None, &Some("example.com".to_string())),
            MatchType::Domain
        );
        assert_eq!(
            determine_match_type(&None, &Some("*.example.com".to_string())),
            MatchType::WildcardDomain
        );
        assert_eq!(
            determine_match_type(&None, &Some("*".to_string())),
            MatchType::CatchAll
        );
    }

    #[test]
    fn test_extract_pattern() {
        assert_eq!(
            extract_pattern(&Some("user@test.com".to_string()), &None),
            "user@test.com"
        );
        assert_eq!(
            extract_pattern(&None, &Some("example.com".to_string())),
            "example.com"
        );
    }

    #[tokio::test]
    async fn test_build_transformers_message_id() {
        let configs = vec![TransformerConfig::MessageId {
            domain: "example.com".to_string(),
        }];
        let transformers = build_transformers(&configs, "localhost").await;
        assert_eq!(transformers.len(), 1);
    }
}
