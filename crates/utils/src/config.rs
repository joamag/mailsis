//! TOML configuration loading for the Mailsis servers.
//!
//! The servers read a single `config.toml` file at startup to determine
//! bind address, TLS certificates, credential sources, handler backends,
//! per-domain routing rules, and where the mailbox and its database live.
//! [`load_config`] parses the file into a strongly-typed [`Config`] hierarchy.

use std::{collections::HashMap, fs, path::Path};

use serde::Deserialize;

use crate::MessageKind;

/// Top-level configuration for the Mailsis servers.
#[derive(Debug, Deserialize)]
pub struct Config {
    pub smtp: SmtpConfig,

    #[serde(default)]
    pub mailbox: MailboxConfig,

    #[serde(default)]
    pub web: WebConfig,

    #[serde(default)]
    pub delivery: DeliveryConfig,
}

/// SMTP server configuration.
#[derive(Debug, Deserialize)]
pub struct SmtpConfig {
    #[serde(default = "default_host")]
    pub host: String,

    #[serde(default = "default_hostname")]
    pub hostname: String,

    #[serde(default = "default_port")]
    pub port: u16,

    #[serde(default)]
    pub auth_required: bool,

    /// Whether only the emails for the users of the credentials file are
    /// taken in, refusing any other recipient.
    #[serde(default)]
    pub users_only: bool,

    /// Largest email taken in, in bytes.
    #[serde(default = "default_max_size")]
    pub max_size: usize,

    /// Addresses of the proxies in front of the server, which tell the
    /// address of the client with the PROXY protocol.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,

    /// Users who receive the emails of other addresses, by address, such
    /// as the ones of `postmaster@example.com`.
    #[serde(default)]
    pub aliases: HashMap<String, String>,

    #[serde(default)]
    pub tls: TlsConfig,

    #[serde(default)]
    pub auth: AuthConfig,

    /// The handlers by name, only the `local` one of the default routing
    /// when none is defined.
    #[serde(default = "default_handlers")]
    pub handlers: HashMap<String, HandlerConfig>,

    #[serde(default)]
    pub routing: RoutingConfig,
}

/// TLS certificate configuration.
#[derive(Debug, Deserialize)]
pub struct TlsConfig {
    #[serde(default = "default_cert")]
    pub cert: String,

    #[serde(default = "default_key")]
    pub key: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert: default_cert(),
            key: default_key(),
        }
    }
}

/// Authentication configuration.
#[derive(Debug, Deserialize)]
pub struct AuthConfig {
    #[serde(default = "default_credentials_file")]
    pub credentials_file: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            credentials_file: default_credentials_file(),
        }
    }
}

/// Configuration for a named message handler.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum HandlerConfig {
    /// File-based storage handler.
    #[serde(rename = "file_storage")]
    FileStorage {
        #[serde(default = "default_mailbox_path")]
        path: String,
        #[serde(default = "default_true")]
        metadata: bool,

        /// Whether to wait for the disk before an email is told to be stored.
        #[serde(default = "default_true")]
        sync: bool,
    },

    /// Redis queue handler.
    #[serde(rename = "redis")]
    Redis {
        #[serde(default = "default_redis_url")]
        url: String,
        #[serde(default = "default_redis_queue")]
        queue: String,
    },

    /// Void handler that always refuses delivery with a fixed SMTP reply.
    ///
    /// Intended as a default routing target to deny everything that does not
    /// match an explicit routing rule.
    #[serde(rename = "reject")]
    Reject {
        #[serde(default = "default_reject_code")]
        code: u16,
        #[serde(default = "default_reject_message")]
        message: String,
    },
}

/// Routing configuration with rules and a default handler.
#[derive(Debug, Deserialize)]
pub struct RoutingConfig {
    /// Default handler name for routed messages.
    #[serde(default = "default_handler_name")]
    pub default: String,

    /// Default transformers applied to all routed messages unless
    /// overridden per rule.
    #[serde(default)]
    pub transformers: Vec<TransformerConfig>,

    /// Sequence of routing rules to be applied according to specificity.
    #[serde(default)]
    pub rules: Vec<RoutingRuleConfig>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default: default_handler_name(),
            transformers: Vec::new(),
            rules: Vec::new(),
        }
    }
}

/// A single routing rule that matches by address or domain.
#[derive(Debug, Clone, Deserialize)]
pub struct RoutingRuleConfig {
    /// Exact email address match (e.g. "admin@example.com").
    pub address: Option<String>,

    /// Domain match, supports wildcard prefix (e.g. "example.com" or "*.example.com").
    pub domain: Option<String>,

    /// Name of the handler to route to.
    pub handler: String,

    /// Transformers for this rule, overrides the default transformers if present.
    pub transformers: Option<Vec<TransformerConfig>>,

    /// Whether authentication is required for recipients matching this rule.
    /// Overrides the global `smtp.auth_required` setting when present.
    pub auth_required: Option<bool>,

    /// Whether only the users among the recipients matching this rule are
    /// taken in. Overrides the global `smtp.users_only` setting when present.
    pub users_only: Option<bool>,
}

/// Configuration for a message transformer.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum TransformerConfig {
    /// Ensures a Message-ID header exists in the email body.
    #[serde(rename = "message_id")]
    MessageId {
        /// Domain used when generating new Message-ID values.
        #[serde(default = "default_host")]
        domain: String,
    },

    /// Verifies SPF, DKIM, and DMARC; adds an Authentication-Results header.
    #[serde(rename = "email_auth")]
    EmailAuth {
        /// The authserv-id for the Authentication-Results header.
        /// Defaults to the global `hostname` if not specified.
        #[serde(default)]
        authserv_id: String,

        /// Whether an email that fails DMARC is refused when the domain of
        /// its sender asks for that.
        #[serde(default)]
        reject: bool,
    },
}

/// Mailbox configuration, shared by the IMAP and web servers.
#[derive(Debug, Deserialize)]
pub struct MailboxConfig {
    /// Folder where the emails are stored, one folder per user.
    #[serde(default = "default_mailbox_path")]
    pub path: String,

    /// URL of the database that holds folders, flags and the index.
    #[serde(default = "default_database_url")]
    pub database: String,

    /// Rules that set the type of the emails from an address or domain,
    /// taking precedence over the type guessed from their headers.
    #[serde(default)]
    pub types: Vec<TypeRuleConfig>,
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            path: default_mailbox_path(),
            database: default_database_url(),
            types: Vec::new(),
        }
    }
}

/// Web server configuration.
#[derive(Debug, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_host")]
    pub host: String,

    #[serde(default = "default_web_port")]
    pub port: u16,

    /// Folder with the built interface, served as static files.
    #[serde(default = "default_web_ui")]
    pub ui: String,

    /// Certificate and key to serve HTTPS, plain HTTP when absent.
    #[serde(default)]
    pub tls: Option<TlsConfig>,

    /// Addresses of the proxies in front of the server, whose
    /// `X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_web_port(),
            ui: default_web_ui(),
            tls: None,
            trusted_proxies: Vec::new(),
        }
    }
}

/// Configuration of the delivery of the emails written in the web interface.
#[derive(Debug, Deserialize)]
pub struct DeliveryConfig {
    /// Domains whose recipients are Mailsis users, delivered through the
    /// routing. The domains of the users of the credentials file when empty.
    #[serde(default)]
    pub local_domains: Vec<String>,

    /// Seconds an email waits before it leaves, so that it can be undone.
    #[serde(default = "default_hold")]
    pub hold: u64,

    /// Seconds between the tries of a delivery that failed for a while,
    /// the last one repeating until the delivery is given up.
    #[serde(default = "default_retries")]
    pub retries: Vec<u64>,

    /// Seconds after which a delivery that keeps failing is given up.
    #[serde(default = "default_give_up")]
    pub give_up: u64,

    /// The key that signs the emails with DKIM, when there is one.
    #[serde(default)]
    pub dkim: Option<DkimConfig>,

    /// Where the emails of a domain go, as `host:port`, in place of the
    /// mail servers of its MX records, such as a relay or a test server.
    #[serde(default)]
    pub hosts: HashMap<String, String>,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            local_domains: Vec::new(),
            hold: default_hold(),
            retries: default_retries(),
            give_up: default_give_up(),
            dkim: None,
            hosts: HashMap::new(),
        }
    }
}

/// The key that signs the emails of a domain with DKIM.
#[derive(Debug, Clone, Deserialize)]
pub struct DkimConfig {
    pub domain: String,
    pub selector: String,
    /// Path of the private key, in PEM.
    pub key: String,
}

/// A rule that sets the type of the emails sent by an address or domain.
#[derive(Debug, Clone, Deserialize)]
pub struct TypeRuleConfig {
    /// Exact sender address match (e.g. "builds@ci.example.com").
    pub address: Option<String>,

    /// Sender domain match, supports wildcard prefix (e.g. "*.example.com").
    pub domain: Option<String>,

    /// The type given to the matching emails.
    #[serde(rename = "type")]
    pub kind: MessageKind,
}

/// Loads configuration from a TOML file.
pub fn load_config(path: &Path) -> Result<Config, ConfigError> {
    let content = fs::read_to_string(path).map_err(ConfigError::Io)?;
    toml::from_str(&content).map_err(ConfigError::Parse)
}

/// Errors that can occur while loading configuration.
#[derive(Debug)]
pub enum ConfigError {
    /// An I/O error occurred reading the file.
    Io(std::io::Error),
    /// A parse error occurred deserializing TOML.
    Parse(toml::de::Error),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(e) => write!(f, "Config I/O error: {e}"),
            ConfigError::Parse(e) => write!(f, "Config parse error: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_hostname() -> String {
    "localhost".to_string()
}

fn default_port() -> u16 {
    2525
}

fn default_max_size() -> usize {
    35 * 1024 * 1024
}

fn default_hold() -> u64 {
    6
}

fn default_retries() -> Vec<u64> {
    vec![60, 300, 900, 1800, 3600]
}

fn default_give_up() -> u64 {
    3 * 24 * 60 * 60
}

fn default_web_port() -> u16 {
    8080
}

fn default_web_ui() -> String {
    "web/ui/dist".to_string()
}

fn default_cert() -> String {
    "certs/server.cert.pem".to_string()
}

fn default_key() -> String {
    "certs/server.key.pem".to_string()
}

fn default_credentials_file() -> String {
    "passwords/example.txt".to_string()
}

fn default_mailbox_path() -> String {
    "mailbox".to_string()
}

fn default_database_url() -> String {
    "sqlite://mailbox/mailsis.db?mode=rwc".to_string()
}

fn default_true() -> bool {
    true
}

fn default_redis_url() -> String {
    "redis://127.0.0.1:6379".to_string()
}

fn default_redis_queue() -> String {
    "incoming_emails".to_string()
}

fn default_handler_name() -> String {
    "local".to_string()
}

fn default_handlers() -> HashMap<String, HandlerConfig> {
    HashMap::from([(
        default_handler_name(),
        HandlerConfig::FileStorage {
            path: default_mailbox_path(),
            metadata: default_true(),
            sync: default_true(),
        },
    )])
}

fn default_reject_code() -> u16 {
    550
}

fn default_reject_message() -> String {
    "Relay access denied".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_minimal_config() {
        let toml = r#"
[smtp]
host = "0.0.0.0"
port = 25
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.smtp.host, "0.0.0.0");
        assert_eq!(config.smtp.port, 25);
        assert!(!config.smtp.auth_required);
        assert_eq!(config.smtp.routing.default, "local");
    }

    #[test]
    fn test_parse_full_config() {
        let toml = r#"
[smtp]
host = "0.0.0.0"
port = 25
auth_required = true

[smtp.tls]
cert = "my/cert.pem"
key = "my/key.pem"

[smtp.auth]
credentials_file = "my/passwords.txt"

[smtp.handlers.local]
type = "file_storage"
path = "my_mailbox"
metadata = false

[smtp.handlers.queue]
type = "redis"
url = "redis://redis:6379"
queue = "emails"

[smtp.routing]
default = "local"

[[smtp.routing.rules]]
address = "admin@example.com"
handler = "queue"

[[smtp.routing.rules]]
domain = "example.com"
handler = "queue"

[[smtp.routing.rules]]
domain = "*.internal.org"
handler = "local"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.smtp.host, "0.0.0.0");
        assert_eq!(config.smtp.port, 25);
        assert!(config.smtp.auth_required);
        assert_eq!(config.smtp.tls.cert, "my/cert.pem");
        assert_eq!(config.smtp.auth.credentials_file, "my/passwords.txt");
        assert_eq!(config.smtp.handlers.len(), 2);
        assert_eq!(config.smtp.routing.rules.len(), 3);

        // Verify handler types
        match &config.smtp.handlers["local"] {
            HandlerConfig::FileStorage {
                path,
                metadata,
                sync,
            } => {
                assert!(sync);
                assert_eq!(path, "my_mailbox");
                assert!(!metadata);
            }
            _ => panic!("Expected FileStorage handler"),
        }

        match &config.smtp.handlers["queue"] {
            HandlerConfig::Redis { url, queue } => {
                assert_eq!(url, "redis://redis:6379");
                assert_eq!(queue, "emails");
            }
            _ => panic!("Expected Redis handler"),
        }

        // Verify routing rules
        assert_eq!(
            config.smtp.routing.rules[0].address.as_deref(),
            Some("admin@example.com")
        );
        assert_eq!(config.smtp.routing.rules[0].handler, "queue");
        assert_eq!(
            config.smtp.routing.rules[1].domain.as_deref(),
            Some("example.com")
        );
        assert_eq!(
            config.smtp.routing.rules[2].domain.as_deref(),
            Some("*.internal.org")
        );
    }

    #[test]
    fn test_parse_transformers_config() {
        let toml = r#"
[smtp]

[[smtp.routing.transformers]]
type = "message_id"
domain = "mail.example.com"

[[smtp.routing.rules]]
domain = "example.com"
handler = "local"

  [[smtp.routing.rules.transformers]]
  type = "message_id"
  domain = "example.com"

[[smtp.routing.rules]]
domain = "other.com"
handler = "local"
"#;
        let config: Config = toml::from_str(toml).unwrap();

        // Default transformers
        assert_eq!(config.smtp.routing.transformers.len(), 1);
        match &config.smtp.routing.transformers[0] {
            TransformerConfig::MessageId { domain } => {
                assert_eq!(domain, "mail.example.com");
            }
            _ => panic!("Expected MessageId transformer"),
        }

        // Per-rule transformers
        assert!(config.smtp.routing.rules[0].transformers.is_some());
        let rule_transformers = config.smtp.routing.rules[0].transformers.as_ref().unwrap();
        assert_eq!(rule_transformers.len(), 1);
        match &rule_transformers[0] {
            TransformerConfig::MessageId { domain } => {
                assert_eq!(domain, "example.com");
            }
            _ => panic!("Expected MessageId transformer"),
        }

        // Rule without transformers
        assert!(config.smtp.routing.rules[1].transformers.is_none());
    }

    #[test]
    fn test_parse_auth_required_per_rule() {
        let toml = r#"
[smtp]

[[smtp.routing.rules]]
address = "secure@example.com"
handler = "local"
auth_required = true

[[smtp.routing.rules]]
domain = "open.com"
handler = "local"
auth_required = false

[[smtp.routing.rules]]
domain = "default.com"
handler = "local"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.smtp.routing.rules[0].auth_required, Some(true));
        assert_eq!(config.smtp.routing.rules[1].auth_required, Some(false));
        assert_eq!(config.smtp.routing.rules[2].auth_required, None);
    }

    #[test]
    fn test_parse_receiving_options() {
        let toml = r#"
[smtp]
users_only = true
max_size = 1000
trusted_proxies = ["10.0.0.1"]

[smtp.aliases]
"postmaster@example.com" = "ana@example.com"

[smtp.handlers.fast]
type = "file_storage"
sync = false

[[smtp.routing.transformers]]
type = "email_auth"
reject = true

[[smtp.routing.rules]]
domain = "lists.example.com"
handler = "local"
users_only = false
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert!(config.smtp.users_only);
        assert_eq!(config.smtp.max_size, 1000);
        assert_eq!(config.smtp.trusted_proxies, ["10.0.0.1"]);
        assert_eq!(
            config.smtp.aliases["postmaster@example.com"],
            "ana@example.com"
        );
        assert!(matches!(
            config.smtp.routing.transformers[0],
            TransformerConfig::EmailAuth { reject: true, .. }
        ));
        assert!(matches!(
            config.smtp.handlers["fast"],
            HandlerConfig::FileStorage { sync: false, .. }
        ));
        assert_eq!(config.smtp.routing.rules[0].users_only, Some(false));
    }

    #[test]
    fn test_parse_own_handlers() {
        let toml = r#"
[smtp]

[smtp.handlers.refuse]
type = "reject"
"#;

        // The handlers of a config are the only ones, with none added to them
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.smtp.handlers.len(), 1);
        assert!(config.smtp.handlers.contains_key("refuse"));
    }

    #[test]
    fn test_parse_defaults() {
        let toml = r#"
[smtp]
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.smtp.host, "127.0.0.1");
        assert_eq!(config.smtp.port, 2525);
        assert!(!config.smtp.users_only);
        assert_eq!(config.smtp.max_size, 36_700_160);
        assert!(config.smtp.trusted_proxies.is_empty());
        assert!(config.smtp.aliases.is_empty());
        assert_eq!(config.smtp.tls.cert, "certs/server.cert.pem");
        assert_eq!(config.smtp.tls.key, "certs/server.key.pem");
        assert_eq!(config.smtp.auth.credentials_file, "passwords/example.txt");
        assert_eq!(config.smtp.handlers.len(), 1);
        assert!(matches!(
            &config.smtp.handlers[&config.smtp.routing.default],
            HandlerConfig::FileStorage { path, metadata: true, sync: true } if path == "mailbox"
        ));
        assert_eq!(config.mailbox.path, "mailbox");
        assert_eq!(
            config.mailbox.database,
            "sqlite://mailbox/mailsis.db?mode=rwc"
        );
        assert!(config.mailbox.types.is_empty());
        assert_eq!(config.web.host, "127.0.0.1");
        assert_eq!(config.web.port, 8080);
        assert_eq!(config.web.ui, "web/ui/dist");
        assert!(config.web.tls.is_none());
        assert!(config.delivery.local_domains.is_empty());
        assert_eq!(config.delivery.hold, 6);
        assert_eq!(config.delivery.retries, vec![60, 300, 900, 1800, 3600]);
        assert_eq!(config.delivery.give_up, 259200);
        assert!(config.delivery.dkim.is_none());
        assert!(config.delivery.hosts.is_empty());
    }

    #[test]
    fn test_parse_delivery_config() {
        let toml = r#"
[smtp]

[delivery]
local_domains = ["example.com"]
hold = 10
retries = [30, 120]
give_up = 3600

[delivery.dkim]
domain = "example.com"
selector = "mail"
key = "certs/dkim.key.pem"

[delivery.hosts]
"northpier.example" = "127.0.0.1:2526"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.delivery.local_domains, vec!["example.com"]);
        assert_eq!(config.delivery.hold, 10);
        assert_eq!(config.delivery.retries, vec![30, 120]);
        assert_eq!(config.delivery.give_up, 3600);
        let dkim = config.delivery.dkim.unwrap();
        assert_eq!(dkim.domain, "example.com");
        assert_eq!(dkim.selector, "mail");
        assert_eq!(dkim.key, "certs/dkim.key.pem");
        assert_eq!(config.delivery.hosts["northpier.example"], "127.0.0.1:2526");
    }

    #[test]
    fn test_parse_mailbox_config() {
        let toml = r#"
[smtp]

[mailbox]
path = "my_mailbox"
database = "postgres://mailsis@db/mailsis"

[[mailbox.types]]
address = "builds@ci.example.com"
type = "alerts"

[[mailbox.types]]
domain = "*.shop.example.com"
type = "receipts"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.mailbox.path, "my_mailbox");
        assert_eq!(config.mailbox.database, "postgres://mailsis@db/mailsis");
        assert_eq!(config.mailbox.types.len(), 2);
        assert_eq!(
            config.mailbox.types[0].address.as_deref(),
            Some("builds@ci.example.com")
        );
        assert_eq!(config.mailbox.types[0].kind, MessageKind::Alerts);
        assert_eq!(
            config.mailbox.types[1].domain.as_deref(),
            Some("*.shop.example.com")
        );
        assert_eq!(config.mailbox.types[1].kind, MessageKind::Receipts);
    }

    #[test]
    fn test_parse_web_config() {
        let toml = r#"
[smtp]

[web]
host = "0.0.0.0"
port = 8443
ui = "/srv/mailsis/ui"
trusted_proxies = ["127.0.0.1", "::1"]

[web.tls]
cert = "my/cert.pem"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.web.host, "0.0.0.0");
        assert_eq!(config.web.port, 8443);
        assert_eq!(config.web.ui, "/srv/mailsis/ui");
        assert_eq!(config.web.trusted_proxies, vec!["127.0.0.1", "::1"]);
        let tls = config.web.tls.unwrap();
        assert_eq!(tls.cert, "my/cert.pem");
        assert_eq!(tls.key, "certs/server.key.pem");
    }

    #[test]
    fn test_parse_mailbox_config_invalid_type() {
        let toml = r#"
[smtp]

[[mailbox.types]]
domain = "example.com"
type = "spam"
"#;
        assert!(toml::from_str::<Config>(toml).is_err());
    }

    #[test]
    fn test_config_error_display_io() {
        let error = ConfigError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "file missing",
        ));
        assert!(error.to_string().starts_with("Config I/O error:"));
    }

    #[test]
    fn test_config_error_display_parse() {
        let toml_err = toml::from_str::<Config>("invalid toml {{{{").unwrap_err();
        let error = ConfigError::Parse(toml_err);
        assert!(error.to_string().starts_with("Config parse error:"));
    }

    #[test]
    fn test_load_config_success() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        std::fs::write(&config_path, "[smtp]\nhost = \"0.0.0.0\"\nport = 25\n").unwrap();

        let config = load_config(&config_path).unwrap();
        assert_eq!(config.smtp.host, "0.0.0.0");
        assert_eq!(config.smtp.port, 25);
    }

    #[test]
    fn test_load_example_config() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let config = load_config(&path).unwrap();
        assert_eq!(config.web.port, 8080);
        assert_eq!(config.web.ui, "web/ui/dist");
        assert!(config.web.tls.is_none());
        assert!(config.web.trusted_proxies.is_empty());
        assert!(config.delivery.local_domains.is_empty());
        assert_eq!(config.delivery.hold, 6);
        assert_eq!(config.delivery.retries, vec![60, 300, 900, 1800, 3600]);
        assert_eq!(config.delivery.give_up, 259200);
        assert!(config.delivery.dkim.is_none());
    }

    #[test]
    fn test_load_config_file_not_found() {
        let result = load_config(Path::new("/nonexistent/config.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn test_load_config_invalid_toml() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config_path = temp_dir.path().join("bad.toml");
        std::fs::write(&config_path, "this is not valid {{{{ toml").unwrap();

        let result = load_config(&config_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_reject_handler_defaults() {
        let toml = r#"
[smtp]

[smtp.handlers.block]
type = "reject"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        match &config.smtp.handlers["block"] {
            HandlerConfig::Reject { code, message } => {
                assert_eq!(*code, 550);
                assert_eq!(message, "Relay access denied");
            }
            other => panic!("Expected Reject handler, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_reject_handler_custom() {
        let toml = r#"
[smtp]

[smtp.handlers.deny]
type = "reject"
code = 521
message = "No mail accepted here"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        match &config.smtp.handlers["deny"] {
            HandlerConfig::Reject { code, message } => {
                assert_eq!(*code, 521);
                assert_eq!(message, "No mail accepted here");
            }
            other => panic!("Expected Reject handler, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_email_auth_transformer() {
        let toml = r#"
[smtp]

[[smtp.routing.transformers]]
type = "email_auth"
authserv_id = "mx.example.com"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.smtp.routing.transformers.len(), 1);
        match &config.smtp.routing.transformers[0] {
            TransformerConfig::EmailAuth {
                authserv_id,
                reject,
            } => {
                assert_eq!(authserv_id, "mx.example.com");
                assert!(!reject);
            }
            _ => panic!("Expected EmailAuth transformer"),
        }
    }
}
