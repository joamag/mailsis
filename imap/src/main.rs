use std::{error::Error, path::PathBuf, sync::Arc};

use mailsis_utils::{
    get_crate_root, load_config, resolve_url, uid_fetch_range_str, AuthConfig, AuthEngine,
    Database, FileStorageEngine, Folder, KindRule, Mailbox, MailboxConfig, MemoryAuthEngine,
    MessageEntry, StorageEngine,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tracing::{debug, error, info, warn};

const HOST: &str = "127.0.0.1";
const PORT: u16 = 1430;

struct IMAPSession<A: AuthEngine, S: StorageEngine> {
    authenticated: bool,
    username: Option<String>,
    mailbox: Option<String>,
    safe_username: Option<String>,
    auth_engine: Arc<A>,
    storage_engine: Arc<S>,
    index: Option<Arc<Mailbox<S>>>,
}

impl<A: AuthEngine, S: StorageEngine> IMAPSession<A, S> {
    fn new(auth_engine: Arc<A>, storage_engine: Arc<S>) -> Self {
        Self {
            authenticated: false,
            username: None,
            mailbox: None,
            safe_username: None,
            auth_engine,
            storage_engine,
            index: None,
        }
    }

    /// Uses the index of the mailbox for folders and flags, shared with the
    /// web interface, instead of serving every stored email as the inbox.
    fn with_index(mut self, index: Arc<Mailbox<S>>) -> Self {
        self.index = Some(index);
        self
    }
}

impl<A: AuthEngine, S: StorageEngine> IMAPSession<A, S> {
    async fn handle_command<R: AsyncRead + AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        _reader: &mut R,
        writer: &mut W,
        tag: &str,
        command: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        match command {
            "LOGIN" => self.handle_login(writer, tag, parts).await,
            "LOGOUT" => self.handle_logout(writer, tag).await,
            "LIST" => self.handle_list(writer, tag, parts).await,
            "SELECT" | "EXAMINE" => self.handle_select(writer, tag, parts).await,
            "SEARCH" => self.handle_search(writer, tag, parts).await,
            "FETCH" => self.handle_fetch(writer, tag, parts).await,
            "STATUS" => self.handle_status(writer, tag, parts).await,
            "CREATE" => self.handle_create(writer, tag, parts).await,
            "UID" => self.handle_uid(writer, tag, parts).await,
            "CAPABILITY" => self.handle_capability(writer, tag).await,
            "NOOP" => self.handle_noop(writer, tag).await,
            _ => {
                self.write_response(
                    writer,
                    tag,
                    "BAD",
                    format!("Unknown command ({command})").as_str(),
                )
                .await
            }
        }
    }

    async fn handle_login<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 4 {
            let username = parts[2].trim_matches('"');
            let password = parts[3].trim_matches('"');

            if self.auth_engine.authenticate(username, password).is_ok() {
                self.authenticated = true;
                self.safe_username =
                    Some(username.replace(|c: char| !c.is_ascii_alphanumeric(), "_"));
                self.username = Some(username.to_string());
                self.write_response(writer, tag, "OK", "LOGIN completed")
                    .await?;
            } else {
                self.write_response(writer, tag, "NO", "Invalid credentials")
                    .await?;
            }
        } else {
            self.write_response(writer, tag, "BAD", "Invalid login syntax")
                .await?;
        }
        Ok(())
    }

    async fn handle_logout<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
    ) -> Result<(), Box<dyn Error>> {
        self.authenticated = false;
        self.username = None;
        self.mailbox = None;
        self.safe_username = None;
        self.write_response(writer, tag, "OK", "LOGOUT completed")
            .await?;
        Ok(())
    }

    async fn handle_list<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 3 {
            if parts[3] == "\"*\"" {
                if self.index.is_some() {
                    for folder in Folder::ALL {
                        self.write_response(
                            writer,
                            "*",
                            "LIST",
                            &format!(
                                "({}) \"/\" \"{}\"",
                                folder_attributes(folder),
                                folder.name()
                            ),
                        )
                        .await?;
                    }
                } else {
                    self.write_response(writer, "*", "LIST", "(\\HasNoChildren) \"/\" \"INBOX\"")
                        .await?;
                }
            }
            self.write_response(writer, tag, "OK", "LIST completed")
                .await?;
        } else {
            self.write_response(writer, tag, "BAD", "Invalid mailbox name")
                .await?;
        }
        Ok(())
    }

    async fn handle_select<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 2 {
            let mailbox_name = parts[2].trim_matches('"').to_string();
            if self.index.is_some() && Folder::parse(&mailbox_name).is_none() {
                self.write_response(
                    writer,
                    tag,
                    "NO",
                    &format!("mailbox \"{mailbox_name}\" does not exist"),
                )
                .await?;
                return Ok(());
            }
            self.mailbox = Some(mailbox_name.clone());
            let synced = self.sync_index().await.is_ok();
            let messages = if synced {
                self.search_messages("").await.ok()
            } else {
                None
            };
            let messages = match messages {
                Some(messages) => messages,
                None => {
                    self.mailbox = None;
                    self.write_response(
                        writer,
                        tag,
                        "NO",
                        &format!("mailbox \"{mailbox_name}\" does not exist"),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let flags = if self.index.is_some() {
                "(\\Seen \\Flagged)"
            } else {
                "(\\Seen)"
            };
            self.write_response(writer, "*", "FLAGS", flags).await?;
            self.write_response(writer, "*", &messages.len().to_string(), "EXISTS")
                .await?;
            self.write_response(writer, tag, "OK", "SELECT completed")
                .await?;
        } else {
            self.write_response(writer, tag, "BAD", "Invalid mailbox name")
                .await?;
        }
        Ok(())
    }

    async fn handle_search<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 2 {
            let criteria = parts[1].to_string();
            let messages = self.search_messages(&criteria).await?;
            let messages_str = messages
                .into_iter()
                .map(|m| m.to_string())
                .collect::<Vec<String>>()
                .join(" ");
            self.write_response(writer, "*", "SEARCH", &messages_str)
                .await?;
            self.write_response(writer, tag, "OK", "SEARCH completed")
                .await?;
        } else {
            self.write_response(writer, tag, "BAD", "Invalid search criteria")
                .await?;
        }
        Ok(())
    }

    async fn handle_fetch<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 4 {
            let message_id = parts[2];
            let message_sequence = 1;
            let format_inner = &parts[3][1..parts[3].len() - 1];
            let message = self.fetch_message(message_id).await?;
            self.write_response(
                writer,
                "*",
                &message_sequence.to_string(),
                format!("FETCH ({} {{{}}}", format_inner, message.len()).as_str(),
            )
            .await?;
            self.write_raw(writer, &message).await;
            self.write_raw(writer, b")\r\n").await;
            self.write_response(writer, tag, "OK", "FETCH completed")
                .await?;
        } else {
            self.write_response(writer, tag, "BAD", "Invalid message ID")
                .await?;
        }
        Ok(())
    }

    async fn handle_status<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 2 {
            let mailbox = parts[1].to_string();
            let messages = self.search_messages("").await?;
            self.write_response(
                writer,
                "*",
                "STATUS",
                &format!(
                    "\"{}\" (UIDNEXT {} MESSAGES {} UNSEEN 0 RECENT 0)",
                    messages.len() + 1,
                    messages.len(),
                    mailbox
                ),
            )
            .await?;
            self.write_response(writer, tag, "OK", "STATUS completed")
                .await?;
        } else {
            self.write_response(writer, tag, "BAD", "Invalid mailbox name")
                .await?;
        }

        Ok(())
    }

    async fn handle_create<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        if parts.len() >= 2 {
            let mailbox = parts[2].trim_matches('"').to_string();
            self.storage_engine
                .create_mailbox(self.safe_username(), &mailbox)
                .await
                .map_err(|error| format!("Failed to create mailbox: {error}"))?;
            self.write_response(writer, tag, "OK", "CREATE completed")
                .await?;
        } else {
            self.write_response(writer, tag, "BAD", "Invalid mailbox name")
                .await?;
        }
        Ok(())
    }

    async fn handle_uid<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        let uid_command = parts[2].to_uppercase();
        match uid_command.as_str() {
            "FETCH" => self.handle_uid_fetch(writer, tag, parts).await?,
            _ => {
                self.write_response(
                    writer,
                    tag,
                    "BAD",
                    &format!("Invalid UID command {uid_command}"),
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn handle_uid_fetch<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
        parts: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        let entries = match &self.index {
            Some(index) => Some(self.folder_entries(index).await?),
            None => None,
        };
        let messages = match &entries {
            Some(entries) => entries.iter().map(|entry| entry.id.clone()).collect(),
            None => self.search_messages("").await?,
        };
        let mut read = Vec::new();

        // Obtain the range of UIDs that are meant to be fetched, converting
        // the string based IMAP range into a rust one
        // Fetch only the messages that exist, as a client may ask past the
        // last one, or of a folder with none
        let range = uid_fetch_range_str(parts[3], messages.len() as u32).ok_or("Invalid range")?;
        let start = (*range.start()).max(1) as usize - 1;
        let end = (*range.end() as usize).min(messages.len());
        let messages_range = messages.get(start..end).unwrap_or_default();

        // Save the message indices in a hashmap for faster lookup
        let message_indices: std::collections::HashMap<_, _> = messages
            .iter()
            .enumerate()
            .map(|(idx, msg)| (msg, idx))
            .collect();

        // Read the content only when it is asked for, or needed for its size
        // when there is no index to tell it
        let content = parts[4..].iter().any(|part| {
            let part = part.trim_matches(['(', ')']);
            part.starts_with("BODY") || part == "RFC822.SIZE" && entries.is_none()
        });

        for message in messages_range {
            let index = message_indices[&message];
            let contents = if content {
                match self.fetch_message(message).await {
                    Ok(contents) => contents,
                    Err(error) => {
                        warn!(id = %message, error = %error, "Skipped unreadable email");
                        continue;
                    }
                }
            } else {
                Vec::new()
            };
            let slices = parts[4..]
                .iter()
                .filter_map(|s| {
                    let trimmed = s.trim_matches(['(', ')']);
                    match trimmed {
                        "FLAGS" => Some(match &entries {
                            Some(entries) => {
                                format!("FLAGS ({})", message_flags(&entries[index])).into_bytes()
                            }
                            None => b"FLAGS (\\Unseen)".to_vec(),
                        }),
                        "RFC822.SIZE" => {
                            let size = match &entries {
                                Some(entries) => entries[index].size as usize,
                                None => contents.len(),
                            };
                            Some(format!("RFC822.SIZE {size}").into_bytes())
                        }
                        "BODY.PEEK[HEADER.FIELDS" => {
                            Some(literal("BODY[HEADER.FIELDS (To From Subject)]", &contents))
                        }
                        "BODY[]" => {
                            read.push(message.clone());
                            Some(literal("BODY[]", &contents))
                        }
                        _ => None,
                    }
                })
                .collect::<Vec<Vec<u8>>>()
                .join(&b' ');
            let uid = index + 1;
            self.write_raw(writer, format!("* {uid} FETCH (UID {uid} ").as_bytes())
                .await;
            self.write_raw(writer, &slices).await;
            self.write_raw(writer, b")\r\n").await;
        }

        // Mark an email as read once its body is fetched, as every other
        // client of the mailbox does
        if let Some(index) = &self.index {
            if !read.is_empty() {
                index
                    .set_seen(self.username(), &read, true)
                    .await
                    .map_err(|error| format!("Failed to mark messages as read: {error}"))?;
            }
        }
        self.write_response(writer, tag, "OK", "UID FETCH completed")
            .await?;
        Ok(())
    }

    async fn handle_capability<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
    ) -> Result<(), Box<dyn Error>> {
        self.write_response(writer, "*", "CAPABILITY", "IMAP4rev1 AUTH=PLAIN")
            .await?;
        self.write_response(writer, tag, "OK", "CAPABILITY completed")
            .await?;
        Ok(())
    }

    async fn handle_noop<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        tag: &str,
    ) -> Result<(), Box<dyn Error>> {
        // Bring the index in line with the stored files, as clients send a
        // NOOP to learn of new email
        if let Err(error) = self.sync_index().await {
            warn!(error = %error, "Failed to sync messages");
        }
        self.write_response(writer, tag, "OK", "NOOP completed")
            .await?;
        Ok(())
    }

    async fn search_messages(&self, _criteria: &str) -> Result<Vec<String>, Box<dyn Error>> {
        if let Some(index) = &self.index {
            let entries = self.folder_entries(index).await?;
            return Ok(entries.into_iter().map(|entry| entry.id).collect());
        }
        let messages = self
            .storage_engine
            .list(self.safe_username())
            .await
            .map_err(|error| format!("Failed to list messages: {error}"))?;
        Ok(messages)
    }

    /// Brings the index of the user in line with the stored files, which
    /// happens on SELECT, EXAMINE and NOOP rather than on every command.
    async fn sync_index(&self) -> Result<(), Box<dyn Error>> {
        if let Some(index) = &self.index {
            index
                .sync(self.username())
                .await
                .map_err(|error| format!("Failed to sync messages: {error}"))?;
        }
        Ok(())
    }

    /// Returns the emails of the selected folder, the inbox by default,
    /// oldest first, as the index holds them.
    async fn folder_entries(
        &self,
        index: &Mailbox<S>,
    ) -> Result<Vec<MessageEntry>, Box<dyn Error>> {
        let folder = self
            .mailbox
            .as_deref()
            .and_then(Folder::parse)
            .unwrap_or(Folder::Inbox);
        let entries = index
            .entries(self.username(), folder)
            .await
            .map_err(|error| format!("Failed to list messages: {error}"))?;
        Ok(entries)
    }

    async fn fetch_message(&self, message_id: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        let content = self
            .storage_engine
            .retrieve(self.safe_username(), message_id)
            .await
            .map_err(|error| format!("Failed to fetch message: {error}"))?;
        Ok(content)
    }

    async fn write_raw<W: AsyncWrite + Unpin>(&self, writer: &mut W, data: &[u8]) {
        debug!(bytes = data.len(), ">> [DATA]");
        writer.write_all(data).await.ok();
    }

    async fn write_inner<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        tag: &str,
        result: &str,
        message: &str,
    ) {
        writer
            .write_all(format!("{tag} {result} {message}\r\n").as_bytes())
            .await
            .ok();
    }

    async fn write_response<W: AsyncWrite + Unpin>(
        &self,
        w: &mut W,
        tag: &str,
        result: &str,
        message: &str,
    ) -> Result<(), Box<dyn Error>> {
        debug!(">> {tag} {result} {message}");
        self.write_inner(w, tag, result, message).await;
        Ok(())
    }

    fn safe_username(&self) -> &str {
        self.safe_username.as_deref().unwrap_or("")
    }

    fn username(&self) -> &str {
        self.username.as_deref().unwrap_or("")
    }
}

/// Returns the attributes of a folder in a `LIST` response, with the
/// special uses of RFC 6154 that let clients find the sent and trash folders.
fn folder_attributes(folder: Folder) -> &'static str {
    match folder {
        Folder::Sent => "\\HasNoChildren \\Sent",
        Folder::Archive => "\\HasNoChildren \\Archive",
        Folder::Trash => "\\HasNoChildren \\Trash",
        _ => "\\HasNoChildren",
    }
}

/// Returns the flags of an email in a `FETCH` response.
fn message_flags(entry: &MessageEntry) -> String {
    let mut flags = Vec::new();
    if entry.seen {
        flags.push("\\Seen");
    }
    if entry.starred {
        flags.push("\\Flagged");
    }
    flags.join(" ")
}

/// Returns an item of a `FETCH` response whose content follows its length,
/// byte for byte.
fn literal(name: &str, content: &[u8]) -> Vec<u8> {
    let mut item = format!("{name} {{{}}}\r\n", content.len()).into_bytes();
    item.extend_from_slice(content);
    item
}

/// The main entry point of the Mailsis IMAP server.
///
/// It initializes the server, listens for incoming connections,
/// and spawns a new task to handle each client.
#[tokio::main]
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

    let crate_root = get_crate_root().unwrap_or_else(|_| PathBuf::from("."));
    let host = std::env::var("HOST").unwrap_or_else(|_| HOST.to_string());
    let port: u16 = std::env::var("PORT")
        .unwrap_or_else(|_| PORT.to_string())
        .parse()
        .unwrap();
    let listening = format!("{host}:{port}");
    let listener = TcpListener::bind(&listening).await.map_err(|error| {
        error!(address = %listening, error = %error, "Failed to bind TCP listener");
        error
    })?;

    // Load the credentials and the mailbox configuration, shared with the
    // other servers, from the same file as them, falling back to the defaults
    let config_path = std::env::var("MAILSIS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| crate_root.join("config.toml"));
    let (auth_config, mailbox_config) = load_config(&config_path)
        .map(|config| (config.smtp.auth, config.mailbox))
        .unwrap_or_else(|error| {
            warn!(
                path = %config_path.display(),
                error = %error,
                "Could not load config, using defaults"
            );
            (AuthConfig::default(), MailboxConfig::default())
        });

    let auth_engine = Arc::new(load_credentials(&auth_config.credentials_file).map_err(
        |error| {
            error!(
                file = %auth_config.credentials_file,
                error = %error,
                "Failed to load credentials"
            );
            error
        },
    )?);

    let storage_engine = Arc::new(FileStorageEngine::new(
        crate_root.join(&mailbox_config.path),
    ));
    let database = Database::connect(&resolve_url(&mailbox_config.database, &crate_root))
        .await
        .map_err(|error| {
            error!(error = %error, "Failed to connect to the database");
            error
        })?;
    database.migrate().await.map_err(|error| {
        error!(error = %error, "Failed to migrate the database");
        error
    })?;
    let rules = mailbox_config
        .types
        .iter()
        .map(KindRule::from_config)
        .collect();
    let index = Arc::new(Mailbox::new(database, storage_engine.clone(), rules));

    info!(address = %listening, "Mailsis-IMAP started");

    loop {
        let (stream, _) = listener.accept().await.map_err(|error| {
            error!(error = %error, "Failed to accept connection");
            error
        })?;
        let auth_engine = auth_engine.clone();
        let storage_engine = storage_engine.clone();
        let index = index.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_client(stream, auth_engine, storage_engine, index).await {
                error!(error = %error, "IMAP session failed");
            }
        });
    }
}

async fn handle_client<A: AuthEngine + 'static, S: StorageEngine + 'static>(
    stream: TcpStream,
    auth_engine: Arc<A>,
    storage_engine: Arc<S>,
    index: Arc<Mailbox<S>>,
) -> Result<(), Box<dyn Error>> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    let mut session = IMAPSession::new(auth_engine, storage_engine).with_index(index);

    session
        .write_response(&mut w, "*", "OK", "Mailsis IMAP ready")
        .await?;

    loop {
        line.clear();
        let bytes = reader.read_line(&mut line).await?;
        if bytes == 0 {
            break;
        }

        let raw = line.trim_end();
        debug!("<< {raw}");

        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }

        let tag = parts[0].to_string();
        let command = parts[1].to_uppercase();

        session
            .handle_command(&mut reader, &mut w, &tag, &command, &parts)
            .await?;
    }

    Ok(())
}

/// Loads the credentials from the file and returns a MemoryAuthEngine.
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
    use std::{collections::HashMap, sync::Arc};

    use mailsis_utils::{EmailMessage, MemoryAuthEngine, MemoryStorageEngine, StorageEngine};
    use tempfile::TempDir;
    use tokio::io::{duplex, AsyncReadExt, BufReader};

    use super::*;

    fn test_session() -> IMAPSession<MemoryAuthEngine, MemoryStorageEngine> {
        let mut map = HashMap::new();
        map.insert("user".to_string(), "pass".to_string());
        let auth = Arc::new(MemoryAuthEngine::from_map(map));
        let storage = Arc::new(MemoryStorageEngine::new());
        IMAPSession::new(auth, storage)
    }

    /// Returns a session signed in as `user@example.com`, whose folders and
    /// flags come from an index with two emails in the inbox.
    async fn test_indexed_session(
        temp_dir: &TempDir,
    ) -> IMAPSession<MemoryAuthEngine, MemoryStorageEngine> {
        let session = test_session();
        let url = format!(
            "sqlite://{}?mode=rwc",
            temp_dir.path().join("test.db").display()
        );
        let database = Database::connect(&url).await.unwrap();
        database.migrate().await.unwrap();
        let storage = session.storage_engine.clone();
        for (id, date) in [
            ("first", "Fri, 18 Dec 2026 10:00:00 +0000"),
            ("second", "Fri, 18 Dec 2026 11:00:00 +0000"),
        ] {
            let raw = format!("Subject: {id}\r\nDate: {date}\r\n\r\nBody");
            let message = EmailMessage::with_id(
                id.to_string(),
                "sender@example.com".to_string(),
                "user@example.com".to_string(),
                String::new(),
                raw,
            );
            storage.store(&message).await.unwrap();
        }
        let index = Arc::new(Mailbox::new(database, storage, vec![]));
        let mut session = session.with_index(index);
        session.authenticated = true;
        session.username = Some("user@example.com".to_string());
        session.safe_username = Some("user_example_com".to_string());
        session
    }

    #[tokio::test]
    async fn test_imap_login_success() {
        let mut session = test_session();

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "LOGIN", "user", "pass"];
        session
            .handle_login(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(session.authenticated);
        assert_eq!(session.username.as_deref(), Some("user"));
        assert!(output.contains("A1 OK LOGIN completed"));
    }

    #[tokio::test]
    async fn test_imap_login_failure() {
        let mut session = test_session();

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "LOGIN", "user", "wrong"];
        session
            .handle_login(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(!session.authenticated);
        assert!(output.contains("A1 NO Invalid credentials"));
    }

    #[tokio::test]
    async fn test_imap_login_bad_syntax() {
        let mut session = test_session();

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "LOGIN", "user"];
        session
            .handle_login(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("A1 BAD Invalid login syntax"));
    }

    #[tokio::test]
    async fn test_imap_logout() {
        let mut session = test_session();
        session.authenticated = true;
        session.username = Some("user".to_string());
        session.mailbox = Some("INBOX".to_string());
        session.safe_username = Some("user".to_string());

        let (mut client, mut server) = duplex(1024);
        session.handle_logout(&mut server, "A1").await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(!session.authenticated);
        assert!(session.username.is_none());
        assert!(session.mailbox.is_none());
        assert!(session.safe_username.is_none());
        assert!(output.contains("A1 OK LOGOUT completed"));
    }

    #[tokio::test]
    async fn test_imap_capability() {
        let mut session = test_session();

        let (mut client, mut server) = duplex(1024);
        session.handle_capability(&mut server, "A1").await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("CAPABILITY IMAP4rev1 AUTH=PLAIN"));
        assert!(output.contains("A1 OK CAPABILITY completed"));
    }

    #[tokio::test]
    async fn test_imap_noop() {
        let mut session = test_session();

        let (mut client, mut server) = duplex(1024);
        session.handle_noop(&mut server, "A1").await.unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "A1 OK NOOP completed\r\n");
    }

    #[tokio::test]
    async fn test_imap_noop_syncs() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        let (_, mut server) = duplex(1024);
        let parts = vec!["A1", "SELECT", "INBOX"];
        session
            .handle_select(&mut server, "A1", &parts)
            .await
            .unwrap();
        let message = EmailMessage::with_id(
            "third".to_string(),
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            String::new(),
            "Subject: third\r\n\r\nBody".to_string(),
        );
        session.storage_engine.store(&message).await.unwrap();

        // A new email shows up on the next NOOP, not on every command
        assert_eq!(session.search_messages("").await.unwrap().len(), 2);
        session.handle_noop(&mut server, "A2").await.unwrap();
        assert_eq!(session.search_messages("").await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn test_imap_unknown_command() {
        let mut session = test_session();

        let (client, server) = duplex(1024);
        let (mut client_read, _client_write) = tokio::io::split(client);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut reader = BufReader::new(server_read);
        let parts = vec!["A1", "XYZZY"];

        session
            .handle_command(&mut reader, &mut server_write, "A1", "XYZZY", &parts)
            .await
            .unwrap();
        drop(server_write);
        drop(reader);

        let mut output = String::new();
        client_read.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("A1 BAD Unknown command (XYZZY)"));
    }

    #[tokio::test]
    async fn test_imap_select_empty_mailbox() {
        let mut session = test_session();
        session.safe_username = Some("user".to_string());

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "SELECT", "INBOX"];
        session
            .handle_select(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("0 EXISTS"));
        assert!(output.contains("A1 OK SELECT completed"));
    }

    #[tokio::test]
    async fn test_imap_select_success() {
        let mut session = test_session();
        session.safe_username = Some("testuser".to_string());
        session
            .storage_engine
            .create_mailbox("testuser", "INBOX")
            .await
            .unwrap();

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "SELECT", "INBOX"];
        session
            .handle_select(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("FLAGS"));
        assert!(output.contains("EXISTS"));
        assert!(output.contains("A1 OK SELECT completed"));
        assert_eq!(session.mailbox.as_deref(), Some("INBOX"));
    }

    #[tokio::test]
    async fn test_imap_list() {
        let mut session = test_session();

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "LIST", "\"\"", "\"*\""];
        session
            .handle_list(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("LIST"));
        assert!(output.contains("INBOX"));
        assert!(output.contains("A1 OK LIST completed"));
    }

    #[tokio::test]
    async fn test_imap_list_folders() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "LIST", "\"\"", "\"*\""];
        session
            .handle_list(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n"));
        assert!(output.contains("* LIST (\\HasNoChildren) \"/\" \"Later\"\r\n"));
        assert!(output.contains("* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n"));
        assert!(output.contains("* LIST (\\HasNoChildren \\Archive) \"/\" \"Archive\"\r\n"));
        assert!(output.contains("* LIST (\\HasNoChildren \\Trash) \"/\" \"Trash\"\r\n"));
        assert!(output.contains("A1 OK LIST completed"));
    }

    #[tokio::test]
    async fn test_imap_select_folder() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "SELECT", "INBOX"];
        session
            .handle_select(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("* FLAGS (\\Seen \\Flagged)"));
        assert!(output.contains("* 2 EXISTS"));
        assert!(output.contains("A1 OK SELECT completed"));

        // Another folder holds only the emails moved to it
        let index = session.index.clone().unwrap();
        index
            .move_to("user@example.com", &["second".to_string()], Folder::Archive)
            .await
            .unwrap();
        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A2", "SELECT", "\"Archive\""];
        session
            .handle_select(&mut server, "A2", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("* 1 EXISTS"));
        assert_eq!(session.mailbox.as_deref(), Some("Archive"));
    }

    #[tokio::test]
    async fn test_imap_select_unknown_folder() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "SELECT", "Spam"];
        session
            .handle_select(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("A1 NO mailbox \"Spam\" does not exist"));
        assert!(session.mailbox.is_none());
    }

    #[tokio::test]
    async fn test_imap_uid_fetch_flags() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        session.mailbox = Some("INBOX".to_string());
        let index = session.index.clone().unwrap();
        index.sync("user@example.com").await.unwrap();
        index
            .set_starred("user@example.com", &["second".to_string()], true)
            .await
            .unwrap();

        let (mut client, mut server) = duplex(4096);
        let parts = vec!["A1", "UID", "FETCH", "1:*", "(FLAGS)"];
        session
            .handle_uid_fetch(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("* 1 FETCH (UID 1 FLAGS ())"));
        assert!(output.contains("* 2 FETCH (UID 2 FLAGS (\\Flagged))"));
        assert!(output.contains("A1 OK UID FETCH completed"));

        // Fetching only the flags leaves the emails unread
        let entries = index
            .entries("user@example.com", Folder::Inbox)
            .await
            .unwrap();
        assert!(entries.iter().all(|entry| !entry.seen));
    }

    #[tokio::test]
    async fn test_imap_uid_fetch_body_marks_read() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        session.mailbox = Some("INBOX".to_string());
        let index = session.index.clone().unwrap();
        index.sync("user@example.com").await.unwrap();

        let (mut client, mut server) = duplex(4096);
        let parts = vec!["A1", "UID", "FETCH", "1", "(BODY[])"];
        session
            .handle_uid_fetch(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("Subject: first"));

        let first = index
            .entry("user@example.com", "first")
            .await
            .unwrap()
            .unwrap();
        let second = index
            .entry("user@example.com", "second")
            .await
            .unwrap()
            .unwrap();
        assert!(first.seen);
        assert!(!second.seen);
    }

    #[tokio::test]
    async fn test_imap_uid_fetch_size() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        session.mailbox = Some("INBOX".to_string());
        let index = session.index.clone().unwrap();
        index.sync("user@example.com").await.unwrap();
        let entries = index
            .entries("user@example.com", Folder::Inbox)
            .await
            .unwrap();
        let raw = index.raw("user@example.com", &entries[0].id).await.unwrap();

        // The size is the one of the email, told by the index when there is one
        for indexed in [true, false] {
            if !indexed {
                session.index = None;
            }
            let mut output = Vec::new();
            let parts = vec!["A1", "UID", "FETCH", "1:9", "(RFC822.SIZE)"];
            session
                .handle_uid_fetch(&mut output, "A1", &parts)
                .await
                .unwrap();
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains(&format!("RFC822.SIZE {})", raw.len())));
        }
    }

    #[tokio::test]
    async fn test_imap_uid_fetch_body_bytes() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        session.mailbox = Some("INBOX".to_string());
        let raw = b"Subject: Latin\r\nDate: Tue, 1 Dec 2026 09:00:00 +0000\r\n\r\ncaf\xe9";
        let message = EmailMessage::with_id(
            "latin".to_string(),
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            String::new(),
            raw.to_vec(),
        );
        session.storage_engine.store(&message).await.unwrap();
        let index = session.index.clone().unwrap();
        index.sync("user@example.com").await.unwrap();

        // The bytes that aren't UTF-8 are sent as stored, and counted right
        let mut output = Vec::new();
        let parts = vec!["A1", "UID", "FETCH", "1:9", "(FLAGS", "BODY[])"];
        session
            .handle_uid_fetch(&mut output, "A1", &parts)
            .await
            .unwrap();
        let expected = [
            format!("FLAGS () BODY[] {{{}}}\r\n", raw.len()).as_bytes(),
            raw,
            b")\r\n",
        ]
        .concat();
        assert!(output
            .windows(expected.len())
            .any(|window| window == expected));
    }

    #[tokio::test]
    async fn test_imap_uid_fetch_without_file() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        session.mailbox = Some("INBOX".to_string());
        let index = session.index.clone().unwrap();
        index.sync("user@example.com").await.unwrap();
        session
            .storage_engine
            .delete("user@example.com", "first")
            .await
            .unwrap();

        // An email without its file still tells its flags, and only its
        // content is left out
        for (fetched, expected) in [
            ("(FLAGS)", vec!["* 1 FETCH", "* 2 FETCH"]),
            ("(BODY[])", vec!["* 2 FETCH"]),
        ] {
            let (mut client, mut server) = duplex(4096);
            let parts = vec!["A1", "UID", "FETCH", "1:*", fetched];
            session
                .handle_uid_fetch(&mut server, "A1", &parts)
                .await
                .unwrap();
            drop(server);

            let mut output = String::new();
            client.read_to_string(&mut output).await.unwrap();
            assert_eq!(output.matches(" FETCH (UID").count(), expected.len());
            assert!(expected.iter().all(|line| output.contains(line)));
            assert!(output.contains("A1 OK UID FETCH completed"));
        }
    }

    #[tokio::test]
    async fn test_imap_uid_fetch_out_of_range() {
        let temp_dir = TempDir::new().unwrap();
        let mut session = test_indexed_session(&temp_dir).await;
        session.mailbox = Some("Archive".to_string());

        // A folder with no email, or a range past the last one, fetches nothing
        for range in ["1:*", "5:9", "3"] {
            let (mut client, mut server) = duplex(4096);
            let parts = vec!["A1", "UID", "FETCH", range, "(FLAGS)"];
            session
                .handle_uid_fetch(&mut server, "A1", &parts)
                .await
                .unwrap();
            drop(server);

            let mut output = String::new();
            client.read_to_string(&mut output).await.unwrap();
            assert_eq!(output, "A1 OK UID FETCH completed\r\n", "{range}");
        }
    }

    #[tokio::test]
    async fn test_imap_create() {
        let mut session = test_session();
        session.safe_username = Some("testuser".to_string());

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "CREATE", "Drafts"];
        session
            .handle_create(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("A1 OK CREATE completed"));
    }

    #[tokio::test]
    async fn test_imap_search_empty() {
        let mut session = test_session();
        session.safe_username = Some("testuser".to_string());
        session
            .storage_engine
            .create_mailbox("testuser", "INBOX")
            .await
            .unwrap();

        let (mut client, mut server) = duplex(1024);
        let parts = vec!["A1", "SEARCH", "ALL"];
        session
            .handle_search(&mut server, "A1", &parts)
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert!(output.contains("SEARCH"));
        assert!(output.contains("A1 OK SEARCH completed"));
    }

    #[tokio::test]
    async fn test_imap_write_response_format() {
        let session = test_session();

        let (mut client, mut server) = duplex(1024);
        session
            .write_response(&mut server, "A1", "OK", "Done")
            .await
            .unwrap();
        drop(server);

        let mut output = String::new();
        client.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "A1 OK Done\r\n");
    }

    #[test]
    fn test_imap_safe_username() {
        let mut session = test_session();
        assert_eq!(session.safe_username(), "");

        session.safe_username = Some("user_at_example".to_string());
        assert_eq!(session.safe_username(), "user_at_example");
    }

    #[test]
    fn test_imap_username() {
        let mut session = test_session();
        assert_eq!(session.username(), "");

        session.username = Some("user@example.com".to_string());
        assert_eq!(session.username(), "user@example.com");
    }

    #[test]
    fn test_folder_attributes() {
        assert_eq!(folder_attributes(Folder::Inbox), "\\HasNoChildren");
        assert_eq!(folder_attributes(Folder::Later), "\\HasNoChildren");
        assert_eq!(folder_attributes(Folder::Sent), "\\HasNoChildren \\Sent");
        assert_eq!(
            folder_attributes(Folder::Archive),
            "\\HasNoChildren \\Archive"
        );
        assert_eq!(folder_attributes(Folder::Trash), "\\HasNoChildren \\Trash");
    }

    #[test]
    fn test_message_flags() {
        let mut entry = MessageEntry::parse("id", "Subject: x\r\n\r\ny", Folder::Inbox, &[]).entry;
        assert_eq!(message_flags(&entry), "");
        entry.seen = true;
        assert_eq!(message_flags(&entry), "\\Seen");
        entry.starred = true;
        assert_eq!(message_flags(&entry), "\\Seen \\Flagged");
    }

    #[test]
    fn test_load_credentials_not_found() {
        let engine = load_credentials("/nonexistent/path.txt").unwrap();
        assert!(engine.is_empty());
    }
}
