//! Folders, flags, conversations and search over the stored emails.
//!
//! The `.eml` files written by a [`StorageEngine`] are indexed into the
//! [`Database`], one row per email, with what is needed to list, group and
//! search them without reading the files again: the date, the people, a
//! preview, the size, the number of files, the conversation it belongs to
//! and its type. The same rows hold the state that every client shares,
//! the folder of each email and whether it was read or starred.
//!
//! [`Mailbox::sync`] brings the index in line with the files, so that the
//! emails stored before the index existed, or by a server that does not
//! write to it, show up with their dates.

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt::Display,
    sync::Arc,
};

use chrono::Utc;
use mail_parser::{Address, HeaderValue, Message, MessageParser};
use serde::{Deserialize, Serialize};
use sqlx::{any::AnyRow, Row};
use tracing::{debug, info, warn};

use crate::{
    determine_match_type, escape_like, extract_pattern, in_list, matches_address, text_column,
    Database, DatabaseError, MatchType, StorageEngine, StorageError, TypeRuleConfig,
};

/// Result type for mailbox operations.
pub type MailboxResult<T> = Result<T, MailboxError>;

/// Errors that can occur during mailbox operations.
#[derive(Debug)]
pub enum MailboxError {
    /// The message is not in the mailbox.
    NotFound,
    /// A database error occurred.
    Database(DatabaseError),
    /// A storage error occurred.
    Storage(StorageError),
}

impl Display for MailboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MailboxError::NotFound => write!(f, "Message not found"),
            MailboxError::Database(error) => write!(f, "{error}"),
            MailboxError::Storage(error) => write!(f, "{error}"),
        }
    }
}

impl Error for MailboxError {}

impl From<DatabaseError> for MailboxError {
    fn from(error: DatabaseError) -> Self {
        MailboxError::Database(error)
    }
}

impl From<sqlx::Error> for MailboxError {
    fn from(error: sqlx::Error) -> Self {
        MailboxError::Database(DatabaseError::Sqlx(error))
    }
}

impl From<StorageError> for MailboxError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::NotFound => MailboxError::NotFound,
            error => MailboxError::Storage(error),
        }
    }
}

/// Most characters kept in the preview of an email.
const PREVIEW_LENGTH: usize = 200;

/// Most characters of an email kept for search, which fits the `TEXT`
/// column of MySQL even when every character takes four bytes.
const SEARCH_LENGTH: usize = 16000;

/// Most characters kept in the short text columns.
const SHORT_LENGTH: usize = 255;

/// Most characters kept of a subject, as long as a line of a header can be.
const SUBJECT_LENGTH: usize = 998;

/// Most people kept of each of the To and Cc headers.
const PEOPLE: usize = 100;

/// Most words of a search, the others are ignored.
const SEARCH_WORDS: usize = 8;

/// Most values bound in a single `IN (...)` clause.
const CHUNK_SIZE: usize = 200;

/// Most conversations in a page.
pub const PAGE_LIMIT: i64 = 200;

/// Number of files parsed at once during a sync.
const SYNC_BATCH: usize = 500;

/// The columns of the `messages` table read into a [`MessageEntry`].
const COLUMNS: &str = "id, folder, seen, starred, message_date, from_name, from_address, \
    to_list, cc_list, subject, preview, size, files, message_id, thread, kind, automatic";

/// Columns of the `messages` table written by [`Mailbox::index_raw`] and
/// [`Mailbox::sync`], in the order they are bound.
const COLUMNS_WRITTEN: &[&str] = &[
    "account",
    "id",
    "folder",
    "seen",
    "starred",
    "message_date",
    "from_name",
    "from_address",
    "to_list",
    "cc_list",
    "subject",
    "preview",
    "size",
    "files",
    "message_id",
    "thread",
    "kind",
    "automatic",
    "search_text",
];

/// A value set on a column by [`Mailbox::update`].
#[derive(Debug, Clone, Copy)]
enum Value {
    Number(i64),
    Text(&'static str),
}

/// A folder of the mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Folder {
    Inbox,
    Later,
    Sent,
    Archive,
    Trash,
}

impl Folder {
    /// Every folder, in the order they are shown.
    pub const ALL: [Folder; 5] = [
        Folder::Inbox,
        Folder::Later,
        Folder::Sent,
        Folder::Archive,
        Folder::Trash,
    ];

    /// Returns the identifier stored in the database.
    pub fn as_str(&self) -> &'static str {
        match self {
            Folder::Inbox => "inbox",
            Folder::Later => "later",
            Folder::Sent => "sent",
            Folder::Archive => "archive",
            Folder::Trash => "trash",
        }
    }

    /// Returns the name of the folder, as IMAP clients show it.
    pub fn name(&self) -> &'static str {
        match self {
            Folder::Inbox => "INBOX",
            Folder::Later => "Later",
            Folder::Sent => "Sent",
            Folder::Archive => "Archive",
            Folder::Trash => "Trash",
        }
    }

    /// Parses a folder from its identifier or name, ignoring case.
    pub fn parse(value: &str) -> Option<Self> {
        Folder::ALL
            .into_iter()
            .find(|folder| folder.as_str().eq_ignore_ascii_case(value))
    }
}

/// The type of an email, that sorts the inbox by what it is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageKind {
    People,
    Receipts,
    Alerts,
    Reading,
}

impl MessageKind {
    /// Every type, in the order they are shown.
    pub const ALL: [MessageKind; 4] = [
        MessageKind::People,
        MessageKind::Receipts,
        MessageKind::Alerts,
        MessageKind::Reading,
    ];

    /// Returns the identifier stored in the database.
    pub fn as_str(&self) -> &'static str {
        match self {
            MessageKind::People => "people",
            MessageKind::Receipts => "receipts",
            MessageKind::Alerts => "alerts",
            MessageKind::Reading => "reading",
        }
    }

    /// Parses a type from its identifier, ignoring case.
    pub fn parse(value: &str) -> Option<Self> {
        MessageKind::ALL
            .into_iter()
            .find(|kind| kind.as_str().eq_ignore_ascii_case(value))
    }
}

/// A rule that sets the type of the emails sent by an address or domain.
#[derive(Debug, Clone)]
pub struct KindRule {
    pub match_type: MatchType,
    pub pattern: String,
    pub kind: MessageKind,
}

impl KindRule {
    /// Creates a rule from its configuration.
    pub fn from_config(config: &TypeRuleConfig) -> Self {
        Self {
            match_type: determine_match_type(&config.address, &config.domain),
            pattern: extract_pattern(&config.address, &config.domain),
            kind: config.kind,
        }
    }

    /// Tests if this rule matches the given sender address.
    pub fn matches(&self, address: &str) -> bool {
        matches_address(&self.match_type, &self.pattern, address)
    }
}

/// A person, as named in the headers of an email.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub name: String,
    pub address: String,
}

/// An email of the mailbox, as kept in the index.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MessageEntry {
    /// Identifier of the stored file.
    pub id: String,
    pub folder: Folder,
    pub seen: bool,
    pub starred: bool,
    /// Date of the email, in milliseconds since the epoch.
    pub date: i64,
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub subject: String,
    pub preview: String,
    /// Size of the stored file, in bytes.
    pub size: i64,
    /// Number of attached files.
    pub files: i64,
    /// The `Message-ID` header, without its angle brackets.
    pub message_id: String,
    /// The conversation that the email belongs to.
    pub thread: String,
    pub kind: MessageKind,
    /// Whether the email was sent by a machine rather than a person.
    pub automatic: bool,
}

/// What [`MessageEntry::parse`] reads from an email, beyond the entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedMessage {
    pub entry: MessageEntry,

    /// The lowercase text that searches look into.
    pub search_text: String,

    /// The `Message-ID` values that the email answers, its parent first.
    pub parents: Vec<String>,
}

impl MessageEntry {
    /// Parses a raw email into its entry, stored in `folder`.
    ///
    /// The date comes from the `Date` header, then from the newest
    /// `Received` header, and lastly from the current time. The thread is
    /// the root of the `References` header, or the email itself, and is
    /// refined by [`Mailbox::index`] from the emails already indexed.
    pub fn parse(
        id: &str,
        raw: impl AsRef<[u8]>,
        folder: Folder,
        rules: &[KindRule],
    ) -> ParsedMessage {
        let raw = raw.as_ref();
        let message = MessageParser::default().parse(raw).unwrap_or_default();

        let from = message
            .from()
            .and_then(|address| address.first())
            .map(|addr| Person {
                name: clean(addr.name().unwrap_or_default().trim(), SHORT_LENGTH),
                address: clean(
                    &addr.address().unwrap_or_default().to_lowercase(),
                    SHORT_LENGTH,
                ),
            })
            .unwrap_or_default();
        let to = people(message.to());
        let cc = people(message.cc());
        let subject = clean(message.subject().unwrap_or_default().trim(), SUBJECT_LENGTH);

        let date = message
            .date()
            .cloned()
            .or_else(|| message.received().and_then(|received| received.date()))
            .map(|date| date.to_timestamp() * 1000)
            .unwrap_or_else(|| Utc::now().timestamp_millis());

        let text = message
            .body_text(0)
            .map(|text| text.into_owned())
            .unwrap_or_default();
        let preview = clean(&collapse(&text), PREVIEW_LENGTH);

        let message_id = clean(message.message_id().unwrap_or_default(), SHORT_LENGTH);
        let references = ids(message.references());
        let mut parents = ids(message.in_reply_to());
        parents.extend(references.iter().rev().cloned());
        let thread = references
            .first()
            .or(parents.first())
            .cloned()
            .unwrap_or_else(|| {
                if message_id.is_empty() {
                    id.to_string()
                } else {
                    message_id.clone()
                }
            });

        let automatic = is_automatic(&message, &from.address);
        let kind = guess_kind(&message, &from.address, &subject, automatic, rules);

        let mut search_text = String::with_capacity(text.len().min(SEARCH_LENGTH) + 256);
        for person in std::iter::once(&from).chain(&to).chain(&cc) {
            search_text.push_str(&person.name);
            search_text.push(' ');
            search_text.push_str(&person.address);
            search_text.push(' ');
        }
        search_text.push_str(&subject);
        search_text.push(' ');
        search_text.push_str(&text);
        let search_text = clean(&collapse(&search_text).to_lowercase(), SEARCH_LENGTH);

        ParsedMessage {
            entry: MessageEntry {
                id: id.to_string(),
                folder,
                seen: false,
                starred: false,
                date,
                from,
                to,
                cc,
                subject,
                preview,
                size: raw.len() as i64,
                files: message.attachment_count() as i64,
                message_id,
                thread: clean(&thread, SHORT_LENGTH),
                kind,
                automatic,
            },
            search_text,
            parents,
        }
    }

    /// Builds an entry from a row of the `messages` table, read with [`COLUMNS`].
    fn from_row(row: &AnyRow) -> MailboxResult<Self> {
        let to_list = text_column(row, "to_list")?;
        let cc_list = text_column(row, "cc_list")?;
        Ok(Self {
            id: row.try_get("id")?,
            folder: Folder::parse(&row.try_get::<String, _>("folder")?).unwrap_or(Folder::Inbox),
            seen: row.try_get::<i64, _>("seen")? != 0,
            starred: row.try_get::<i64, _>("starred")? != 0,
            date: row.try_get("message_date")?,
            from: Person {
                name: row.try_get("from_name")?,
                address: row.try_get("from_address")?,
            },
            to: serde_json::from_str(&to_list).unwrap_or_default(),
            cc: serde_json::from_str(&cc_list).unwrap_or_default(),
            subject: text_column(row, "subject")?,
            preview: row.try_get("preview")?,
            size: row.try_get("size")?,
            files: row.try_get("files")?,
            message_id: row.try_get("message_id")?,
            thread: row.try_get("thread")?,
            kind: MessageKind::parse(&row.try_get::<String, _>("kind")?)
                .unwrap_or(MessageKind::People),
            automatic: row.try_get::<i64, _>("automatic")? != 0,
        })
    }
}

/// A conversation, as listed in a folder.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Conversation {
    pub thread: String,

    /// The newest of its emails that match the listing.
    pub latest: MessageEntry,

    /// Number of its emails that match the listing.
    pub count: i64,

    /// Whether any of its emails that match the listing is unread.
    pub unread: bool,

    /// Whether any of its emails that match the listing is starred.
    pub starred: bool,

    /// Number of files attached to its emails that match the listing.
    pub files: i64,
}

/// Which conversations to list, and which page of them.
#[derive(Debug, Clone, Default)]
pub struct ConversationQuery {
    /// The folder to list, or every folder but the trash when [`None`].
    pub folder: Option<Folder>,

    /// The type to list, or every type when [`None`].
    pub kind: Option<MessageKind>,

    /// Words that the emails must contain, in their people, subject or text.
    pub text: Option<String>,

    pub offset: i64,

    /// Number of conversations in the page, at most [`PAGE_LIMIT`].
    pub limit: i64,
}

/// A page of conversations.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConversationPage {
    /// Number of conversations that match, in every page.
    pub total: i64,
    pub conversations: Vec<Conversation>,
}

/// Unread conversations in each folder, and in each type of the inbox.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct UnreadCounts {
    pub folders: HashMap<Folder, i64>,
    pub kinds: HashMap<MessageKind, i64>,
}

/// What the mailbox of an account holds of one person, as their card
/// shows it. The trash is left out.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct PersonStats {
    pub address: String,
    /// Emails from them.
    pub from_them: i64,
    /// Emails the account wrote to them, in To or in Cc.
    pub from_you: i64,
    /// Files they sent.
    pub files: i64,
    /// Whether they send email as machines do.
    pub automatic: bool,
    /// Emails in the Sent folder, when the person is the account itself.
    pub sent: Option<i64>,
    /// The newest email of each of their newest conversations, newest first.
    pub conversations: Vec<MessageEntry>,
}

/// What a [`Mailbox::sync`] changed in the index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncResult {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// The emails of every user, with their folders, flags and conversations.
pub struct Mailbox<S: StorageEngine> {
    database: Database,
    storage: Arc<S>,
    rules: Vec<KindRule>,
}

impl<S: StorageEngine> Mailbox<S> {
    /// Creates a mailbox over the emails of `storage`, indexed in `database`,
    /// whose schema must be up to date.
    pub fn new(database: Database, storage: Arc<S>, rules: Vec<KindRule>) -> Self {
        Self {
            database,
            storage,
            rules,
        }
    }

    /// Returns the database of the index.
    pub fn database(&self) -> &Database {
        &self.database
    }

    /// Returns the storage engine of the emails.
    pub fn storage(&self) -> &Arc<S> {
        &self.storage
    }

    /// Brings the index of `account` in line with its stored emails, adding
    /// the new ones to the inbox, unread, and dropping the ones that are gone.
    ///
    /// Files that can't be read, and emails that the database refuses, are
    /// skipped, and tried again on the next sync. When the storage holds
    /// nothing of an account that the index holds, as when its folder can't
    /// be reached for a while, the index is kept rather than emptied.
    pub async fn sync(&self, account: &str) -> MailboxResult<SyncResult> {
        // Read the index before the files, so that an email indexed meanwhile,
        // before its file is stored, is never taken for one that is gone
        let rows = sqlx::query(
            &self
                .database
                .sql("SELECT id FROM messages WHERE account = ?"),
        )
        .bind(account)
        .fetch_all(self.database.pool())
        .await?;
        let mut indexed = HashSet::with_capacity(rows.len());
        for row in rows {
            indexed.insert(row.try_get::<String, _>(0)?);
        }
        let stored: HashSet<String> = self.storage.list(account).await?.into_iter().collect();
        if stored.is_empty() && !indexed.is_empty() {
            warn!(
                account = %account,
                indexed = indexed.len(),
                "No stored email of an indexed account, index kept"
            );
            return Ok(SyncResult::default());
        }

        let mut removed: Vec<String> = indexed.difference(&stored).cloned().collect();
        removed.sort();
        for chunk in removed.chunks(CHUNK_SIZE) {
            let sql = format!(
                "DELETE FROM messages WHERE account = ? AND id IN ({})",
                in_list(chunk.len())
            );
            let sql = self.database.sql(&sql);
            let mut query = sqlx::query(&sql).bind(account);
            for id in chunk {
                query = query.bind(id);
            }
            query.execute(self.database.pool()).await?;
        }

        let mut pending: Vec<String> = stored.difference(&indexed).cloned().collect();
        pending.sort();
        let mut added = Vec::with_capacity(pending.len());
        for batch in pending.chunks(SYNC_BATCH) {
            // Parse the whole batch first and index it oldest first, so that
            // the replies find the conversation of the email they answer
            let mut parsed = Vec::with_capacity(batch.len());
            for id in batch {
                match self.storage.retrieve(account, id).await {
                    Ok(raw) => {
                        parsed.push(MessageEntry::parse(id, &raw, Folder::Inbox, &self.rules))
                    }
                    Err(error) => {
                        warn!(account = %account, id = %id, error = %error, "Skipped unreadable email")
                    }
                }
            }
            parsed.sort_by_key(|parsed| parsed.entry.date);
            for message in parsed {
                let id = message.entry.id.clone();
                match self.insert(account, message, false).await {
                    Ok((_, true)) => added.push(id),
                    Ok((_, false)) => {}
                    Err(error) => {
                        warn!(account = %account, id = %id, error = %error, "Skipped refused email")
                    }
                }
            }
        }

        if !added.is_empty() || !removed.is_empty() {
            info!(
                account = %account,
                added = added.len(),
                removed = removed.len(),
                "Mailbox synced"
            );
        }
        Ok(SyncResult { added, removed })
    }

    /// Indexes the stored email `id` of `account` in `folder`, replacing the
    /// entry it may already have, and returns its new entry.
    pub async fn index(
        &self,
        account: &str,
        id: &str,
        folder: Folder,
        seen: bool,
    ) -> MailboxResult<MessageEntry> {
        let raw = self.storage.retrieve(account, id).await?;
        self.index_raw(account, id, &raw, folder, seen).await
    }

    /// Indexes an email of `account` from its raw content, as `id` in
    /// `folder`, replacing the entry it may already have.
    ///
    /// Index an email of one's own once its file is stored, as a sync drops
    /// an entry without a file, while one that took the file for a new email
    /// of the inbox is put right by this.
    pub async fn index_raw(
        &self,
        account: &str,
        id: &str,
        raw: impl AsRef<[u8]>,
        folder: Folder,
        seen: bool,
    ) -> MailboxResult<MessageEntry> {
        let mut parsed = MessageEntry::parse(id, raw, folder, &self.rules);
        parsed.entry.seen = seen;
        let (entry, _) = self.insert(account, parsed, true).await?;
        debug!(account = %account, id = %id, folder = folder.as_str(), "Indexed email");
        Ok(entry)
    }

    /// Writes a parsed email to the index, in the conversation of the
    /// email it answers when that one is already indexed, replacing the
    /// entry it may already have when `replace`, or keeping it otherwise,
    /// and tells whether it was written.
    async fn insert(
        &self,
        account: &str,
        parsed: ParsedMessage,
        replace: bool,
    ) -> MailboxResult<(MessageEntry, bool)> {
        let ParsedMessage {
            mut entry,
            search_text,
            parents,
        } = parsed;
        let parents: Vec<&String> = parents.iter().take(CHUNK_SIZE).collect();
        if !parents.is_empty() {
            let sql = format!(
                "SELECT message_id, thread FROM messages WHERE account = ? AND message_id IN ({})",
                in_list(parents.len())
            );
            let sql = self.database.sql(&sql);
            let mut query = sqlx::query(&sql).bind(account);
            for parent in &parents {
                query = query.bind(*parent);
            }
            let threads: HashMap<String, String> = query
                .fetch_all(self.database.pool())
                .await?
                .iter()
                .filter_map(|row| Some((row.try_get(0).ok()?, row.try_get(1).ok()?)))
                .collect();
            if let Some(thread) = parents.iter().find_map(|parent| threads.get(*parent)) {
                entry.thread = thread.clone();
            }
        }

        let sql = self
            .database
            .upsert("messages", COLUMNS_WRITTEN, &["account", "id"], replace);
        let written = sqlx::query(&sql)
            .bind(account)
            .bind(&entry.id)
            .bind(entry.folder.as_str())
            .bind(entry.seen as i64)
            .bind(entry.starred as i64)
            .bind(entry.date)
            .bind(&entry.from.name)
            .bind(&entry.from.address)
            .bind(serde_json::to_string(&entry.to).unwrap_or_default())
            .bind(serde_json::to_string(&entry.cc).unwrap_or_default())
            .bind(&entry.subject)
            .bind(&entry.preview)
            .bind(entry.size)
            .bind(entry.files)
            .bind(&entry.message_id)
            .bind(&entry.thread)
            .bind(entry.kind.as_str())
            .bind(entry.automatic as i64)
            .bind(search_text)
            .execute(self.database.pool())
            .await?
            .rows_affected();
        Ok((entry, written > 0))
    }

    /// Returns the entry of the email `id` of `account`, if it is indexed.
    pub async fn entry(&self, account: &str, id: &str) -> MailboxResult<Option<MessageEntry>> {
        let sql = format!("SELECT {COLUMNS} FROM messages WHERE account = ? AND id = ?");
        let sql = self.database.sql(&sql);
        let row = sqlx::query(&sql)
            .bind(account)
            .bind(id)
            .fetch_optional(self.database.pool())
            .await?;
        row.as_ref().map(MessageEntry::from_row).transpose()
    }

    /// Returns the emails of `account` in `folder`, oldest first.
    pub async fn entries(&self, account: &str, folder: Folder) -> MailboxResult<Vec<MessageEntry>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM messages WHERE account = ? AND folder = ? \
             ORDER BY message_date, id"
        );
        let sql = self.database.sql(&sql);
        let rows = sqlx::query(&sql)
            .bind(account)
            .bind(folder.as_str())
            .fetch_all(self.database.pool())
            .await?;
        rows.iter().map(MessageEntry::from_row).collect()
    }

    /// Returns the raw content of the email `id` of `account`, as stored.
    ///
    /// Only emails in the index are served, so that an identifier from
    /// outside can't reach a file that isn't one of the user's emails.
    pub async fn raw(&self, account: &str, id: &str) -> MailboxResult<Vec<u8>> {
        if self.entry(account, id).await?.is_none() {
            return Err(MailboxError::NotFound);
        }
        Ok(self.storage.retrieve(account, id).await?)
    }

    /// Lists a page of the conversations of `account`, newest first.
    pub async fn conversations(
        &self,
        account: &str,
        query: &ConversationQuery,
    ) -> MailboxResult<ConversationPage> {
        let (filter, values) = Self::filter(query);

        let sql = format!("SELECT COUNT(DISTINCT thread) FROM messages WHERE {filter}");
        let sql = self.database.sql(&sql);
        let mut count = sqlx::query(&sql).bind(account);
        for value in &values {
            count = count.bind(value);
        }
        let total: i64 = count.fetch_one(self.database.pool()).await?.try_get(0)?;

        let sql = format!(
            "SELECT thread, MAX(message_date) AS latest FROM messages WHERE {filter} \
             GROUP BY thread ORDER BY latest DESC, thread LIMIT ? OFFSET ?"
        );
        let sql = self.database.sql(&sql);
        let mut threads = sqlx::query(&sql).bind(account);
        for value in &values {
            threads = threads.bind(value);
        }
        let threads: Vec<(String, i64)> = threads
            .bind(query.limit.clamp(0, PAGE_LIMIT))
            .bind(query.offset.max(0))
            .fetch_all(self.database.pool())
            .await?
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<Result<_, sqlx::Error>>()?;

        let mut conversations = Vec::with_capacity(threads.len());
        if !threads.is_empty() {
            // Read whole only the emails with the date of a newest one, as a
            // conversation of alerts can hold thousands, and count the others
            // in place. Add zero to the date to find the emails by their
            // conversation, as SQLite tries every date of each one otherwise
            let list = in_list(threads.len());
            let sql = format!(
                "SELECT {COLUMNS} FROM messages WHERE {filter} AND thread IN ({list}) \
                 AND message_date + 0 IN ({list})"
            );
            let sql = self.database.sql(&sql);
            let mut entries = sqlx::query(&sql).bind(account);
            for value in &values {
                entries = entries.bind(value);
            }
            for (thread, _) in &threads {
                entries = entries.bind(thread);
            }
            for (_, date) in &threads {
                entries = entries.bind(date);
            }
            let mut latest: HashMap<String, MessageEntry> = HashMap::new();
            for row in entries.fetch_all(self.database.pool()).await? {
                let entry = MessageEntry::from_row(&row)?;
                match latest.get(&entry.thread) {
                    Some(other) if (other.date, &other.id) > (entry.date, &entry.id) => {}
                    _ => {
                        latest.insert(entry.thread.clone(), entry);
                    }
                }
            }

            let sql = format!(
                "SELECT thread, COUNT(*), MIN(seen), MAX(starred), {} FROM messages \
                 WHERE {filter} AND thread IN ({list}) GROUP BY thread",
                self.database.sum("files")
            );
            let sql = self.database.sql(&sql);
            let mut totals = sqlx::query(&sql).bind(account);
            for value in &values {
                totals = totals.bind(value);
            }
            for (thread, _) in &threads {
                totals = totals.bind(thread);
            }
            for row in totals.fetch_all(self.database.pool()).await? {
                let thread: String = row.try_get(0)?;
                let Some(latest) = latest.remove(&thread) else {
                    continue;
                };
                conversations.push(Conversation {
                    thread,
                    latest,
                    count: row.try_get(1)?,
                    unread: row.try_get::<i64, _>(2)? == 0,
                    starred: row.try_get::<i64, _>(3)? != 0,
                    files: row.try_get(4)?,
                });
            }
            let place = |thread: &str| threads.iter().position(|(each, _)| each == thread);
            conversations.sort_by_key(|conversation| place(&conversation.thread));
        }

        Ok(ConversationPage {
            total,
            conversations,
        })
    }

    /// Returns the `WHERE` clause of a listing, whose first value is the
    /// account, followed by the returned values.
    fn filter(query: &ConversationQuery) -> (String, Vec<String>) {
        let mut filter = String::from("account = ?");
        let mut values = Vec::new();
        match query.folder {
            Some(folder) => {
                filter.push_str(" AND folder = ?");
                values.push(folder.as_str().to_string());
            }
            None => {
                filter.push_str(" AND folder <> ?");
                values.push(Folder::Trash.as_str().to_string());
            }
        }
        if let Some(kind) = query.kind {
            filter.push_str(" AND kind = ?");
            values.push(kind.as_str().to_string());
        }
        if let Some(text) = &query.text {
            for word in text.split_whitespace().take(SEARCH_WORDS) {
                let word = clean(&word.to_lowercase(), SHORT_LENGTH);
                filter.push_str(" AND search_text LIKE ? ESCAPE '!'");
                values.push(format!("%{}%", escape_like(&word)));
            }
        }
        (filter, values)
    }

    /// Returns every email of the conversation `thread` of `account`, oldest
    /// first, leaving out the ones in the trash unless `trash` is set.
    pub async fn conversation(
        &self,
        account: &str,
        thread: &str,
        trash: bool,
    ) -> MailboxResult<Vec<MessageEntry>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM messages WHERE account = ? AND thread = ?{} \
             ORDER BY message_date, id",
            if trash { "" } else { " AND folder <> ?" }
        );
        let sql = self.database.sql(&sql);
        let mut query = sqlx::query(&sql).bind(account).bind(thread);
        if !trash {
            query = query.bind(Folder::Trash.as_str());
        }
        let rows = query.fetch_all(self.database.pool()).await?;
        rows.iter().map(MessageEntry::from_row).collect()
    }

    /// Counts the unread conversations of `account` in each folder, and in
    /// each type of the inbox.
    pub async fn unread_counts(&self, account: &str) -> MailboxResult<UnreadCounts> {
        let mut counts = UnreadCounts::default();
        let rows = sqlx::query(&self.database.sql(
            "SELECT folder, COUNT(DISTINCT thread) FROM messages \
             WHERE account = ? AND seen = 0 GROUP BY folder",
        ))
        .bind(account)
        .fetch_all(self.database.pool())
        .await?;
        for row in rows {
            if let Some(folder) = Folder::parse(&row.try_get::<String, _>(0)?) {
                counts.folders.insert(folder, row.try_get(1)?);
            }
        }
        let rows = sqlx::query(&self.database.sql(
            "SELECT kind, COUNT(DISTINCT thread) FROM messages \
             WHERE account = ? AND seen = 0 AND folder = ? GROUP BY kind",
        ))
        .bind(account)
        .bind(Folder::Inbox.as_str())
        .fetch_all(self.database.pool())
        .await?;
        for row in rows {
            if let Some(kind) = MessageKind::parse(&row.try_get::<String, _>(0)?) {
                counts.kinds.insert(kind, row.try_get(1)?);
            }
        }
        Ok(counts)
    }

    /// Returns what the mailbox of `account` holds of the person `address`:
    /// the emails from them and to them, the files they sent, and up to
    /// `limit` of their newest conversations, besides the one `besides`.
    pub async fn person(
        &self,
        account: &str,
        address: &str,
        besides: Option<&str>,
        limit: i64,
    ) -> MailboxResult<PersonStats> {
        let trash = Folder::Trash.as_str();
        let pool = self.database.pool();

        let row = sqlx::query(&self.database.sql(
            "SELECT COUNT(*), COUNT(CASE WHEN automatic <> 0 THEN 1 END) FROM messages \
             WHERE account = ? AND folder <> ? AND from_address = ?",
        ))
        .bind(account)
        .bind(trash)
        .bind(address)
        .fetch_one(pool)
        .await?;
        let from_them: i64 = row.try_get(0)?;
        let automatic: i64 = row.try_get(1)?;

        // Read only the emails with files, so that the sum is the same
        // whatever the database makes of SUM
        let files = sqlx::query(&self.database.sql(
            "SELECT files FROM messages \
             WHERE account = ? AND folder <> ? AND from_address = ? AND files > 0",
        ))
        .bind(account)
        .bind(trash)
        .bind(address)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| row.try_get::<i64, _>(0))
        .sum::<Result<i64, _>>()?;

        // Match the address as a JSON string, as the recipients are kept as JSON
        let written = serde_json::to_string(address).unwrap_or_default();
        let pattern = format!("%\"address\":{}%", escape_like(&written));
        let from_you: i64 = sqlx::query(&self.database.sql(
            "SELECT COUNT(*) FROM messages WHERE account = ? AND folder <> ? \
             AND from_address = ? AND (to_list LIKE ? ESCAPE '!' OR cc_list LIKE ? ESCAPE '!')",
        ))
        .bind(account)
        .bind(trash)
        .bind(account)
        .bind(&pattern)
        .bind(&pattern)
        .fetch_one(pool)
        .await?
        .try_get(0)?;

        let sent = if address == account {
            let sent: i64 = sqlx::query(
                &self
                    .database
                    .sql("SELECT COUNT(*) FROM messages WHERE account = ? AND folder = ?"),
            )
            .bind(account)
            .bind(Folder::Sent.as_str())
            .fetch_one(pool)
            .await?
            .try_get(0)?;
            Some(sent)
        } else {
            None
        };

        let threads: Vec<String> = sqlx::query(&self.database.sql(
            "SELECT thread, MAX(message_date) AS latest FROM messages \
             WHERE account = ? AND folder <> ? AND thread <> ? AND (from_address = ? \
             OR (from_address = ? AND (to_list LIKE ? ESCAPE '!' OR cc_list LIKE ? ESCAPE '!'))) \
             GROUP BY thread ORDER BY latest DESC, thread LIMIT ?",
        ))
        .bind(account)
        .bind(trash)
        .bind(besides.unwrap_or_default())
        .bind(address)
        .bind(account)
        .bind(&pattern)
        .bind(&pattern)
        .bind(limit.clamp(0, PAGE_LIMIT))
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| row.try_get(0))
        .collect::<Result<_, _>>()?;

        let mut conversations = Vec::with_capacity(threads.len());
        if !threads.is_empty() {
            let sql = format!(
                "SELECT {COLUMNS} FROM messages WHERE account = ? AND folder <> ? \
                 AND thread IN ({})",
                in_list(threads.len())
            );
            let sql = self.database.sql(&sql);
            let mut entries = sqlx::query(&sql).bind(account).bind(trash);
            for thread in &threads {
                entries = entries.bind(thread);
            }
            let mut newest: HashMap<String, MessageEntry> = HashMap::new();
            for row in entries.fetch_all(pool).await? {
                let entry = MessageEntry::from_row(&row)?;
                let kept = newest.get(&entry.thread);
                if kept.is_none_or(|kept| (entry.date, &entry.id) > (kept.date, &kept.id)) {
                    newest.insert(entry.thread.clone(), entry);
                }
            }
            conversations.extend(threads.iter().filter_map(|thread| newest.remove(thread)));
        }

        Ok(PersonStats {
            address: address.to_string(),
            from_them,
            from_you,
            files,
            automatic: automatic > 0,
            sent,
            conversations,
        })
    }

    /// Marks the emails `ids` of `account` as read or unread.
    pub async fn set_seen(&self, account: &str, ids: &[String], seen: bool) -> MailboxResult<u64> {
        self.update(account, ids, "seen", Value::Number(seen as i64))
            .await
    }

    /// Stars or unstars the emails `ids` of `account`.
    pub async fn set_starred(
        &self,
        account: &str,
        ids: &[String],
        starred: bool,
    ) -> MailboxResult<u64> {
        self.update(account, ids, "starred", Value::Number(starred as i64))
            .await
    }

    /// Moves the emails `ids` of `account` to `folder`.
    pub async fn move_to(
        &self,
        account: &str,
        ids: &[String],
        folder: Folder,
    ) -> MailboxResult<u64> {
        self.update(account, ids, "folder", Value::Text(folder.as_str()))
            .await
    }

    /// Sets a column of the emails `ids` of `account`, returning how many changed.
    async fn update(
        &self,
        account: &str,
        ids: &[String],
        column: &str,
        value: Value,
    ) -> MailboxResult<u64> {
        let mut changed = 0;
        for chunk in ids.chunks(CHUNK_SIZE) {
            let sql = format!(
                "UPDATE messages SET {column} = ? WHERE account = ? AND id IN ({})",
                in_list(chunk.len())
            );
            let sql = self.database.sql(&sql);
            let mut query = match value {
                Value::Number(number) => sqlx::query(&sql).bind(number),
                Value::Text(text) => sqlx::query(&sql).bind(text),
            };
            query = query.bind(account);
            for id in chunk {
                query = query.bind(id);
            }
            changed += query.execute(self.database.pool()).await?.rows_affected();
        }
        Ok(changed)
    }

    /// Deletes the emails `ids` of `account` for good, from the index and
    /// from the storage, returning how many were deleted.
    ///
    /// Only emails in the index are deleted, so that an identifier from
    /// outside can't remove a file that isn't one of the user's emails.
    pub async fn delete(&self, account: &str, ids: &[String]) -> MailboxResult<u64> {
        let mut deleted = 0;
        for id in ids {
            if self.entry(account, id).await?.is_none() {
                continue;
            }
            match self.storage.delete(account, id).await {
                Ok(()) | Err(StorageError::NotFound) => (),
                Err(error) => return Err(error.into()),
            }
            deleted += sqlx::query(
                &self
                    .database
                    .sql("DELETE FROM messages WHERE account = ? AND id = ?"),
            )
            .bind(account)
            .bind(id)
            .execute(self.database.pool())
            .await?
            .rows_affected();
        }
        Ok(deleted)
    }
}

/// Returns the people of an address header, groups included.
pub fn people(address: Option<&Address>) -> Vec<Person> {
    address
        .map(|address| {
            address
                .iter()
                .map(|addr| Person {
                    name: clean(addr.name().unwrap_or_default().trim(), SHORT_LENGTH),
                    address: clean(
                        &addr.address().unwrap_or_default().to_lowercase(),
                        SHORT_LENGTH,
                    ),
                })
                .filter(|person| !person.address.is_empty())
                .take(PEOPLE)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns the message identifiers of a header such as `References`.
fn ids(value: &HeaderValue) -> Vec<String> {
    value
        .as_text_list()
        .map(|list| {
            list.iter()
                .map(|id| clean(id, SHORT_LENGTH))
                .filter(|id| !id.is_empty())
                .collect()
        })
        .or_else(|| value.as_text().map(|id| vec![clean(id, SHORT_LENGTH)]))
        .unwrap_or_default()
}

/// Local parts of the addresses that machines send from.
const AUTOMATIC_SENDERS: &[&str] = &[
    "noreply",
    "donotreply",
    "mailerdaemon",
    "postmaster",
    "notifications",
    "notification",
    "notify",
    "alerts",
    "alert",
    "bounce",
    "bounces",
];

/// Local parts of the addresses that send receipts, bills and tickets.
const RECEIPT_SENDERS: &[&str] = &[
    "orders", "order", "billing", "bills", "bill", "invoices", "invoice", "receipts", "receipt",
    "tickets", "ticket", "payments", "payment", "booking", "bookings", "shop", "store", "sales",
];

/// Words of a subject that tell of a purchase.
const RECEIPT_WORDS: &[&str] = &[
    "receipt",
    "receipts",
    "invoice",
    "invoices",
    "order",
    "orders",
    "payment",
    "payments",
    "bill",
    "ticket",
    "tickets",
    "booking",
    "purchase",
    "refund",
    "reservation",
];

/// Returns the local part of an address, lowercase and without punctuation,
/// so that `No-Reply` and `no_reply` both read `noreply`.
fn local_part(address: &str) -> String {
    address
        .split('@')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|char| char.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Tells whether an email was sent by a machine: an automatic reply or
/// notification, a list, or an address that nobody reads.
fn is_automatic(message: &Message, address: &str) -> bool {
    let auto_submitted = message
        .header_raw("Auto-Submitted")
        .map(|value| !value.trim().eq_ignore_ascii_case("no"))
        .unwrap_or(false);
    let precedence = message
        .header_raw("Precedence")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "bulk" | "list" | "junk"
            )
        })
        .unwrap_or(false);
    let local = local_part(address);
    auto_submitted
        || precedence
        || is_listed(message)
        || AUTOMATIC_SENDERS
            .iter()
            .any(|sender| local == *sender || local.contains("noreply"))
        || RECEIPT_SENDERS.contains(&local.as_str())
}

/// Tells whether an email was sent to a list, such as a newsletter.
fn is_listed(message: &Message) -> bool {
    message.header_raw("List-Id").is_some() || message.header_raw("List-Unsubscribe").is_some()
}

/// Guesses the type of an email, from the rules first, and then from who
/// sent it and how.
fn guess_kind(
    message: &Message,
    address: &str,
    subject: &str,
    automatic: bool,
    rules: &[KindRule],
) -> MessageKind {
    if let Some(rule) = rules.iter().find(|rule| rule.matches(address)) {
        return rule.kind;
    }
    let local = local_part(address);
    let subject = subject.to_lowercase();
    let receipt_word = subject
        .split(|char: char| !char.is_alphanumeric())
        .any(|word| RECEIPT_WORDS.contains(&word));
    if RECEIPT_SENDERS.contains(&local.as_str()) || (automatic && receipt_word) {
        return MessageKind::Receipts;
    }
    if is_listed(message) {
        return MessageKind::Reading;
    }
    if automatic {
        return MessageKind::Alerts;
    }
    MessageKind::People
}

/// Collapses every run of whitespace into a single space.
fn collapse(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Keeps a string to at most `max` characters, without the control
/// characters that a database may refuse, such as the NUL of PostgreSQL.
fn clean(value: &str, max: usize) -> String {
    value
        .chars()
        .filter(|char| !char.is_control())
        .take(max)
        .collect()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::{EmailMessage, FileStorageEngine, MemoryStorageEngine};

    const ACCOUNT: &str = "nora@example.com";

    struct TestMailbox {
        mailbox: Mailbox<MemoryStorageEngine>,
        _temp_dir: TempDir,
    }

    async fn test_mailbox(rules: Vec<KindRule>) -> TestMailbox {
        let temp_dir = TempDir::new().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            temp_dir.path().join("test.db").display()
        );
        let database = Database::connect(&url).await.unwrap();
        database.migrate().await.unwrap();
        let storage = Arc::new(MemoryStorageEngine::new());
        TestMailbox {
            mailbox: Mailbox::new(database, storage, rules),
            _temp_dir: temp_dir,
        }
    }

    async fn store(mailbox: &Mailbox<MemoryStorageEngine>, account: &str, id: &str, raw: &str) {
        let message = EmailMessage::with_id(
            id.to_string(),
            "sender@example.com".to_string(),
            account.to_string(),
            String::new(),
            raw.to_string(),
        );
        mailbox.storage().store(&message).await.unwrap();
    }

    fn email(from: &str, subject: &str, date: &str, extra: &str, body: &str) -> String {
        format!(
            "From: {from}\r\nTo: Nora Vale <nora@example.com>\r\nSubject: {subject}\r\n\
             Date: {date}\r\n{extra}\r\n{body}"
        )
    }

    fn ids(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn query(folder: Option<Folder>) -> ConversationQuery {
        ConversationQuery {
            folder,
            limit: 50,
            ..Default::default()
        }
    }

    #[test]
    fn test_mailbox_error_display() {
        assert_eq!(MailboxError::NotFound.to_string(), "Message not found");
        assert_eq!(
            MailboxError::Database(DatabaseError::Url("x".to_string())).to_string(),
            "Unsupported database URL: x"
        );
        assert_eq!(
            MailboxError::Storage(StorageError::EngineError("full".to_string())).to_string(),
            "Storage error: full"
        );
    }

    #[test]
    fn test_mailbox_error_from() {
        assert!(matches!(
            MailboxError::from(StorageError::NotFound),
            MailboxError::NotFound
        ));
        assert!(matches!(
            MailboxError::from(StorageError::EngineError("x".to_string())),
            MailboxError::Storage(_)
        ));
        assert!(matches!(
            MailboxError::from(sqlx::Error::RowNotFound),
            MailboxError::Database(DatabaseError::Sqlx(_))
        ));
        assert!(matches!(
            MailboxError::from(DatabaseError::Url("x".to_string())),
            MailboxError::Database(DatabaseError::Url(_))
        ));
    }

    #[test]
    fn test_folder() {
        assert_eq!(Folder::Inbox.as_str(), "inbox");
        assert_eq!(Folder::Later.as_str(), "later");
        assert_eq!(Folder::Sent.as_str(), "sent");
        assert_eq!(Folder::Archive.as_str(), "archive");
        assert_eq!(Folder::Trash.as_str(), "trash");
        assert_eq!(Folder::Inbox.name(), "INBOX");
        assert_eq!(Folder::Later.name(), "Later");
        assert_eq!(Folder::Sent.name(), "Sent");
        assert_eq!(Folder::Archive.name(), "Archive");
        assert_eq!(Folder::Trash.name(), "Trash");
        assert_eq!(Folder::parse("INBOX"), Some(Folder::Inbox));
        assert_eq!(Folder::parse("sent"), Some(Folder::Sent));
        assert_eq!(Folder::parse("Trash"), Some(Folder::Trash));
        assert_eq!(Folder::parse("Spam"), None);
        assert_eq!(Folder::parse(""), None);
    }

    #[test]
    fn test_message_kind() {
        for kind in MessageKind::ALL {
            assert_eq!(MessageKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(MessageKind::parse("ALERTS"), Some(MessageKind::Alerts));
        assert_eq!(MessageKind::parse("spam"), None);
    }

    #[test]
    fn test_kind_rule() {
        let rule = KindRule::from_config(&TypeRuleConfig {
            address: None,
            domain: Some("*.ci.example".to_string()),
            kind: MessageKind::Alerts,
        });
        assert_eq!(rule.match_type, MatchType::WildcardDomain);
        assert_eq!(rule.kind, MessageKind::Alerts);
        assert!(rule.matches("builds@eu.ci.example"));
        assert!(rule.matches("builds@ci.example"));
        assert!(!rule.matches("builds@notci.example"));

        let rule = KindRule::from_config(&TypeRuleConfig {
            address: Some("tickets@rail.example".to_string()),
            domain: None,
            kind: MessageKind::Receipts,
        });
        assert_eq!(rule.match_type, MatchType::ExactAddress);
        assert!(rule.matches("Tickets@Rail.example"));
        assert!(!rule.matches("help@rail.example"));
    }

    #[test]
    fn test_message_entry_parse() {
        let raw = "From: =?UTF-8?Q?Tom=C3=A1s_Reis?= <Tomas@NorthPier.example>\r\n\
            To: Nora Vale <nora@example.com>, ravi@menon.example\r\n\
            Cc: Sofia Marchetti <sofia@marchetti.example>\r\n\
            Subject: Menu for Saturday\r\n\
            Date: Sat, 19 Dec 2026 17:42:00 +0000\r\n\
            Message-ID: <menu-2@northpier.example>\r\n\
            References: <menu-1@northpier.example> <menu-1b@example.com>\r\n\
            In-Reply-To: <menu-1b@example.com>\r\n\
            MIME-Version: 1.0\r\n\
            Content-Type: multipart/mixed; boundary=\"b\"\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            Perfect.   Then this\r\n\r\nis the plan.\r\n\
            --b\r\n\
            Content-Type: application/pdf; name=\"menu.pdf\"\r\n\
            Content-Disposition: attachment; filename=\"menu.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            JVBERg==\r\n\
            --b--\r\n";
        let parsed = MessageEntry::parse("abc", raw, Folder::Inbox, &[]);
        let entry = &parsed.entry;
        assert_eq!(entry.id, "abc");
        assert_eq!(entry.folder, Folder::Inbox);
        assert!(!entry.seen);
        assert!(!entry.starred);
        assert_eq!(entry.date, 1797702120000);
        assert_eq!(entry.from.name, "Tomás Reis");
        assert_eq!(entry.from.address, "tomas@northpier.example");
        assert_eq!(entry.to.len(), 2);
        assert_eq!(entry.to[0].name, "Nora Vale");
        assert_eq!(entry.to[1].address, "ravi@menon.example");
        assert_eq!(entry.cc[0].address, "sofia@marchetti.example");
        assert_eq!(entry.subject, "Menu for Saturday");
        assert_eq!(entry.preview, "Perfect. Then this is the plan.");
        assert_eq!(entry.size, raw.len() as i64);
        assert_eq!(entry.files, 1);
        assert_eq!(entry.message_id, "menu-2@northpier.example");
        assert_eq!(entry.thread, "menu-1@northpier.example");
        assert_eq!(entry.kind, MessageKind::People);
        assert!(!entry.automatic);
        assert_eq!(
            parsed.parents,
            ids(&[
                "menu-1b@example.com",
                "menu-1b@example.com",
                "menu-1@northpier.example"
            ])
        );
        assert!(parsed.search_text.contains("tomás reis"));
        assert!(parsed.search_text.contains("sofia@marchetti.example"));
        assert!(parsed.search_text.contains("menu for saturday"));
        assert!(parsed.search_text.contains("then this is the plan"));
    }

    #[test]
    fn test_message_entry_parse_without_headers() {
        let before = Utc::now().timestamp_millis();
        let parsed = MessageEntry::parse("plain-id", "Just a line of text", Folder::Sent, &[]);
        let entry = &parsed.entry;
        assert!(entry.date >= before);
        assert_eq!(entry.folder, Folder::Sent);
        assert_eq!(entry.from, Person::default());
        assert!(entry.to.is_empty());
        assert_eq!(entry.subject, "");
        assert_eq!(entry.message_id, "");
        assert_eq!(entry.thread, "plain-id");
        assert!(parsed.parents.is_empty());
    }

    #[test]
    fn test_message_entry_parse_received_date() {
        let raw = "Received: from a.example (a.example [10.0.0.1]) by localhost \
            (Mailsis port 2525) with ESMTPS; Fri, 18 Dec 2026 10:14:00 +0000\r\n\
            From: tickets@coastline.example\r\nSubject: Ticket\r\n\r\nBody";
        let entry = MessageEntry::parse("id", raw, Folder::Inbox, &[]).entry;
        assert_eq!(entry.date, 1797588840000);
    }

    #[test]
    fn test_message_entry_parse_thread() {
        // A reply that only names its parent belongs to the parent
        let raw = email(
            "a@example.com",
            "Re: Hi",
            "Fri, 18 Dec 2026 10:00:00 +0000",
            "Message-ID: <two@example.com>\r\nIn-Reply-To: <one@example.com>\r\n",
            "Body",
        );
        let parsed = MessageEntry::parse("id", &raw, Folder::Inbox, &[]);
        assert_eq!(parsed.entry.thread, "one@example.com");
        assert_eq!(parsed.parents, ids(&["one@example.com"]));

        // An email that answers nothing starts its own conversation
        let raw = email(
            "a@example.com",
            "Hi",
            "Fri, 18 Dec 2026 10:00:00 +0000",
            "Message-ID: <one@example.com>\r\n",
            "Body",
        );
        let parsed = MessageEntry::parse("id", &raw, Folder::Inbox, &[]);
        assert_eq!(parsed.entry.thread, "one@example.com");
    }

    #[test]
    fn test_message_entry_parse_kinds() {
        let date = "Fri, 18 Dec 2026 10:00:00 +0000";
        let kind = |from: &str, subject: &str, extra: &str, rules: &[KindRule]| {
            let raw = email(from, subject, date, extra, "Body");
            let entry = MessageEntry::parse("id", &raw, Folder::Inbox, rules).entry;
            (entry.kind, entry.automatic)
        };

        assert_eq!(
            kind("Lena <lena@okafor.example>", "The contract", "", &[]),
            (MessageKind::People, false)
        );
        assert_eq!(
            kind(
                "letters@oakandfinch.example",
                "Nine quiet books",
                "List-Unsubscribe: <mailto:u@oakandfinch.example>\r\n",
                &[]
            ),
            (MessageKind::Reading, true)
        );
        assert_eq!(
            kind(
                "builds@ci.example",
                "Every test passed",
                "Auto-Submitted: auto-generated\r\n",
                &[]
            ),
            (MessageKind::Alerts, true)
        );
        assert_eq!(
            kind("No-Reply@service.example", "Your password changed", "", &[]),
            (MessageKind::Alerts, true)
        );
        assert_eq!(
            kind("orders@harborprint.example", "The second proof", "", &[]),
            (MessageKind::Receipts, true)
        );
        assert_eq!(
            kind(
                "news@shop.example",
                "Your order has shipped",
                "Precedence: bulk\r\n",
                &[]
            ),
            (MessageKind::Receipts, true)
        );

        // A person who mentions an invoice is still a person
        assert_eq!(
            kind("lena@okafor.example", "About the invoice", "", &[]),
            (MessageKind::People, false)
        );

        // An explicit auto-submitted "no" is not automatic
        assert_eq!(
            kind("lena@okafor.example", "Hi", "Auto-Submitted: no\r\n", &[]),
            (MessageKind::People, false)
        );

        // The rules take precedence over the guesses
        let rules = vec![KindRule {
            match_type: MatchType::Domain,
            pattern: "okafor.example".to_string(),
            kind: MessageKind::Receipts,
        }];
        assert_eq!(
            kind("lena@okafor.example", "Hi", "", &rules).0,
            MessageKind::Receipts
        );
    }

    #[test]
    fn test_message_entry_parse_limits() {
        let long = "word ".repeat(10000);
        let raw = email(
            &format!("{} <a@example.com>", "N".repeat(400)),
            &"S".repeat(400),
            "Fri, 18 Dec 2026 10:00:00 +0000",
            &format!("Message-ID: <{}@example.com>\r\n", "m".repeat(400)),
            &long,
        );
        let parsed = MessageEntry::parse("id", &raw, Folder::Inbox, &[]);
        assert_eq!(parsed.entry.from.name.chars().count(), SHORT_LENGTH);
        assert_eq!(parsed.entry.preview.chars().count(), PREVIEW_LENGTH);
        assert_eq!(parsed.entry.message_id.chars().count(), SHORT_LENGTH);
        assert_eq!(parsed.entry.thread.chars().count(), SHORT_LENGTH);
        assert_eq!(parsed.search_text.chars().count(), SEARCH_LENGTH);

        // A subject is cut to a line of a header, and the people are bounded
        let crowd: Vec<String> = (0..PEOPLE + 20)
            .map(|index| format!("p{index}@example.com"))
            .collect();
        let raw = format!(
            "From: a@example.com\r\nTo: {}\r\nCc: {}\r\nSubject: {}\r\n\r\nBody",
            crowd.join(", "),
            crowd.join(", "),
            "S".repeat(SUBJECT_LENGTH * 2)
        );
        let parsed = MessageEntry::parse("id", &raw, Folder::Inbox, &[]);
        assert_eq!(parsed.entry.subject.chars().count(), SUBJECT_LENGTH);
        assert_eq!(parsed.entry.to.len(), PEOPLE);
        assert_eq!(parsed.entry.cc.len(), PEOPLE);

        // Nothing that a database may refuse is kept
        let raw = "From: =?utf-8?q?N=00ora?= <a@example.com>\r\n\
                   Subject: =?utf-8?q?a=00b?=\r\n\r\nhello\0world";
        let parsed = MessageEntry::parse("id", raw, Folder::Inbox, &[]);
        assert_eq!(parsed.entry.from.name, "Nora");
        assert_eq!(parsed.entry.subject, "ab");
        assert_eq!(parsed.entry.preview, "helloworld");
        assert!(!parsed.search_text.contains('\0'));
    }

    #[tokio::test]
    async fn test_sync() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        let date = "Fri, 18 Dec 2026 10:00:00 +0000";
        store(
            mailbox,
            ACCOUNT,
            "one",
            &email("a@example.com", "One", date, "", "1"),
        )
        .await;
        store(
            mailbox,
            ACCOUNT,
            "two",
            &email("b@example.com", "Two", date, "", "2"),
        )
        .await;
        store(
            mailbox,
            "ravi@example.com",
            "three",
            "Subject: Three\r\n\r\n3",
        )
        .await;

        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(result.added, ids(&["one", "two"]));
        assert!(result.removed.is_empty());
        let entry = mailbox.entry(ACCOUNT, "one").await.unwrap().unwrap();
        assert_eq!(entry.folder, Folder::Inbox);
        assert!(!entry.seen);

        // A second sync finds nothing new
        assert_eq!(mailbox.sync(ACCOUNT).await.unwrap(), SyncResult::default());

        // A file that is gone leaves the index
        mailbox.storage().delete(ACCOUNT, "one").await.unwrap();
        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert!(result.added.is_empty());
        assert_eq!(result.removed, ids(&["one"]));
        assert!(mailbox.entry(ACCOUNT, "one").await.unwrap().is_none());

        // Other accounts are left alone
        assert!(mailbox
            .entry("ravi@example.com", "three")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_sync_skips_unreadable() {
        let temp_dir = TempDir::new().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            temp_dir.path().join("test.db").display()
        );
        let database = Database::connect(&url).await.unwrap();
        database.migrate().await.unwrap();
        let storage = Arc::new(FileStorageEngine::without_metadata(
            temp_dir.path().join("mailbox"),
        ));
        let mailbox = Mailbox::new(database, storage, vec![]);

        // A file that can't be read is skipped, and the others indexed
        let user_dir = temp_dir.path().join("mailbox").join("nora_example_com");
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::write(user_dir.join("good.eml"), "Subject: Good\r\n\r\nBody").unwrap();
        std::fs::create_dir(user_dir.join("bad.eml")).unwrap();
        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(result.added, ids(&["good"]));
        assert!(mailbox.entry(ACCOUNT, "bad").await.unwrap().is_none());

        // It is tried again on the next sync
        std::fs::remove_dir(user_dir.join("bad.eml")).unwrap();
        std::fs::write(user_dir.join("bad.eml"), "Subject: Fixed\r\n\r\n").unwrap();
        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(result.added, ids(&["bad"]));
    }

    #[tokio::test]
    async fn test_sync_keeps_bytes() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        let raw = b"Subject: Latin\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\
            Content-Transfer-Encoding: 8bit\r\n\r\nUm caf\xe9\r\n";
        let message = EmailMessage::with_id(
            "latin".to_string(),
            "sender@example.com".to_string(),
            ACCOUNT.to_string(),
            String::new(),
            raw.to_vec(),
        );
        mailbox.storage().store(&message).await.unwrap();

        // The text is read in its own charset, and the email kept as it came
        mailbox.sync(ACCOUNT).await.unwrap();
        let entry = mailbox.entry(ACCOUNT, "latin").await.unwrap().unwrap();
        assert_eq!(entry.preview, "Um café");
        assert_eq!(entry.size, raw.len() as i64);
        assert_eq!(mailbox.raw(ACCOUNT, "latin").await.unwrap(), raw);
    }

    #[tokio::test]
    async fn test_sync_skips_refused() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(mailbox, ACCOUNT, "good", "Subject: Good\r\n\r\nBody").await;
        store(mailbox, ACCOUNT, "bad", "Subject: Bad\r\n\r\nBody").await;
        sqlx::query(
            "CREATE TRIGGER refuse BEFORE INSERT ON messages WHEN NEW.id = 'bad' \
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
        )
        .execute(mailbox.database().pool())
        .await
        .unwrap();

        // An email that the database refuses leaves the others alone
        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(result.added, ids(&["good"]));
        assert!(mailbox.entry(ACCOUNT, "bad").await.unwrap().is_none());

        // It is tried again on the next sync
        sqlx::query("DROP TRIGGER refuse")
            .execute(mailbox.database().pool())
            .await
            .unwrap();
        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(result.added, ids(&["bad"]));
    }

    #[tokio::test]
    async fn test_sync_keeps_vanished() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(mailbox, ACCOUNT, "one", "Subject: One\r\n\r\n1").await;
        store(mailbox, ACCOUNT, "two", "Subject: Two\r\n\r\n2").await;
        mailbox.sync(ACCOUNT).await.unwrap();
        mailbox
            .move_to(ACCOUNT, &ids(&["one"]), Folder::Archive)
            .await
            .unwrap();

        // An account whose every file is gone, as an unreachable folder, keeps its index
        mailbox.storage().delete(ACCOUNT, "one").await.unwrap();
        mailbox.storage().delete(ACCOUNT, "two").await.unwrap();
        assert_eq!(mailbox.sync(ACCOUNT).await.unwrap(), SyncResult::default());
        let entry = mailbox.entry(ACCOUNT, "one").await.unwrap().unwrap();
        assert_eq!(entry.folder, Folder::Archive);

        // Once its files are back, it syncs as before
        store(mailbox, ACCOUNT, "one", "Subject: One\r\n\r\n1").await;
        let result = mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(result.removed, ids(&["two"]));
        let entry = mailbox.entry(ACCOUNT, "one").await.unwrap().unwrap();
        assert_eq!(entry.folder, Folder::Archive);
    }

    #[tokio::test]
    async fn test_sync_keeps_state() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(mailbox, ACCOUNT, "one", "Subject: One\r\n\r\n1").await;
        mailbox.sync(ACCOUNT).await.unwrap();
        mailbox
            .move_to(ACCOUNT, &ids(&["one"]), Folder::Archive)
            .await
            .unwrap();
        mailbox
            .set_seen(ACCOUNT, &ids(&["one"]), true)
            .await
            .unwrap();

        mailbox.sync(ACCOUNT).await.unwrap();
        let entry = mailbox.entry(ACCOUNT, "one").await.unwrap().unwrap();
        assert_eq!(entry.folder, Folder::Archive);
        assert!(entry.seen);
    }

    #[tokio::test]
    async fn test_sync_threads_replies() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;

        // The reply sorts first by its identifier, but is indexed after the
        // email it answers, which is older, and joins its conversation
        store(
            mailbox,
            ACCOUNT,
            "a-reply",
            &email(
                "b@example.com",
                "Re: Plan",
                "Fri, 18 Dec 2026 11:00:00 +0000",
                "Message-ID: <reply@example.com>\r\nIn-Reply-To: <original@example.com>\r\n",
                "Yes",
            ),
        )
        .await;
        store(
            mailbox,
            ACCOUNT,
            "b-original",
            &email(
                "a@example.com",
                "Plan",
                "Fri, 18 Dec 2026 10:00:00 +0000",
                "Message-ID: <original@example.com>\r\nReferences: <older@example.com>\r\n",
                "Shall we?",
            ),
        )
        .await;
        mailbox.sync(ACCOUNT).await.unwrap();

        let original = mailbox.entry(ACCOUNT, "b-original").await.unwrap().unwrap();
        let reply = mailbox.entry(ACCOUNT, "a-reply").await.unwrap().unwrap();
        assert_eq!(original.thread, "older@example.com");
        assert_eq!(reply.thread, "older@example.com");
    }

    #[tokio::test]
    async fn test_index() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(mailbox, ACCOUNT, "one", "Subject: One\r\n\r\n1").await;
        mailbox.sync(ACCOUNT).await.unwrap();

        // Indexing again replaces the entry rather than adding another
        let entry = mailbox
            .index(ACCOUNT, "one", Folder::Sent, true)
            .await
            .unwrap();
        assert_eq!(entry.folder, Folder::Sent);
        assert!(entry.seen);
        assert_eq!(
            mailbox.entries(ACCOUNT, Folder::Sent).await.unwrap().len(),
            1
        );
        assert!(mailbox
            .entries(ACCOUNT, Folder::Inbox)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn test_index_raw() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;

        // An email indexed before its file is stored is not taken for a new one
        let entry = mailbox
            .index_raw(
                ACCOUNT,
                "sent",
                "Subject: Mine\r\n\r\nBody",
                Folder::Sent,
                true,
            )
            .await
            .unwrap();
        assert_eq!(entry.subject, "Mine");
        store(mailbox, ACCOUNT, "sent", "Subject: Mine\r\n\r\nBody").await;
        assert!(mailbox.sync(ACCOUNT).await.unwrap().added.is_empty());
        let entry = mailbox.entry(ACCOUNT, "sent").await.unwrap().unwrap();
        assert_eq!(entry.folder, Folder::Sent);
        assert!(entry.seen);
    }

    #[tokio::test]
    async fn test_index_not_found() {
        let test = test_mailbox(vec![]).await;
        let result = test
            .mailbox
            .index(ACCOUNT, "missing", Folder::Inbox, false)
            .await;
        assert!(matches!(result, Err(MailboxError::NotFound)));
    }

    #[tokio::test]
    async fn test_insert() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        let raw = "Subject: Plan\r\n\r\nHi";
        mailbox
            .index_raw(ACCOUNT, "sent", raw, Folder::Sent, true)
            .await
            .unwrap();

        // An email indexed meanwhile, as the copy in Sent, is kept by a sync
        let parsed = MessageEntry::parse("sent", raw, Folder::Inbox, &[]);
        let (_, written) = mailbox.insert(ACCOUNT, parsed, false).await.unwrap();
        assert!(!written);
        let entry = mailbox.entry(ACCOUNT, "sent").await.unwrap().unwrap();
        assert_eq!(entry.folder, Folder::Sent);
        assert!(entry.seen);

        // And replaced when indexed on purpose
        let parsed = MessageEntry::parse("sent", raw, Folder::Archive, &[]);
        let (entry, written) = mailbox.insert(ACCOUNT, parsed, true).await.unwrap();
        assert!(written);
        assert_eq!(entry.folder, Folder::Archive);
        assert_eq!(
            mailbox
                .entry(ACCOUNT, "sent")
                .await
                .unwrap()
                .unwrap()
                .folder,
            Folder::Archive
        );
    }

    #[tokio::test]
    async fn test_entry() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(mailbox, ACCOUNT, "one", "Subject: One\r\n\r\n1").await;
        mailbox.sync(ACCOUNT).await.unwrap();
        let entry = mailbox.entry(ACCOUNT, "one").await.unwrap().unwrap();
        assert_eq!(entry.subject, "One");
        assert!(mailbox.entry(ACCOUNT, "two").await.unwrap().is_none());
        assert!(mailbox
            .entry("other@example.com", "one")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_entries() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(
            mailbox,
            ACCOUNT,
            "late",
            &email(
                "a@example.com",
                "Late",
                "Fri, 18 Dec 2026 12:00:00 +0000",
                "",
                "x",
            ),
        )
        .await;
        store(
            mailbox,
            ACCOUNT,
            "early",
            &email(
                "a@example.com",
                "Early",
                "Fri, 18 Dec 2026 09:00:00 +0000",
                "",
                "x",
            ),
        )
        .await;
        mailbox.sync(ACCOUNT).await.unwrap();
        let entries = mailbox.entries(ACCOUNT, Folder::Inbox).await.unwrap();
        let subjects: Vec<&str> = entries.iter().map(|entry| entry.subject.as_str()).collect();
        assert_eq!(subjects, vec!["Early", "Late"]);
        assert!(mailbox
            .entries(ACCOUNT, Folder::Later)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn test_raw() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(mailbox, ACCOUNT, "one", "Subject: One\r\n\r\n1").await;
        mailbox.sync(ACCOUNT).await.unwrap();
        assert_eq!(
            mailbox.raw(ACCOUNT, "one").await.unwrap(),
            b"Subject: One\r\n\r\n1"
        );

        // A stored email that isn't in the index of the account is refused
        store(mailbox, ACCOUNT, "unindexed", "Subject: Two\r\n\r\n2").await;
        assert!(matches!(
            mailbox.raw(ACCOUNT, "unindexed").await,
            Err(MailboxError::NotFound)
        ));
        assert!(matches!(
            mailbox.raw("other@example.com", "one").await,
            Err(MailboxError::NotFound)
        ));
        assert!(matches!(
            mailbox.raw(ACCOUNT, "../one").await,
            Err(MailboxError::NotFound)
        ));
    }

    /// Stores a small mailbox with two conversations and a lone email.
    async fn conversations_mailbox() -> TestMailbox {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        store(
            mailbox,
            ACCOUNT,
            "menu-1",
            &email(
                "Tomás Reis <tomas@northpier.example>",
                "Menu for Saturday",
                "Fri, 18 Dec 2026 20:15:00 +0000",
                "Message-ID: <menu-1@northpier.example>\r\n",
                "Are we still on for Saturday?",
            ),
        )
        .await;
        store(
            mailbox,
            ACCOUNT,
            "menu-2",
            &email(
                "Tomás Reis <tomas@northpier.example>",
                "Re: Menu for Saturday",
                "Sat, 19 Dec 2026 17:42:00 +0000",
                "Message-ID: <menu-2@northpier.example>\r\n\
                 In-Reply-To: <menu-1@northpier.example>\r\n",
                "Grilled sea bass and your cake. 100% sure!",
            ),
        )
        .await;
        store(
            mailbox,
            ACCOUNT,
            "contract",
            &email(
                "Lena Okafor <lena@okafor.example>",
                "Can you look at the contract?",
                "Sat, 19 Dec 2026 16:58:00 +0000",
                "Message-ID: <contract@okafor.example>\r\n",
                "Clause 7 moves the notice period.",
            ),
        )
        .await;
        store(
            mailbox,
            ACCOUNT,
            "build",
            &email(
                "builds@ci.example",
                "Every test passed",
                "Sat, 19 Dec 2026 16:31:00 +0000",
                "Auto-Submitted: auto-generated\r\nMessage-ID: <build@ci.example>\r\n",
                "Build 418 finished.",
            ),
        )
        .await;
        mailbox.sync(ACCOUNT).await.unwrap();
        test
    }

    #[tokio::test]
    async fn test_conversations() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        mailbox
            .set_seen(ACCOUNT, &ids(&["menu-1"]), true)
            .await
            .unwrap();
        mailbox
            .set_seen(ACCOUNT, &ids(&["contract"]), true)
            .await
            .unwrap();
        mailbox
            .set_starred(ACCOUNT, &ids(&["menu-1"]), true)
            .await
            .unwrap();

        let page = mailbox
            .conversations(ACCOUNT, &query(Some(Folder::Inbox)))
            .await
            .unwrap();
        assert_eq!(page.total, 3);
        let threads: Vec<&str> = page
            .conversations
            .iter()
            .map(|conversation| conversation.latest.id.as_str())
            .collect();
        assert_eq!(threads, vec!["menu-2", "contract", "build"]);

        let menu = &page.conversations[0];
        assert_eq!(menu.thread, "menu-1@northpier.example");
        assert_eq!(menu.count, 2);
        assert!(menu.unread);
        assert!(menu.starred);
        assert_eq!(menu.latest.subject, "Re: Menu for Saturday");
        let contract = &page.conversations[1];
        assert_eq!(contract.count, 1);
        assert!(!contract.unread);
        assert!(!contract.starred);
    }

    #[tokio::test]
    async fn test_conversations_same_date() {
        let test = test_mailbox(vec![]).await;
        let mailbox = &test.mailbox;
        let date = "Fri, 18 Dec 2026 10:00:00 +0000";
        for (id, thread) in [("b", "x"), ("a", "x"), ("c", "y")] {
            let references = format!("References: <{thread}@example.com>\r\n");
            store(
                mailbox,
                ACCOUNT,
                id,
                &email("ravi@example.com", id, date, &references, id),
            )
            .await;
        }
        mailbox.sync(ACCOUNT).await.unwrap();

        // Emails of the same date show the last by id, each in its conversation
        let page = mailbox
            .conversations(ACCOUNT, &query(Some(Folder::Inbox)))
            .await
            .unwrap();
        let latest: Vec<(&str, &str, i64)> = page
            .conversations
            .iter()
            .map(|each| (each.thread.as_str(), each.latest.id.as_str(), each.count))
            .collect();
        assert_eq!(
            latest,
            vec![("x@example.com", "b", 2), ("y@example.com", "c", 1)]
        );
    }

    #[tokio::test]
    async fn test_conversations_pages() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        let page = mailbox
            .conversations(
                ACCOUNT,
                &ConversationQuery {
                    folder: Some(Folder::Inbox),
                    offset: 1,
                    limit: 1,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(page.total, 3);
        assert_eq!(page.conversations.len(), 1);
        assert_eq!(page.conversations[0].latest.id, "contract");

        // Negative values read as an empty first page
        let page = mailbox
            .conversations(
                ACCOUNT,
                &ConversationQuery {
                    offset: -5,
                    limit: -1,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(page.total, 3);
        assert!(page.conversations.is_empty());
    }

    #[tokio::test]
    async fn test_conversations_filters() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;

        let page = mailbox
            .conversations(
                ACCOUNT,
                &ConversationQuery {
                    folder: Some(Folder::Inbox),
                    kind: Some(MessageKind::Alerts),
                    limit: 50,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.conversations[0].latest.id, "build");

        // Search looks at names, addresses, subjects and text, every word
        let search = |text: &str| ConversationQuery {
            text: Some(text.to_string()),
            limit: 50,
            ..Default::default()
        };
        let found = |page: ConversationPage| -> Vec<String> {
            page.conversations
                .into_iter()
                .map(|conversation| conversation.latest.id)
                .collect()
        };
        assert_eq!(
            found(
                mailbox
                    .conversations(ACCOUNT, &search("TOMÁS"))
                    .await
                    .unwrap()
            ),
            ids(&["menu-2"])
        );
        assert_eq!(
            found(
                mailbox
                    .conversations(ACCOUNT, &search("okafor.example"))
                    .await
                    .unwrap()
            ),
            ids(&["contract"])
        );
        assert_eq!(
            found(
                mailbox
                    .conversations(ACCOUNT, &search("clause notice"))
                    .await
                    .unwrap()
            ),
            ids(&["contract"])
        );
        assert!(found(
            mailbox
                .conversations(ACCOUNT, &search("clause bass"))
                .await
                .unwrap()
        )
        .is_empty());

        // Wildcards are taken as they are written
        assert_eq!(
            found(
                mailbox
                    .conversations(ACCOUNT, &search("100%"))
                    .await
                    .unwrap()
            ),
            ids(&["menu-2"])
        );
        assert_eq!(
            found(mailbox.conversations(ACCOUNT, &search("%")).await.unwrap()),
            ids(&["menu-2"])
        );
        assert!(found(mailbox.conversations(ACCOUNT, &search("_")).await.unwrap()).is_empty());

        // Every folder but the trash is searched
        mailbox
            .move_to(ACCOUNT, &ids(&["contract"]), Folder::Archive)
            .await
            .unwrap();
        assert_eq!(
            found(
                mailbox
                    .conversations(ACCOUNT, &search("clause"))
                    .await
                    .unwrap()
            ),
            ids(&["contract"])
        );
        mailbox
            .move_to(ACCOUNT, &ids(&["contract"]), Folder::Trash)
            .await
            .unwrap();
        assert!(found(
            mailbox
                .conversations(ACCOUNT, &search("clause"))
                .await
                .unwrap()
        )
        .is_empty());
    }

    #[test]
    fn test_filter() {
        let (filter, values) = Mailbox::<MemoryStorageEngine>::filter(&ConversationQuery {
            folder: Some(Folder::Later),
            kind: Some(MessageKind::People),
            text: Some(" Sea  BASS ".to_string()),
            ..Default::default()
        });
        assert_eq!(
            filter,
            "account = ? AND folder = ? AND kind = ? \
             AND search_text LIKE ? ESCAPE '!' AND search_text LIKE ? ESCAPE '!'"
        );
        assert_eq!(values, ids(&["later", "people", "%sea%", "%bass%"]));

        let (filter, values) = Mailbox::<MemoryStorageEngine>::filter(&ConversationQuery {
            text: Some("a b c d e f g h i j".to_string()),
            ..Default::default()
        });
        assert!(filter.starts_with("account = ? AND folder <> ?"));
        assert_eq!(values[0], "trash");
        assert_eq!(values.len(), 1 + SEARCH_WORDS);
    }

    #[tokio::test]
    async fn test_conversation() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        let entries = mailbox
            .conversation(ACCOUNT, "menu-1@northpier.example", false)
            .await
            .unwrap();
        let found: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(found, vec!["menu-1", "menu-2"]);

        mailbox
            .move_to(ACCOUNT, &ids(&["menu-1"]), Folder::Trash)
            .await
            .unwrap();
        let entries = mailbox
            .conversation(ACCOUNT, "menu-1@northpier.example", false)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let entries = mailbox
            .conversation(ACCOUNT, "menu-1@northpier.example", true)
            .await
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(mailbox
            .conversation("other@example.com", "menu-1@northpier.example", true)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn test_unread_counts() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        let counts = mailbox.unread_counts(ACCOUNT).await.unwrap();
        assert_eq!(counts.folders.get(&Folder::Inbox), Some(&3));
        assert_eq!(counts.kinds.get(&MessageKind::People), Some(&2));
        assert_eq!(counts.kinds.get(&MessageKind::Alerts), Some(&1));
        assert_eq!(counts.kinds.get(&MessageKind::Reading), None);

        mailbox
            .move_to(ACCOUNT, &ids(&["build"]), Folder::Later)
            .await
            .unwrap();
        mailbox
            .set_seen(ACCOUNT, &ids(&["menu-1", "menu-2"]), true)
            .await
            .unwrap();
        let counts = mailbox.unread_counts(ACCOUNT).await.unwrap();
        assert_eq!(counts.folders.get(&Folder::Inbox), Some(&1));
        assert_eq!(counts.folders.get(&Folder::Later), Some(&1));
        assert_eq!(counts.kinds.get(&MessageKind::Alerts), None);
    }

    /// Adds to the sample mailbox photos from Tomás, with two files, and
    /// Nora's answer to him with Lena in Cc.
    async fn person_mailbox() -> TestMailbox {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        let photos = "From: Tomás Reis <tomas@northpier.example>\r\n\
            To: Nora Vale <nora@example.com>\r\n\
            Subject: Photos\r\n\
            Date: Sun, 20 Dec 2026 10:00:00 +0000\r\n\
            Message-ID: <photos@northpier.example>\r\n\
            MIME-Version: 1.0\r\n\
            Content-Type: multipart/mixed; boundary=\"b\"\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            Two of the lighthouse.\r\n\
            --b\r\n\
            Content-Type: image/png; name=\"a.png\"\r\n\
            Content-Disposition: attachment; filename=\"a.png\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            iVBORw0KGgo=\r\n\
            --b\r\n\
            Content-Type: image/png; name=\"b.png\"\r\n\
            Content-Disposition: attachment; filename=\"b.png\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            iVBORw0KGgo=\r\n\
            --b--\r\n";
        mailbox
            .index_raw(ACCOUNT, "photos", photos, Folder::Inbox, true)
            .await
            .unwrap();
        let answer = "From: Nora Vale <nora@example.com>\r\n\
            To: Tomás Reis <tomas@northpier.example>\r\n\
            Cc: lena@okafor.example\r\n\
            Subject: Re: Menu for Saturday\r\n\
            Date: Sat, 19 Dec 2026 18:00:00 +0000\r\n\
            Message-ID: <answer@example.com>\r\n\
            In-Reply-To: <menu-2@northpier.example>\r\n\
            \r\n\
            Fish for everyone.";
        mailbox
            .index_raw(ACCOUNT, "answer", answer, Folder::Sent, true)
            .await
            .unwrap();
        test
    }

    #[tokio::test]
    async fn test_person() {
        let test = person_mailbox().await;
        let mailbox = &test.mailbox;
        let tomas = mailbox
            .person(ACCOUNT, "tomas@northpier.example", None, 3)
            .await
            .unwrap();
        assert_eq!(tomas.address, "tomas@northpier.example");
        assert_eq!(tomas.from_them, 3);
        assert_eq!(tomas.from_you, 1);
        assert_eq!(tomas.files, 2);
        assert!(!tomas.automatic);
        assert_eq!(tomas.sent, None);
        let newest: Vec<&str> = tomas
            .conversations
            .iter()
            .map(|entry| entry.id.as_str())
            .collect();
        assert_eq!(newest, vec!["photos", "answer"]);

        // Lena only had a copy of the answer, and is no machine
        let lena = mailbox
            .person(ACCOUNT, "lena@okafor.example", None, 3)
            .await
            .unwrap();
        assert_eq!(lena.from_them, 1);
        assert_eq!(lena.from_you, 1);
        assert_eq!(lena.files, 0);

        let builds = mailbox
            .person(ACCOUNT, "builds@ci.example", None, 3)
            .await
            .unwrap();
        assert!(builds.automatic);
        assert_eq!(builds.from_you, 0);
    }

    #[tokio::test]
    async fn test_person_besides_and_limit() {
        let test = person_mailbox().await;
        let mailbox = &test.mailbox;
        let tomas = mailbox
            .person(
                ACCOUNT,
                "tomas@northpier.example",
                Some("photos@northpier.example"),
                1,
            )
            .await
            .unwrap();
        assert_eq!(tomas.conversations.len(), 1);
        assert_eq!(tomas.conversations[0].id, "answer");

        let none = mailbox
            .person(ACCOUNT, "tomas@northpier.example", None, 0)
            .await
            .unwrap();
        assert!(none.conversations.is_empty());
    }

    #[tokio::test]
    async fn test_person_leaves_out_the_trash_and_other_accounts() {
        let test = person_mailbox().await;
        let mailbox = &test.mailbox;
        mailbox
            .move_to(ACCOUNT, &ids(&["photos", "answer"]), Folder::Trash)
            .await
            .unwrap();
        let tomas = mailbox
            .person(ACCOUNT, "tomas@northpier.example", None, 3)
            .await
            .unwrap();
        assert_eq!(tomas.from_them, 2);
        assert_eq!(tomas.from_you, 0);
        assert_eq!(tomas.files, 0);
        assert_eq!(tomas.conversations.len(), 1);

        let other = mailbox
            .person("other@example.com", "tomas@northpier.example", None, 3)
            .await
            .unwrap();
        assert_eq!(other.from_them, 0);
        assert!(other.conversations.is_empty());
    }

    #[tokio::test]
    async fn test_person_matches_the_address_as_written() {
        let test = person_mailbox().await;
        let mailbox = &test.mailbox;
        // A pattern in the address matches no one else
        for address in ["%", "_omas@northpier.example", "tomas@northpier", "\""] {
            let person = mailbox.person(ACCOUNT, address, None, 3).await.unwrap();
            assert_eq!(person.from_them, 0, "{address}");
            assert_eq!(person.from_you, 0, "{address}");
            assert!(person.conversations.is_empty(), "{address}");
        }
    }

    #[tokio::test]
    async fn test_person_of_the_account() {
        let test = person_mailbox().await;
        let mailbox = &test.mailbox;
        let nora = mailbox.person(ACCOUNT, ACCOUNT, None, 3).await.unwrap();
        assert_eq!(nora.sent, Some(1));
        assert_eq!(nora.from_them, 1);
    }

    #[tokio::test]
    async fn test_set_seen() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        let changed = mailbox
            .set_seen(ACCOUNT, &ids(&["menu-1", "contract", "missing"]), true)
            .await
            .unwrap();
        assert_eq!(changed, 2);
        assert!(
            mailbox
                .entry(ACCOUNT, "menu-1")
                .await
                .unwrap()
                .unwrap()
                .seen
        );
        mailbox
            .set_seen(ACCOUNT, &ids(&["menu-1"]), false)
            .await
            .unwrap();
        assert!(
            !mailbox
                .entry(ACCOUNT, "menu-1")
                .await
                .unwrap()
                .unwrap()
                .seen
        );
        assert_eq!(mailbox.set_seen(ACCOUNT, &[], true).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_set_starred() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        mailbox
            .set_starred(ACCOUNT, &ids(&["contract"]), true)
            .await
            .unwrap();
        assert!(
            mailbox
                .entry(ACCOUNT, "contract")
                .await
                .unwrap()
                .unwrap()
                .starred
        );
        mailbox
            .set_starred(ACCOUNT, &ids(&["contract"]), false)
            .await
            .unwrap();
        assert!(
            !mailbox
                .entry(ACCOUNT, "contract")
                .await
                .unwrap()
                .unwrap()
                .starred
        );
    }

    #[tokio::test]
    async fn test_move_to() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        mailbox
            .move_to(ACCOUNT, &ids(&["contract"]), Folder::Archive)
            .await
            .unwrap();
        assert_eq!(
            mailbox
                .entry(ACCOUNT, "contract")
                .await
                .unwrap()
                .unwrap()
                .folder,
            Folder::Archive
        );

        // More identifiers than fit in a single statement are all moved
        let mut many: Vec<String> = (0..CHUNK_SIZE * 2).map(|index| index.to_string()).collect();
        many.push("menu-1".to_string());
        assert_eq!(
            mailbox
                .move_to(ACCOUNT, &many, Folder::Later)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn test_updates_other_account() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;

        // The identifiers of another account's emails change nothing
        let other = "ravi@example.com";
        assert_eq!(
            mailbox
                .set_seen(other, &ids(&["contract"]), true)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            mailbox
                .move_to(other, &ids(&["contract"]), Folder::Trash)
                .await
                .unwrap(),
            0
        );
        assert_eq!(mailbox.delete(other, &ids(&["contract"])).await.unwrap(), 0);
        let entry = mailbox.entry(ACCOUNT, "contract").await.unwrap().unwrap();
        assert!(!entry.seen);
        assert_eq!(entry.folder, Folder::Inbox);
        assert!(mailbox
            .storage()
            .retrieve(ACCOUNT, "contract")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_delete() {
        let test = conversations_mailbox().await;
        let mailbox = &test.mailbox;
        let deleted = mailbox
            .delete(ACCOUNT, &ids(&["contract", "missing"]))
            .await
            .unwrap();
        assert_eq!(deleted, 1);
        assert!(mailbox.entry(ACCOUNT, "contract").await.unwrap().is_none());
        assert!(mailbox
            .storage()
            .retrieve(ACCOUNT, "contract")
            .await
            .is_err());

        // An entry whose file is already gone is still deleted
        mailbox.storage().delete(ACCOUNT, "build").await.unwrap();
        assert_eq!(mailbox.delete(ACCOUNT, &ids(&["build"])).await.unwrap(), 1);
    }

    #[test]
    fn test_local_part() {
        assert_eq!(local_part("No-Reply@example.com"), "noreply");
        assert_eq!(local_part("do_not.reply@example.com"), "donotreply");
        assert_eq!(local_part("nobody"), "nobody");
        assert_eq!(local_part(""), "");
    }

    #[test]
    fn test_collapse() {
        assert_eq!(collapse("  a \r\n\t b  "), "a b");
        assert_eq!(collapse(""), "");
    }

    #[test]
    fn test_clean() {
        assert_eq!(clean("hello", 10), "hello");
        assert_eq!(clean("hello", 2), "he");
        assert_eq!(clean("ãéîõü", 3), "ãéî");
        assert_eq!(clean("", 3), "");

        // Control characters are left out, as a database may refuse them
        assert_eq!(clean("a\0b\u{7}c\r\n", 10), "abc");
        assert_eq!(clean("\0\0abc", 2), "ab");
    }
}
