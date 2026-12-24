//! Storage engine traits and implementations for persisting email messages.
//!
//! Provides [`StorageEngine`] as the abstract interface, with
//! [`FileStorageEngine`] (filesystem-backed) and [`MemoryStorageEngine`]
//! (in-memory, for testing) as concrete implementations.

use std::{
    collections::HashMap,
    error::Error,
    fmt::Display,
    io,
    path::{Path, PathBuf},
    sync::RwLock,
};

use chrono::Utc;
use tokio::{
    fs::{self, File},
    io::AsyncWriteExt,
};
use tracing::warn;
use uuid::Uuid;

use crate::{EmailMessage, EmailMetadata};

/// Result type for storage operations.
pub type StorageResult<T> = Result<T, StorageError>;

/// Errors that can occur during storage operations.
#[derive(Debug)]
pub enum StorageError {
    /// The message was not found.
    NotFound,
    /// An I/O error occurred.
    Io(io::Error),
    /// A storage engine error occurred.
    EngineError(String),
}

impl Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::NotFound => write!(f, "Message not found"),
            StorageError::Io(error) => write!(f, "I/O error: {error}"),
            StorageError::EngineError(msg) => write!(f, "Storage error: {msg}"),
        }
    }
}

impl Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotFound {
            StorageError::NotFound
        } else {
            StorageError::Io(error)
        }
    }
}

/// Returns the name under which the emails of a user are stored, with
/// every character that is not an ASCII letter or digit replaced by `_`,
/// so that `nora@example.com` is stored as `nora_example_com`.
///
/// # Examples
///
/// ```rust
/// assert_eq!(mailsis_utils::safe_user("nora@example.com"), "nora_example_com");
/// assert_eq!(mailsis_utils::safe_user("../etc"), "___etc");
/// ```
pub fn safe_user(user: &str) -> String {
    user.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
}

/// Trait for storage engines.
///
/// Implementations of this trait provide different storage backends,
/// such as filesystem, database, S3, etc.
pub trait StorageEngine: Send + Sync {
    /// Stores an email message for a recipient.
    ///
    /// Returns the message ID on success.
    fn store(
        &self,
        message: &EmailMessage,
    ) -> impl std::future::Future<Output = StorageResult<String>> + Send;

    /// Retrieves an email message by ID for a user.
    fn retrieve(
        &self,
        user: &str,
        message_id: &str,
    ) -> impl std::future::Future<Output = StorageResult<Vec<u8>>> + Send;

    /// Lists all message IDs for a user.
    fn list(
        &self,
        user: &str,
    ) -> impl std::future::Future<Output = StorageResult<Vec<String>>> + Send;

    /// Deletes a message by ID for a user.
    fn delete(
        &self,
        user: &str,
        message_id: &str,
    ) -> impl std::future::Future<Output = StorageResult<()>> + Send;

    /// Creates a mailbox for a user.
    fn create_mailbox(
        &self,
        user: &str,
        mailbox: &str,
    ) -> impl std::future::Future<Output = StorageResult<()>> + Send;
}

/// Filesystem-based storage engine.
///
/// Stores emails as .eml files in a directory structure:
/// `{base_path}/{user}/{message_id}.eml`
#[derive(Debug, Clone)]
pub struct FileStorageEngine {
    /// Base path for storing email messages.
    base_path: PathBuf,

    /// Path to the metadata database.
    db_path: PathBuf,

    /// Whether to store metadata in the database.
    store_metadata: bool,
}

impl FileStorageEngine {
    /// Creates a new FileStorageEngine with the given base path.
    pub fn new(base_path: PathBuf) -> Self {
        let db_path = base_path.join("metadata.db");
        Self {
            base_path,
            db_path,
            store_metadata: true,
        }
    }

    /// Creates a FileStorageEngine without metadata storage.
    pub fn without_metadata(base_path: PathBuf) -> Self {
        Self {
            base_path,
            db_path: PathBuf::new(),
            store_metadata: false,
        }
    }

    /// Returns the path to a user's mailbox directory.
    fn user_path(&self, user: &str) -> PathBuf {
        self.base_path.join(safe_user(user))
    }

    /// Returns the path to a specific message file.
    fn message_path(&self, user: &str, message_id: &str) -> PathBuf {
        self.user_path(user).join(format!("{message_id}.eml"))
    }
}

/// Writes a message to a new file at `path`.
async fn write_message(path: &Path, message: &EmailMessage) -> io::Result<()> {
    let mut file = File::create(path).await?;

    // Add minimal headers if not a valid MIME message
    if !message.has_headers() {
        file.write_all(format!("From: {}\r\n", message.from).as_bytes())
            .await?;
        file.write_all(format!("To: {}\r\n", message.to).as_bytes())
            .await?;
        file.write_all(format!("Date: {}\r\n\r\n", Utc::now().to_rfc2822()).as_bytes())
            .await?;
    }
    // Leave out the blank line of a message without headers, which follows
    // the ones just added
    if message.has_headers() {
        file.write_all(message.prefix()).await?;
        file.write_all(message.original_raw()).await?;
    } else {
        file.write_all(message.body()).await?;
    }
    file.flush().await?;

    // Wait for the disk, as a sender told that the message was taken in
    // doesn't keep it
    file.sync_all().await
}

/// Waits for the names of the files of a folder to reach the disk, without
/// which a message that did is lost all the same.
#[cfg(unix)]
async fn sync_folder(path: &Path) -> io::Result<()> {
    File::open(path).await?.sync_all().await
}

/// Leaves the names of the files to the system, as only Unix opens a folder.
#[cfg(not(unix))]
async fn sync_folder(_path: &Path) -> io::Result<()> {
    Ok(())
}

impl StorageEngine for FileStorageEngine {
    async fn store(&self, message: &EmailMessage) -> StorageResult<String> {
        let user_dir = self.user_path(&message.to);
        if !fs::try_exists(&user_dir).await? {
            fs::create_dir_all(&user_dir).await?;
            sync_folder(&self.base_path).await?;
        }

        // Write to a hidden file and move it into place once complete, so that
        // a watcher or a sync never reads a message that is half written, with
        // a name of its own, as the same message may be coming in twice
        let file_path = self.message_path(&message.to, &message.id);
        let partial_path = user_dir.join(format!(".{}.partial", Uuid::new_v4()));
        let stored = match write_message(&partial_path, message).await {
            Ok(()) => fs::rename(&partial_path, &file_path).await,
            Err(error) => Err(error),
        };
        if let Err(error) = stored {
            let _ = fs::remove_file(&partial_path).await;
            return Err(error.into());
        }
        sync_folder(&user_dir).await?;

        // Store metadata if enabled, going on without it when that fails, as
        // the message is stored and an error would have it sent again
        if self.store_metadata {
            let metadata = EmailMetadata::new(
                message.id.clone(),
                message.from.clone(),
                message.to.clone(),
                message.subject().to_string(),
                file_path,
            );
            if let Err(error) = metadata.store_sqlite(&self.db_path).await {
                warn!(
                    id = %message.id,
                    error = %error,
                    "Failed to store metadata"
                );
            }
        }

        Ok(message.id.clone())
    }

    async fn retrieve(&self, user: &str, message_id: &str) -> StorageResult<Vec<u8>> {
        let path = self.message_path(user, message_id);
        let content = fs::read(path).await?;
        Ok(content)
    }

    async fn list(&self, user: &str) -> StorageResult<Vec<String>> {
        let user_dir = self.user_path(user);

        // Return empty list if directory doesn't exist, and fail when it
        // can't be told, rather than take every message for gone
        if !fs::try_exists(&user_dir).await? {
            return Ok(Vec::new());
        }

        let mut messages = Vec::new();
        let mut entries = fs::read_dir(&user_dir).await?;

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if let Some(ext) = path.extension() {
                if ext == "eml" {
                    if let Some(stem) = path.file_stem() {
                        messages.push(stem.to_string_lossy().to_string());
                    }
                }
            }
        }

        Ok(messages)
    }

    async fn delete(&self, user: &str, message_id: &str) -> StorageResult<()> {
        let path = self.message_path(user, message_id);
        fs::remove_file(path).await?;
        Ok(())
    }

    async fn create_mailbox(&self, user: &str, mailbox: &str) -> StorageResult<()> {
        let path = self.user_path(user).join(format!("{mailbox}.mbox"));
        fs::create_dir_all(path).await?;
        Ok(())
    }
}

impl Default for FileStorageEngine {
    fn default() -> Self {
        Self::new(PathBuf::from("mailbox"))
    }
}

/// In-memory storage engine.
///
/// Stores emails in memory using a HashMap structure.
/// Useful for testing and development.
///
/// Structure: `HashMap<user, HashMap<message_id, EmailMessage>>`
#[derive(Debug, Default)]
pub struct MemoryStorageEngine {
    /// Storage for messages: user -> (message_id -> message)
    messages: RwLock<HashMap<String, HashMap<String, EmailMessage>>>,

    /// Storage for mailboxes: user -> list of mailbox names
    mailboxes: RwLock<HashMap<String, Vec<String>>>,
}

impl MemoryStorageEngine {
    /// Creates a new empty MemoryStorageEngine.
    pub fn new() -> Self {
        Self {
            messages: RwLock::new(HashMap::new()),
            mailboxes: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the number of messages stored for a user.
    pub fn message_count(&self, user: &str) -> usize {
        let safe_user = Self::safe_user(user);
        self.messages
            .read()
            .unwrap()
            .get(&safe_user)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Returns the total number of messages stored across all users.
    pub fn total_message_count(&self) -> usize {
        self.messages
            .read()
            .unwrap()
            .values()
            .map(|m| m.len())
            .sum()
    }

    /// Clears all messages and mailboxes.
    pub fn clear(&self) {
        self.messages.write().unwrap().clear();
        self.mailboxes.write().unwrap().clear();
    }

    /// Normalizes a user identifier to a safe key.
    fn safe_user(user: &str) -> String {
        safe_user(user)
    }
}

impl StorageEngine for MemoryStorageEngine {
    async fn store(&self, message: &EmailMessage) -> StorageResult<String> {
        let safe_user = Self::safe_user(&message.to);
        let mut messages = self.messages.write().unwrap();
        let user_messages = messages.entry(safe_user).or_default();
        user_messages.insert(message.id.clone(), message.clone());
        Ok(message.id.clone())
    }

    async fn retrieve(&self, user: &str, message_id: &str) -> StorageResult<Vec<u8>> {
        let safe_user = Self::safe_user(user);
        let messages = self.messages.read().unwrap();
        let user_messages = messages.get(&safe_user).ok_or(StorageError::NotFound)?;
        let message = user_messages
            .get(message_id)
            .ok_or(StorageError::NotFound)?;
        Ok(message.raw())
    }

    async fn list(&self, user: &str) -> StorageResult<Vec<String>> {
        let safe_user = Self::safe_user(user);
        let messages = self.messages.read().unwrap();
        match messages.get(&safe_user) {
            Some(user_messages) => Ok(user_messages.keys().cloned().collect()),
            None => Ok(Vec::new()),
        }
    }

    async fn delete(&self, user: &str, message_id: &str) -> StorageResult<()> {
        let safe_user = Self::safe_user(user);
        let mut messages = self.messages.write().unwrap();
        let user_messages = messages.get_mut(&safe_user).ok_or(StorageError::NotFound)?;
        user_messages
            .remove(message_id)
            .ok_or(StorageError::NotFound)?;
        Ok(())
    }

    async fn create_mailbox(&self, user: &str, mailbox: &str) -> StorageResult<()> {
        let safe_user = Self::safe_user(user);
        let mut mailboxes = self.mailboxes.write().unwrap();
        let user_mailboxes = mailboxes.entry(safe_user).or_default();
        if !user_mailboxes.contains(&mailbox.to_string()) {
            user_mailboxes.push(mailbox.to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn test_file_storage_store_and_retrieve() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());

        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "Hello, World!".to_string(),
        );

        let message_id = engine.store(&message).await.unwrap();
        let content = engine
            .retrieve("recipient@example.com", &message_id)
            .await
            .unwrap();
        let content = String::from_utf8(content).unwrap();

        assert!(content.contains("Hello, World!"));
        assert!(content.contains("From: sender@example.com"));

        // Only the complete file is left, moved into place
        let names: Vec<String> = std::fs::read_dir(temp_dir.path().join("recipient_example_com"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec![format!("{message_id}.eml")]);
    }

    #[tokio::test]
    async fn test_file_storage_store_without_headers() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());
        for raw in ["Body\r\n", "\r\nBody\r\n"] {
            let message = EmailMessage::from_raw("sender@example.com", "user@example.com", raw);
            let id = engine.store(&message).await.unwrap();
            let content = engine.retrieve("user@example.com", &id).await.unwrap();
            let content = String::from_utf8(content).unwrap();
            let (headers, body) = content.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("From: sender@example.com\r\nTo: "));
            assert_eq!(body, "Body\r\n");
        }
    }

    #[tokio::test]
    async fn test_file_storage_store_at_once() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());
        let raw = format!("Subject: Hi\r\n\r\n{}", "Body\r\n".repeat(10_000));
        let message = EmailMessage::with_id(
            "one".to_string(),
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            String::new(),
            raw.clone(),
        );

        // The same message stored several times at once is never cut
        let stored = tokio::join!(
            engine.store(&message),
            engine.store(&message),
            engine.store(&message),
            engine.store(&message),
        );
        assert!(stored.0.is_ok() && stored.1.is_ok() && stored.2.is_ok() && stored.3.is_ok());
        let content = engine.retrieve("user@example.com", "one").await.unwrap();
        assert!(content == raw.as_bytes());
        let user_dir = temp_dir.path().join("user_example_com");
        assert_eq!(std::fs::read_dir(user_dir).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn test_file_storage_store_without_metadata_database() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::new(temp_dir.path().to_path_buf());
        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Message".to_string(),
        );
        std::fs::create_dir(temp_dir.path().join("metadata.db")).unwrap();

        // The message is stored, and an error would have it sent once more
        let message_id = engine.store(&message).await.unwrap();
        assert!(engine
            .retrieve("user@example.com", &message_id)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_file_storage_store_failure() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());
        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Message".to_string(),
        );
        let user_dir = temp_dir.path().join("user_example_com");
        let taken = format!("{}.eml", message.message_id);
        std::fs::create_dir_all(user_dir.join(&taken).join("inside")).unwrap();

        // A message that can't be moved into place leaves nothing behind
        assert!(engine.store(&message).await.is_err());
        let names: Vec<String> = std::fs::read_dir(&user_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec![taken]);
    }

    #[tokio::test]
    async fn test_file_storage_list() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());

        let msg1 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Message 1".to_string(),
        );
        let msg2 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Message 2".to_string(),
        );

        let id1 = engine.store(&msg1).await.unwrap();
        let id2 = engine.store(&msg2).await.unwrap();

        let messages = engine.list("user@example.com").await.unwrap();
        assert_eq!(messages.len(), 2);
        assert!(messages.contains(&id1));
        assert!(messages.contains(&id2));

        // A message still being written isn't listed
        std::fs::write(
            temp_dir
                .path()
                .join("user_example_com")
                .join(".id3.partial"),
            "Half",
        )
        .unwrap();
        assert_eq!(engine.list("user@example.com").await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn test_file_storage_delete() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());

        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "Test message".to_string(),
        );

        let message_id = engine.store(&message).await.unwrap();
        assert!(engine
            .retrieve("recipient@example.com", &message_id)
            .await
            .is_ok());

        engine
            .delete("recipient@example.com", &message_id)
            .await
            .unwrap();
        assert!(matches!(
            engine.retrieve("recipient@example.com", &message_id).await,
            Err(StorageError::NotFound)
        ));
    }

    #[tokio::test]
    async fn test_file_storage_list_empty() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());

        let messages = engine.list("nonexistent@example.com").await.unwrap();
        assert!(messages.is_empty());
    }

    #[tokio::test]
    async fn test_file_storage_list_unreachable() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path().join("mailbox");
        std::fs::write(&base, "not a folder").unwrap();
        let engine = FileStorageEngine::without_metadata(base);

        // A folder that can't be told apart from a missing one is an error
        assert!(engine.list("user@example.com").await.is_err());
    }

    #[tokio::test]
    async fn test_file_storage_create_mailbox() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());

        engine
            .create_mailbox("user@example.com", "Drafts")
            .await
            .unwrap();

        let mailbox_path = temp_dir.path().join("user_example_com").join("Drafts.mbox");
        assert!(mailbox_path.exists());
    }

    #[tokio::test]
    async fn test_storage_error_display() {
        assert_eq!(StorageError::NotFound.to_string(), "Message not found");
        assert_eq!(
            StorageError::EngineError("test".to_string()).to_string(),
            "Storage error: test"
        );
    }

    #[test]
    fn test_safe_user() {
        assert_eq!(safe_user("nora@example.com"), "nora_example_com");
        assert_eq!(safe_user("user+tag@example.com"), "user_tag_example_com");
        assert_eq!(safe_user("../../etc/passwd"), "______etc_passwd");
        assert_eq!(safe_user(""), "");
    }

    // MemoryStorageEngine tests

    #[tokio::test]
    async fn test_memory_storage_new() {
        let engine = MemoryStorageEngine::new();
        assert_eq!(engine.total_message_count(), 0);
    }

    #[tokio::test]
    async fn test_memory_storage_store_and_retrieve() {
        let engine = MemoryStorageEngine::new();

        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "Hello, World!".to_string(),
        );

        let message_id = engine.store(&message).await.unwrap();
        let content = engine
            .retrieve("recipient@example.com", &message_id)
            .await
            .unwrap();

        assert_eq!(content, b"Hello, World!");
        assert_eq!(engine.message_count("recipient@example.com"), 1);
    }

    #[tokio::test]
    async fn test_memory_storage_store_multiple_users() {
        let engine = MemoryStorageEngine::new();

        let msg1 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user1@example.com".to_string(),
            "Message for user1".to_string(),
        );
        let msg2 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user2@example.com".to_string(),
            "Message for user2".to_string(),
        );

        engine.store(&msg1).await.unwrap();
        engine.store(&msg2).await.unwrap();

        assert_eq!(engine.message_count("user1@example.com"), 1);
        assert_eq!(engine.message_count("user2@example.com"), 1);
        assert_eq!(engine.total_message_count(), 2);
    }

    #[tokio::test]
    async fn test_memory_storage_list() {
        let engine = MemoryStorageEngine::new();

        let msg1 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Message 1".to_string(),
        );
        let msg2 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Message 2".to_string(),
        );

        let id1 = engine.store(&msg1).await.unwrap();
        let id2 = engine.store(&msg2).await.unwrap();

        let messages = engine.list("user@example.com").await.unwrap();
        assert_eq!(messages.len(), 2);
        assert!(messages.contains(&id1));
        assert!(messages.contains(&id2));
    }

    #[tokio::test]
    async fn test_memory_storage_list_empty() {
        let engine = MemoryStorageEngine::new();

        let messages = engine.list("nonexistent@example.com").await.unwrap();
        assert!(messages.is_empty());
    }

    #[tokio::test]
    async fn test_memory_storage_delete() {
        let engine = MemoryStorageEngine::new();

        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "Test message".to_string(),
        );

        let message_id = engine.store(&message).await.unwrap();
        assert_eq!(engine.message_count("recipient@example.com"), 1);

        engine
            .delete("recipient@example.com", &message_id)
            .await
            .unwrap();
        assert_eq!(engine.message_count("recipient@example.com"), 0);

        // Verify retrieve fails after delete
        assert!(matches!(
            engine.retrieve("recipient@example.com", &message_id).await,
            Err(StorageError::NotFound)
        ));
    }

    #[tokio::test]
    async fn test_memory_storage_delete_nonexistent() {
        let engine = MemoryStorageEngine::new();

        // Delete from nonexistent user
        let result = engine.delete("user@example.com", "fake-id").await;
        assert!(matches!(result, Err(StorageError::NotFound)));

        // Store a message, then try to delete wrong ID
        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Test".to_string(),
        );
        engine.store(&message).await.unwrap();

        let result = engine.delete("user@example.com", "wrong-id").await;
        assert!(matches!(result, Err(StorageError::NotFound)));
    }

    #[tokio::test]
    async fn test_memory_storage_retrieve_nonexistent() {
        let engine = MemoryStorageEngine::new();

        // Retrieve from nonexistent user
        let result = engine.retrieve("user@example.com", "fake-id").await;
        assert!(matches!(result, Err(StorageError::NotFound)));

        // Store a message, then try to retrieve wrong ID
        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            "Test".to_string(),
        );
        engine.store(&message).await.unwrap();

        let result = engine.retrieve("user@example.com", "wrong-id").await;
        assert!(matches!(result, Err(StorageError::NotFound)));
    }

    #[tokio::test]
    async fn test_memory_storage_create_mailbox() {
        let engine = MemoryStorageEngine::new();

        engine
            .create_mailbox("user@example.com", "Inbox")
            .await
            .unwrap();
        engine
            .create_mailbox("user@example.com", "Drafts")
            .await
            .unwrap();

        // Creating the same mailbox again should not fail
        engine
            .create_mailbox("user@example.com", "Inbox")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_memory_storage_clear() {
        let engine = MemoryStorageEngine::new();

        let msg1 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user1@example.com".to_string(),
            "Message 1".to_string(),
        );
        let msg2 = EmailMessage::new(
            "sender@example.com".to_string(),
            "user2@example.com".to_string(),
            "Message 2".to_string(),
        );

        engine.store(&msg1).await.unwrap();
        engine.store(&msg2).await.unwrap();
        assert_eq!(engine.total_message_count(), 2);

        engine.clear();
        assert_eq!(engine.total_message_count(), 0);
    }

    #[tokio::test]
    async fn test_memory_storage_with_id() {
        let engine = MemoryStorageEngine::new();

        let message = EmailMessage::with_id(
            "custom-id-123".to_string(),
            "sender@example.com".to_string(),
            "recipient@example.com".to_string(),
            "Test Subject".to_string(),
            "Test body content".to_string(),
        );

        let message_id = engine.store(&message).await.unwrap();
        assert_eq!(message_id, "custom-id-123");

        let content = engine
            .retrieve("recipient@example.com", "custom-id-123")
            .await
            .unwrap();
        let content = String::from_utf8(content).unwrap();
        assert!(content.contains("Test body content"));
        assert!(content.contains("Subject: Test Subject"));
    }

    #[tokio::test]
    async fn test_memory_storage_special_characters_in_user() {
        let engine = MemoryStorageEngine::new();

        let message = EmailMessage::new(
            "sender@example.com".to_string(),
            "user+tag@example.com".to_string(),
            "Test message".to_string(),
        );

        let message_id = engine.store(&message).await.unwrap();

        // Should be able to retrieve with the same user string
        let content = engine
            .retrieve("user+tag@example.com", &message_id)
            .await
            .unwrap();
        assert_eq!(content, b"Test message");

        // The internal safe_user normalization should handle special chars
        assert_eq!(engine.message_count("user+tag@example.com"), 1);
    }
}
