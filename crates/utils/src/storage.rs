//! Storage engine traits and implementations for persisting email messages.
//!
//! Provides [`StorageEngine`] as the abstract interface, with
//! [`FileStorageEngine`] (filesystem-backed) and [`MemoryStorageEngine`]
//! (in-memory, for testing) as concrete implementations.

use std::{
    collections::HashMap,
    error::Error,
    fmt::Display,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use chrono::Utc;
use tokio::{fs, task::spawn_blocking};
use uuid::Uuid;

use crate::{EmailMessage, EmailMetadata, MetadataWriter};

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

    /// Writer of the metadata, when it is stored.
    metadata: Option<MetadataWriter>,

    /// Whether to wait for the disk before a message is told to be stored.
    sync: bool,
}

impl FileStorageEngine {
    /// Creates a new FileStorageEngine with the given base path.
    pub fn new(base_path: PathBuf) -> Self {
        let metadata = MetadataWriter::new(base_path.join("metadata.db"));
        Self {
            metadata: Some(metadata),
            ..Self::without_metadata(base_path)
        }
    }

    /// Creates a FileStorageEngine without metadata storage.
    pub fn without_metadata(base_path: PathBuf) -> Self {
        Self {
            base_path,
            metadata: None,
            sync: true,
        }
    }

    /// Sets whether to wait for the disk before a message is told to be stored.
    ///
    /// Without that a message stored in the last seconds is lost when the
    /// machine stops at once, as in a power cut, though not when the
    /// server does.
    pub fn with_sync(mut self, sync: bool) -> Self {
        self.sync = sync;
        self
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

/// Bytes up to which the parts of a message are joined to be written at once.
const JOINED: usize = 64 * 1024;

/// A message to be written to its file, apart from the engine and the message,
/// so that all of it is done in a single blocking task.
struct FileWrite {
    /// Folder of the user, created when the message is the first.
    user_dir: PathBuf,

    /// File of the message.
    path: PathBuf,

    /// Headers written before the content.
    headers: Vec<u8>,

    /// Message as received, shared with its other recipients.
    original: Arc<Vec<u8>>,

    /// Where the content written starts in the message as received.
    start: usize,

    /// Whether to wait for the disk.
    sync: bool,
}

impl FileWrite {
    /// Writes the message to its file, which only gets its name once
    /// complete, so that a watcher or a sync never reads half of it.
    ///
    /// The file is synced after that, as it takes the content and, on most
    /// systems, the name to the disk with a single wait, which the messages
    /// stored at the same time share. A crash before the end may leave a file
    /// that is cut, of a message that nobody was told to be stored, which its
    /// sender sends again.
    ///
    /// The same message that comes again keeps the file it has, with the
    /// headers that tell how it came first.
    fn run(self) -> io::Result<()> {
        let system = match FileSystem::of(&self.user_dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.create_user_dir()?;
                FileSystem::of(&self.user_dir)?
            }
            result => result?,
        };

        // Fall back to a hidden file where the system has no nameless ones, or
        // can't be trusted with them, and for a file to be replaced
        let nameless = match system {
            FileSystem::Ext4 => Err(io::ErrorKind::Unsupported.into()),
            _ => self.write_nameless(),
        };
        let file = match nameless {
            Ok(file) => file,
            Err(_) if self.is_stored() => std::fs::File::open(&self.path)?,
            Err(_) => self.write_hidden()?,
        };
        if self.sync {
            file.sync_all()?;
            if system == FileSystem::Other {
                sync_folder(&self.user_dir)?;
            }
        }
        Ok(())
    }

    /// Tells whether the file is there with all of the message, as a crash
    /// may have cut it, which can't be told of one without content.
    fn is_stored(&self) -> bool {
        let content = &self.original[self.start..];
        !content.is_empty()
            && std::fs::read(&self.path).is_ok_and(|stored| stored.ends_with(content))
    }

    /// Writes the message to a file without a name, and then gives it one,
    /// which changes the folder once rather than three times.
    #[cfg(target_os = "linux")]
    fn write_nameless(&self) -> io::Result<std::fs::File> {
        use std::os::fd::AsRawFd;

        use rustix::fs::{linkat, open, AtFlags, Mode, OFlags, CWD};

        let flags = OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC;
        let mut file = std::fs::File::from(open(&self.user_dir, flags, Mode::from(0o666))?);
        self.write(&mut file)?;
        let nameless = format!("/proc/self/fd/{}", file.as_raw_fd());
        linkat(CWD, nameless, CWD, &self.path, AtFlags::SYMLINK_FOLLOW)?;
        Ok(file)
    }

    /// Tells that there are no files without a name, as only Linux has them.
    #[cfg(not(target_os = "linux"))]
    fn write_nameless(&self) -> io::Result<std::fs::File> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Writes the message to a hidden file and moves it into place, with a
    /// name of its own, as the same message may be coming in twice.
    fn write_hidden(&self) -> io::Result<std::fs::File> {
        let partial_path = self.user_dir.join(format!(".{}.partial", Uuid::new_v4()));
        let mut file = std::fs::File::create(&partial_path)?;
        let placed = self
            .write(&mut file)
            .and_then(|()| self.place(&partial_path));
        match placed {
            Ok(true) => Ok(file),
            result => {
                let _ = std::fs::remove_file(&partial_path);
                result.and_then(|_| std::fs::File::open(&self.path))
            }
        }
    }

    /// Moves a hidden file into place, unless the same message was stored
    /// meanwhile, and tells whether it did.
    fn place(&self, partial_path: &Path) -> io::Result<bool> {
        match rename_new(partial_path, &self.path) {
            Ok(()) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && self.is_stored() => {
                return Ok(false);
            }
            Err(_) => {}
        }
        std::fs::rename(partial_path, &self.path).map(|()| true)
    }

    /// Writes the headers and the content, at once when they are small.
    fn write(&self, file: &mut std::fs::File) -> io::Result<()> {
        let content = &self.original[self.start..];
        if self.headers.len() + content.len() <= JOINED {
            return file.write_all(&[&self.headers, content].concat());
        }
        file.write_all(&self.headers)?;
        file.write_all(content)
    }

    /// Creates the folder of the user, whose name has to be on the disk before
    /// any message in it is told to be stored.
    fn create_user_dir(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.user_dir)?;
        let synced = match self.user_dir.parent() {
            Some(parent) if self.sync => sync_folder(parent),
            _ => Ok(()),
        };

        // Leave it to be created again, as the next message wouldn't sync it
        if synced.is_err() {
            let _ = std::fs::remove_dir(&self.user_dir);
        }
        synced
    }
}

/// The file system of a folder, by how it keeps a new file through a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileSystem {
    /// XFS and Btrfs, which take the name of a file to the disk when it is synced.
    Direct,

    /// ext4, and the ones before it, which do that too for a file that is
    /// renamed. A nameless one is lost in a crash when fast commits are on, and
    /// can even keep the whole system from being mounted again.
    Ext4,

    /// Any other, whose folder is synced as well, as it isn't known.
    Other,
}

impl FileSystem {
    /// Returns the file system of a folder, or an error when it isn't there.
    #[cfg(target_os = "linux")]
    fn of(folder: &Path) -> io::Result<Self> {
        // Compare the lower half, as the number is signed on some platforms
        let kind = rustix::fs::statfs(folder)?.f_type as u64 & u64::from(u32::MAX);
        Ok(match kind {
            0x5846_5342 | 0x9123_683E => Self::Direct,
            0xEF53 => Self::Ext4,
            _ => Self::Other,
        })
    }

    /// Returns that the file system isn't known, or an error when the folder isn't
    /// there.
    #[cfg(not(target_os = "linux"))]
    fn of(folder: &Path) -> io::Result<Self> {
        std::fs::metadata(folder).map(|_| Self::Other)
    }
}

/// Renames a file to a name that isn't taken.
#[cfg(target_os = "linux")]
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};

    Ok(renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?)
}

/// Tells whether the name is taken before renaming a file to it.
#[cfg(not(target_os = "linux"))]
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    if to.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    std::fs::rename(from, to)
}

/// Waits for the names in a folder to reach the disk.
#[cfg(unix)]
fn sync_folder(path: &Path) -> io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

/// Leaves the names to the system, as only Unix opens a folder.
#[cfg(not(unix))]
fn sync_folder(_path: &Path) -> io::Result<()> {
    Ok(())
}

impl StorageEngine for FileStorageEngine {
    async fn store(&self, message: &EmailMessage) -> StorageResult<String> {
        let user_dir = self.user_path(&message.to);
        let path = self.message_path(&message.to, &message.id);

        // Add minimal headers if not a valid MIME message, leaving out the
        // blank line that may be in place of its own
        let (headers, start) = if message.has_headers() {
            (message.prefix().to_vec(), 0)
        } else {
            let headers = format!(
                "From: {}\r\nTo: {}\r\nDate: {}\r\n\r\n",
                message.from,
                message.to,
                Utc::now().to_rfc2822()
            );
            let start = message.original_raw().len() - message.body().len();
            (headers.into_bytes(), start)
        };
        let write = FileWrite {
            user_dir,
            path: path.clone(),
            headers,
            original: message.original(),
            start,
            sync: self.sync,
        };
        spawn_blocking(move || write.run())
            .await
            .map_err(io::Error::from)??;

        // Leave the metadata to be written after, as the message is stored
        if let Some(metadata) = &self.metadata {
            metadata.write(EmailMetadata::new(
                message.id.clone(),
                message.from.clone(),
                message.to.clone(),
                message.subject().to_string(),
                path,
            ));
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
    async fn test_file_storage_store_again() {
        let temp_dir = TempDir::new().unwrap();
        let engine = FileStorageEngine::without_metadata(temp_dir.path().to_path_buf());
        let raw = "Subject: Hi\r\n\r\nBody\r\n";
        let mut message = EmailMessage::with_id(
            "one".to_string(),
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            String::new(),
            raw,
        );
        let path = temp_dir.path().join("user_example_com").join("one.eml");

        // A message that comes again keeps the headers it first got
        for value in ["first", "second"] {
            message.prepend_header("X-Received", value);
            message.rebuild();
            engine.store(&message).await.unwrap();
            let content = std::fs::read_to_string(&path).unwrap();
            assert_eq!(content, format!("X-Received: first\r\n{raw}"));
        }

        // One without content can't be told from a cut one, so it is written again
        let empty = EmailMessage::with_id(
            "empty".to_string(),
            "sender@example.com".to_string(),
            "user@example.com".to_string(),
            String::new(),
            "",
        );
        std::fs::write(path.with_file_name("empty.eml"), "").unwrap();
        engine.store(&empty).await.unwrap();
        let content = engine.retrieve("user@example.com", "empty").await.unwrap();
        assert!(content.starts_with(b"From: sender@example.com\r\n"));

        // So is one that was cut, as a crash leaves it
        std::fs::write(&path, "X-Received: first\r\nSubject: Hi\r\n\r\nBo").unwrap();
        engine.store(&message).await.unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("X-Received: second\r\n"));
        assert!(content.ends_with(raw));
    }

    #[test]
    fn test_file_write() {
        let temp_dir = TempDir::new().unwrap();
        let user_dir = temp_dir.path().join("user_example_com");
        let write = |name: &str, size: usize| FileWrite {
            user_dir: user_dir.clone(),
            path: user_dir.join(name),
            headers: b"X-One: 1\r\n".to_vec(),
            original: Arc::new([b"--".to_vec(), vec![b'x'; size]].concat()),
            start: 2,
            sync: true,
        };

        // The folder is made for the first message, whatever way it is written,
        // and messages are the same written at once and in parts
        for (name, size) in [("small.eml", 10), ("large.eml", JOINED)] {
            write(name, size).run().unwrap();
            let content = std::fs::read(user_dir.join(name)).unwrap();
            assert_eq!(content.len(), 10 + size);
            assert!(content.starts_with(b"X-One: 1\r\nxxx"));
        }

        // Both ways of writing leave the same file and nothing else
        write("hidden.eml", 10).write_hidden().unwrap();
        let hidden = std::fs::read(user_dir.join("hidden.eml")).unwrap();
        assert_eq!(hidden, std::fs::read(user_dir.join("small.eml")).unwrap());

        // The same message written at the same time keeps the headers of the
        // first, and another one takes its place
        let mut again = write("hidden.eml", 10);
        again.headers = b"X-One: 2\r\n".to_vec();
        again.write_hidden().unwrap();
        assert_eq!(std::fs::read(user_dir.join("hidden.eml")).unwrap(), hidden);
        write("hidden.eml", 20).write_hidden().unwrap();
        assert_eq!(
            std::fs::read(user_dir.join("hidden.eml")).unwrap().len(),
            30
        );
        #[cfg(target_os = "linux")]
        write("nameless.eml", 10).write_nameless().unwrap();
        #[cfg(target_os = "linux")]
        std::fs::remove_file(user_dir.join("nameless.eml")).unwrap();
        assert_eq!(std::fs::read_dir(&user_dir).unwrap().count(), 3);
    }

    #[test]
    fn test_file_system() {
        let temp_dir = TempDir::new().unwrap();
        assert!(FileSystem::of(temp_dir.path()).is_ok());
        let error = FileSystem::of(&temp_dir.path().join("missing")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        #[cfg(target_os = "linux")]
        assert_eq!(
            FileSystem::of(Path::new("/proc")).unwrap(),
            FileSystem::Other
        );
    }

    #[tokio::test]
    async fn test_file_storage_with_sync() {
        let temp_dir = TempDir::new().unwrap();
        let engine =
            FileStorageEngine::without_metadata(temp_dir.path().to_path_buf()).with_sync(false);
        assert!(!engine.sync);
        let message = EmailMessage::from_raw("a@example.com", "user@example.com", "Hi");
        let id = engine.store(&message).await.unwrap();
        assert!(engine.retrieve("user@example.com", &id).await.is_ok());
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
