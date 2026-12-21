//! SQL database for the state that the web interface adds to the mailbox.
//!
//! The emails themselves stay as `.eml` files, while everything around them
//! (folders, read and starred flags, the index used to list and search them,
//! profiles and sessions) lives in a single database reached by URL. The
//! same code runs on SQLite, MySQL and PostgreSQL through the `Any` driver
//! of [sqlx](https://github.com/launchbadge/sqlx), with the drivers chosen by
//! the `sqlite`, `mysql` and `postgres` cargo features.
//!
//! Queries are written once with `?` placeholders and passed through
//! [`Database::sql`], which rewrites them for PostgreSQL, and the schema is
//! brought up to date by [`Database::migrate`].

use std::{borrow::Cow, error::Error, fmt::Display, path::Path};

use sqlx::{
    any::{install_default_drivers, AnyPoolOptions},
    AnyPool, Row,
};
use tracing::{debug, info};

/// Result type for database operations.
pub type DatabaseResult<T> = Result<T, DatabaseError>;

/// Errors that can occur during database operations.
#[derive(Debug)]
pub enum DatabaseError {
    /// The URL names a database that is not supported.
    Url(String),
    /// An error reported by the database driver.
    Sqlx(sqlx::Error),
    /// An I/O error occurred while preparing the database file.
    Io(std::io::Error),
}

impl Display for DatabaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DatabaseError::Url(url) => write!(f, "Unsupported database URL: {url}"),
            DatabaseError::Sqlx(error) => write!(f, "Database error: {error}"),
            DatabaseError::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl Error for DatabaseError {}

impl From<sqlx::Error> for DatabaseError {
    fn from(error: sqlx::Error) -> Self {
        DatabaseError::Sqlx(error)
    }
}

impl From<std::io::Error> for DatabaseError {
    fn from(error: std::io::Error) -> Self {
        DatabaseError::Io(error)
    }
}

/// The database engine behind a [`Database`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    MySql,
    Postgres,
}

impl Backend {
    /// Determines the backend from the scheme of a database URL.
    pub fn from_url(url: &str) -> DatabaseResult<Self> {
        let scheme = url.split_once(':').map(|(scheme, _)| scheme);
        match scheme {
            Some("sqlite") => Ok(Backend::Sqlite),
            Some("mysql") | Some("mariadb") => Ok(Backend::MySql),
            Some("postgres") | Some("postgresql") => Ok(Backend::Postgres),
            _ => Err(DatabaseError::Url(url.to_string())),
        }
    }
}

/// A statement of a [`Migration`].
enum Statement {
    /// SQL that runs as it is on every backend.
    All(&'static str),

    /// An index with a name, a table and its columns, written in the way
    /// each backend accepts, as MySQL has no `IF NOT EXISTS` for indexes.
    Index(&'static str, &'static str, &'static str),
}

impl Statement {
    /// Returns the SQL of this statement for the given backend.
    fn sql(&self, backend: Backend) -> String {
        match self {
            Statement::All(sql) => sql.to_string(),
            Statement::Index(name, table, columns) => match backend {
                Backend::MySql => format!("CREATE INDEX {name} ON {table} ({columns})"),
                _ => format!("CREATE INDEX IF NOT EXISTS {name} ON {table} ({columns})"),
            },
        }
    }
}

/// A numbered change to the schema.
struct Migration {
    version: i64,
    statements: &'static [Statement],
}

/// The changes that make up the schema, in the order they are applied.
///
/// Columns use only types that the three backends share: `BIGINT` for
/// numbers, timestamps (in milliseconds) and flags, `VARCHAR` for keys and
/// short text, and `TEXT` for the rest. Names avoid the words that one of
/// them reserves, such as `user`, `to` or `date`.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: &[
        Statement::All(
            "CREATE TABLE IF NOT EXISTS messages (\
                account VARCHAR(255) NOT NULL, \
                id VARCHAR(255) NOT NULL, \
                folder VARCHAR(16) NOT NULL, \
                seen BIGINT NOT NULL, \
                starred BIGINT NOT NULL, \
                message_date BIGINT NOT NULL, \
                from_name VARCHAR(255) NOT NULL, \
                from_address VARCHAR(255) NOT NULL, \
                to_list TEXT NOT NULL, \
                cc_list TEXT NOT NULL, \
                subject TEXT NOT NULL, \
                preview VARCHAR(255) NOT NULL, \
                size BIGINT NOT NULL, \
                files BIGINT NOT NULL, \
                message_id VARCHAR(255) NOT NULL, \
                thread VARCHAR(255) NOT NULL, \
                kind VARCHAR(16) NOT NULL, \
                automatic BIGINT NOT NULL, \
                search_text TEXT NOT NULL, \
                PRIMARY KEY (account, id))",
        ),
        Statement::Index(
            "messages_folder",
            "messages",
            "account, folder, message_date",
        ),
        Statement::Index("messages_thread", "messages", "account, thread"),
        Statement::Index("messages_message_id", "messages", "account, message_id"),
        Statement::Index("messages_from", "messages", "account, from_address"),
        // Lists, pages and counts are read from these alone, never from the rows
        Statement::Index(
            "messages_list",
            "messages",
            "account, folder, thread, message_date",
        ),
        Statement::Index(
            "messages_unread",
            "messages",
            "account, seen, folder, kind, thread",
        ),
        Statement::All(
            "CREATE TABLE IF NOT EXISTS profiles (\
                address VARCHAR(255) NOT NULL, \
                name VARCHAR(255) NOT NULL, \
                created BIGINT NOT NULL, \
                PRIMARY KEY (address))",
        ),
        Statement::All(
            "CREATE TABLE IF NOT EXISTS sessions (\
                token VARCHAR(64) NOT NULL, \
                address VARCHAR(255) NOT NULL, \
                csrf VARCHAR(64) NOT NULL, \
                created BIGINT NOT NULL, \
                expires BIGINT NOT NULL, \
                PRIMARY KEY (token))",
        ),
        Statement::All(
            "CREATE TABLE IF NOT EXISTS drafts (\
                account VARCHAR(255) NOT NULL, \
                data TEXT NOT NULL, \
                updated BIGINT NOT NULL, \
                PRIMARY KEY (account))",
        ),
        Statement::All(
            "CREATE TABLE IF NOT EXISTS uploads (\
                id VARCHAR(64) NOT NULL, \
                account VARCHAR(255) NOT NULL, \
                name VARCHAR(255) NOT NULL, \
                content_type VARCHAR(255) NOT NULL, \
                size BIGINT NOT NULL, \
                created BIGINT NOT NULL, \
                PRIMARY KEY (id))",
        ),
        Statement::All(
            "CREATE TABLE IF NOT EXISTS outbox (\
                id VARCHAR(64) NOT NULL, \
                account VARCHAR(255) NOT NULL, \
                recipients TEXT NOT NULL, \
                send_at BIGINT NOT NULL, \
                state VARCHAR(16) NOT NULL, \
                created BIGINT NOT NULL, \
                PRIMARY KEY (id))",
        ),
        Statement::Index("outbox_due", "outbox", "state, send_at"),
        Statement::All(
            "CREATE TABLE IF NOT EXISTS deliveries (\
                id VARCHAR(64) NOT NULL, \
                account VARCHAR(255) NOT NULL, \
                message VARCHAR(255) NOT NULL, \
                recipient VARCHAR(255) NOT NULL, \
                state VARCHAR(16) NOT NULL, \
                attempts BIGINT NOT NULL, \
                next_try BIGINT NOT NULL, \
                reason TEXT NOT NULL, \
                host VARCHAR(255) NOT NULL, \
                encrypted BIGINT NOT NULL, \
                created BIGINT NOT NULL, \
                updated BIGINT NOT NULL, \
                PRIMARY KEY (id))",
        ),
        Statement::Index("deliveries_due", "deliveries", "state, next_try"),
        Statement::Index("deliveries_message", "deliveries", "account, message"),
    ],
}];

/// A pool of connections to the database, cheap to clone.
#[derive(Debug, Clone)]
pub struct Database {
    pool: AnyPool,
    backend: Backend,
}

impl Database {
    /// Connects to the database at `url`, such as `sqlite://mailbox/mailsis.db?mode=rwc`,
    /// `mysql://user:pass@host/mailsis` or `postgres://user:pass@host/mailsis`.
    ///
    /// For SQLite, the folder of the file is created when missing and the
    /// journal is switched to WAL, so that the IMAP and web servers can use
    /// the same file at once.
    pub async fn connect(url: &str) -> DatabaseResult<Self> {
        install_default_drivers();
        let backend = Backend::from_url(url)?;

        if backend == Backend::Sqlite {
            if let Some(parent) = sqlite_path(url).and_then(|path| path.parent()) {
                if !parent.as_os_str().is_empty() {
                    tokio::fs::create_dir_all(parent).await?;
                }
            }
        }

        let pool = AnyPoolOptions::new().connect(url).await?;
        if backend == Backend::Sqlite {
            sqlx::query("PRAGMA journal_mode = WAL")
                .execute(&pool)
                .await?;
        }

        debug!(backend = ?backend, "Database connected");
        Ok(Self { pool, backend })
    }

    /// Returns the pool of connections.
    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    /// Returns the backend of this database.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Rewrites a query written with `?` placeholders for this backend.
    pub fn sql<'a>(&self, query: &'a str) -> Cow<'a, str> {
        placeholders(self.backend, query)
    }

    /// Returns the version of the schema, `0` for an empty database.
    pub async fn version(&self) -> DatabaseResult<i64> {
        sqlx::query("CREATE TABLE IF NOT EXISTS mailsis_schema (version BIGINT NOT NULL)")
            .execute(&self.pool)
            .await?;
        let row = sqlx::query("SELECT MAX(version) FROM mailsis_schema")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get::<Option<i64>, _>(0)?.unwrap_or(0))
    }

    /// Brings the schema up to date, applying the migrations that are missing.
    ///
    /// When another process migrates the same database at once and one of
    /// the statements fails, the migration is taken as done as long as the
    /// version recorded by the other process covers it.
    pub async fn migrate(&self) -> DatabaseResult<()> {
        let current = self.version().await?;
        for migration in MIGRATIONS.iter().filter(|m| m.version > current) {
            for statement in migration.statements {
                let sql = statement.sql(self.backend);
                if let Err(error) = sqlx::query(&sql).execute(&self.pool).await {
                    if self.version().await? >= migration.version {
                        break;
                    }
                    return Err(error.into());
                }
            }
            if self.version().await? < migration.version {
                sqlx::query(&self.sql("INSERT INTO mailsis_schema (version) VALUES (?)"))
                    .bind(migration.version)
                    .execute(&self.pool)
                    .await?;
            }
            info!(version = migration.version, "Database migrated");
        }
        Ok(())
    }
}

/// Rewrites a query written with `?` placeholders for the given backend.
///
/// PostgreSQL numbers its placeholders (`$1`, `$2`, ...), while SQLite and
/// MySQL take `?` as written. Question marks inside quoted literals are
/// left untouched.
fn placeholders(backend: Backend, query: &str) -> Cow<'_, str> {
    if backend != Backend::Postgres || !query.contains('?') {
        return Cow::Borrowed(query);
    }
    let mut result = String::with_capacity(query.len() + 16);
    let mut quoted = false;
    let mut index = 0;
    for char in query.chars() {
        match char {
            '\'' => {
                quoted = !quoted;
                result.push(char);
            }
            '?' if !quoted => {
                index += 1;
                result.push('$');
                result.push_str(&index.to_string());
            }
            _ => result.push(char),
        }
    }
    Cow::Owned(result)
}

/// Returns the path of the file in a SQLite URL, if there is one.
fn sqlite_path(url: &str) -> Option<&Path> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next().unwrap_or_default();
    if path.is_empty() || path == ":memory:" {
        return None;
    }
    Some(Path::new(path))
}

/// Escapes the wildcards of a `LIKE` pattern, to be used with `ESCAPE '!'`.
///
/// The `!` escape character is used rather than the backslash because
/// MySQL and PostgreSQL disagree on how a backslash is written in a literal.
///
/// # Examples
///
/// ```rust
/// assert_eq!(mailsis_utils::escape_like("50%_off!"), "50!%!_off!!");
/// ```
pub fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for char in value.chars() {
        if matches!(char, '%' | '_' | '!') {
            escaped.push('!');
        }
        escaped.push(char);
    }
    escaped
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    async fn test_database(temp_dir: &TempDir) -> Database {
        let url = format!(
            "sqlite://{}?mode=rwc",
            temp_dir.path().join("test.db").display()
        );
        Database::connect(&url).await.unwrap()
    }

    #[test]
    fn test_database_error_display() {
        assert_eq!(
            DatabaseError::Url("redis://x".to_string()).to_string(),
            "Unsupported database URL: redis://x"
        );
        assert!(DatabaseError::Sqlx(sqlx::Error::RowNotFound)
            .to_string()
            .starts_with("Database error:"));
        assert!(DatabaseError::Io(std::io::Error::other("disk"))
            .to_string()
            .starts_with("I/O error:"));
    }

    #[test]
    fn test_backend_from_url() {
        assert_eq!(
            Backend::from_url("sqlite://mailbox/mailsis.db").unwrap(),
            Backend::Sqlite
        );
        assert_eq!(
            Backend::from_url("sqlite::memory:").unwrap(),
            Backend::Sqlite
        );
        assert_eq!(
            Backend::from_url("mysql://user:pass@host/db").unwrap(),
            Backend::MySql
        );
        assert_eq!(
            Backend::from_url("mariadb://host/db").unwrap(),
            Backend::MySql
        );
        assert_eq!(
            Backend::from_url("postgres://host/db").unwrap(),
            Backend::Postgres
        );
        assert_eq!(
            Backend::from_url("postgresql://host/db").unwrap(),
            Backend::Postgres
        );
        assert!(Backend::from_url("redis://host").is_err());
        assert!(Backend::from_url("no scheme").is_err());
    }

    #[tokio::test]
    async fn test_connect_creates_folder() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir
            .path()
            .join("nested")
            .join("deeper")
            .join("test.db");
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let database = Database::connect(&url).await.unwrap();
        assert_eq!(database.backend(), Backend::Sqlite);
        assert!(path.exists());
    }

    #[tokio::test]
    async fn test_connect_unsupported_url() {
        let result = Database::connect("ftp://host/file").await;
        assert!(matches!(result, Err(DatabaseError::Url(_))));
    }

    #[tokio::test]
    async fn test_connect_unreachable_file() {
        let result = Database::connect("sqlite:///nonexistent/dir/test.db").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pool() {
        let temp_dir = TempDir::new().unwrap();
        let database = test_database(&temp_dir).await;
        let row = sqlx::query("SELECT 1 + 1")
            .fetch_one(database.pool())
            .await
            .unwrap();
        assert_eq!(row.try_get::<i64, _>(0).unwrap(), 2);
    }

    #[tokio::test]
    async fn test_sql() {
        let temp_dir = TempDir::new().unwrap();
        let database = test_database(&temp_dir).await;
        assert_eq!(
            database.sql("SELECT a FROM t WHERE b = ?"),
            "SELECT a FROM t WHERE b = ?"
        );
    }

    #[tokio::test]
    async fn test_version_empty() {
        let temp_dir = TempDir::new().unwrap();
        let database = test_database(&temp_dir).await;
        assert_eq!(database.version().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_migrate() {
        let temp_dir = TempDir::new().unwrap();
        let database = test_database(&temp_dir).await;
        database.migrate().await.unwrap();
        assert_eq!(
            database.version().await.unwrap(),
            MIGRATIONS.last().unwrap().version
        );

        // Ensure that the tables exist and can be queried
        let row = sqlx::query("SELECT COUNT(*) FROM messages")
            .fetch_one(database.pool())
            .await
            .unwrap();
        assert_eq!(row.try_get::<i64, _>(0).unwrap(), 0);

        // Ensure that lists and counts have the indexes they are read from
        let rows = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type = 'index' \
             AND name IN ('messages_list', 'messages_unread', 'messages_from') ORDER BY name",
        )
        .fetch_all(database.pool())
        .await
        .unwrap();
        let names: Vec<String> = rows.iter().map(|row| row.try_get(0).unwrap()).collect();
        assert_eq!(
            names,
            vec!["messages_from", "messages_list", "messages_unread"]
        );
    }

    #[tokio::test]
    async fn test_migrate_twice() {
        let temp_dir = TempDir::new().unwrap();
        let database = test_database(&temp_dir).await;
        database.migrate().await.unwrap();
        database.migrate().await.unwrap();

        // Ensure that each version is recorded only once
        let row = sqlx::query("SELECT COUNT(*) FROM mailsis_schema")
            .fetch_one(database.pool())
            .await
            .unwrap();
        assert_eq!(row.try_get::<i64, _>(0).unwrap(), MIGRATIONS.len() as i64);
    }

    #[tokio::test]
    async fn test_migrate_concurrent() {
        let temp_dir = TempDir::new().unwrap();
        let first = test_database(&temp_dir).await;
        let second = test_database(&temp_dir).await;
        let (first_result, second_result) = tokio::join!(first.migrate(), second.migrate());
        first_result.unwrap();
        second_result.unwrap();
        assert_eq!(
            first.version().await.unwrap(),
            MIGRATIONS.last().unwrap().version
        );
    }

    #[test]
    fn test_statement_sql() {
        let index = Statement::Index("a_b", "a", "b, c");
        assert_eq!(index.sql(Backend::MySql), "CREATE INDEX a_b ON a (b, c)");
        assert_eq!(
            index.sql(Backend::Sqlite),
            "CREATE INDEX IF NOT EXISTS a_b ON a (b, c)"
        );
        assert_eq!(
            index.sql(Backend::Postgres),
            "CREATE INDEX IF NOT EXISTS a_b ON a (b, c)"
        );
        assert_eq!(Statement::All("SELECT 1").sql(Backend::MySql), "SELECT 1");
    }

    #[test]
    fn test_placeholders() {
        assert_eq!(
            placeholders(Backend::Postgres, "SELECT a FROM t WHERE b = ? AND c = ?"),
            "SELECT a FROM t WHERE b = $1 AND c = $2"
        );
        assert_eq!(
            placeholders(Backend::Postgres, "SELECT '?' FROM t WHERE b = ?"),
            "SELECT '?' FROM t WHERE b = $1"
        );
        assert_eq!(placeholders(Backend::Postgres, "SELECT 1"), "SELECT 1");
        assert_eq!(
            placeholders(Backend::MySql, "SELECT a FROM t WHERE b = ?"),
            "SELECT a FROM t WHERE b = ?"
        );
        assert_eq!(
            placeholders(Backend::Sqlite, "SELECT a FROM t WHERE b = ?"),
            "SELECT a FROM t WHERE b = ?"
        );
    }

    #[test]
    fn test_sqlite_path() {
        assert_eq!(
            sqlite_path("sqlite://mailbox/mailsis.db?mode=rwc"),
            Some(Path::new("mailbox/mailsis.db"))
        );
        assert_eq!(
            sqlite_path("sqlite:mailsis.db"),
            Some(Path::new("mailsis.db"))
        );
        assert_eq!(sqlite_path("sqlite::memory:"), None);
        assert_eq!(sqlite_path("sqlite://"), None);
        assert_eq!(sqlite_path("postgres://host/db"), None);
    }

    #[test]
    fn test_escape_like() {
        assert_eq!(escape_like("plain"), "plain");
        assert_eq!(escape_like("50%"), "50!%");
        assert_eq!(escape_like("a_b"), "a!_b");
        assert_eq!(escape_like("wow!"), "wow!!");
        assert_eq!(escape_like(""), "");
    }
}
