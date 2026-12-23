//! The outbox, where the emails written in the interface are held for a few
//! seconds, so that they can be undone, before they are released.
//!
//! An email is `held` when sent, then taken back, or claimed as `releasing`
//! for a while until it leaves, and nothing of it stays here after. Its
//! state only moves through these methods, so that two releases never take
//! the same email, and an email whose release stopped halfway, as when the
//! server stopped, is claimed again once that while is over.

use mailsis_utils::{text_column, Database};
use sqlx::Row;

use super::DataResult;

/// An email held, waiting for its hold to end.
const HELD: &str = "held";

/// An email claimed by a release, which is on its way.
const RELEASING: &str = "releasing";

/// An email of the outbox, with who it goes to and the uploaded files it
/// carries, which wait until it leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldEmail {
    pub id: String,
    pub account: String,
    pub recipients: Vec<String>,
    pub uploads: Vec<String>,
    /// Whether it was sent over HTTPS.
    pub secure: bool,
}

/// The emails held before they leave.
#[derive(Debug, Clone)]
pub struct Outbox {
    database: Database,
}

impl Outbox {
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Holds an email until `send_at`, in milliseconds since the epoch.
    pub async fn hold(&self, email: &HeldEmail, send_at: i64, created: i64) -> DataResult<()> {
        sqlx::query(&self.database.sql(
            "INSERT INTO outbox (id, account, recipients, uploads, secure, send_at, state, \
             created) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&email.id)
        .bind(&email.account)
        .bind(serde_json::to_string(&email.recipients).unwrap_or_default())
        .bind(serde_json::to_string(&email.uploads).unwrap_or_default())
        .bind(email.secure as i64)
        .bind(send_at)
        .bind(HELD)
        .bind(created)
        .execute(self.database.pool())
        .await?;
        Ok(())
    }

    /// Takes back an email of an account, telling whether it was still held.
    pub async fn undo(&self, account: &str, id: &str) -> DataResult<bool> {
        Ok(sqlx::query(
            &self
                .database
                .sql("DELETE FROM outbox WHERE id = ? AND account = ? AND state = ?"),
        )
        .bind(id)
        .bind(account)
        .bind(HELD)
        .execute(self.database.pool())
        .await?
        .rows_affected()
            > 0)
    }

    /// Returns up to `limit` emails whose hold ended by `now`, the oldest
    /// first, with those whose release stopped halfway a while ago.
    pub async fn due(&self, now: i64, limit: i64) -> DataResult<Vec<HeldEmail>> {
        sqlx::query(&self.database.sql(
            "SELECT id, account, recipients, uploads, secure FROM outbox \
             WHERE state IN (?, ?) AND send_at <= ? ORDER BY send_at LIMIT ?",
        ))
        .bind(HELD)
        .bind(RELEASING)
        .bind(now)
        .bind(limit)
        .fetch_all(self.database.pool())
        .await?
        .iter()
        .map(|row| {
            Ok(HeldEmail {
                id: row.try_get("id")?,
                account: row.try_get("account")?,
                recipients: serde_json::from_str(&text_column(row, "recipients")?)
                    .unwrap_or_default(),
                uploads: serde_json::from_str(&text_column(row, "uploads")?).unwrap_or_default(),
                secure: row.try_get::<i64, _>("secure")? != 0,
            })
        })
        .collect()
    }

    /// Claims an email due by `now` for its release, keeping it until
    /// `until`, and tells whether it was taken, so that only one release
    /// takes it at a time.
    pub async fn claim(&self, id: &str, now: i64, until: i64) -> DataResult<bool> {
        Ok(sqlx::query(&self.database.sql(
            "UPDATE outbox SET state = ?, send_at = ? WHERE id = ? AND state IN (?, ?) \
             AND send_at <= ?",
        ))
        .bind(RELEASING)
        .bind(until)
        .bind(id)
        .bind(HELD)
        .bind(RELEASING)
        .bind(now)
        .execute(self.database.pool())
        .await?
        .rows_affected()
            > 0)
    }

    /// Lets go of an email, once it left.
    pub async fn sent(&self, id: &str) -> DataResult<()> {
        sqlx::query(&self.database.sql("DELETE FROM outbox WHERE id = ?"))
            .bind(id)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::test_data;

    fn email(id: &str) -> HeldEmail {
        HeldEmail {
            id: id.to_string(),
            account: "nora@example.com".to_string(),
            recipients: vec![
                "tomas@northpier.example".to_string(),
                "ravi@example.com".to_string(),
            ],
            uploads: vec!["notes".to_string()],
            secure: true,
        }
    }

    /// Returns how many emails the outbox keeps, in whatever state.
    async fn rows(database: &Database) -> i64 {
        sqlx::query("SELECT COUNT(*) FROM outbox")
            .fetch_one(database.pool())
            .await
            .unwrap()
            .try_get(0)
            .unwrap()
    }

    #[tokio::test]
    async fn test_hold_and_due() {
        let (data, _, _temp_dir) = test_data().await;
        data.outbox.hold(&email("late"), 300, 0).await.unwrap();
        data.outbox.hold(&email("second"), 200, 0).await.unwrap();
        data.outbox.hold(&email("first"), 100, 0).await.unwrap();

        assert_eq!(
            data.outbox.due(200, 10).await.unwrap(),
            vec![email("first"), email("second")]
        );
        assert_eq!(data.outbox.due(300, 1).await.unwrap(), vec![email("first")]);
        assert!(data.outbox.due(99, 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_undo() {
        let (data, database, _temp_dir) = test_data().await;
        data.outbox.hold(&email("a"), 100, 0).await.unwrap();

        // Only the account that sent it takes it back, and once
        assert!(!data.outbox.undo("ravi@example.com", "a").await.unwrap());
        assert!(data.outbox.undo("nora@example.com", "a").await.unwrap());
        assert!(!data.outbox.undo("nora@example.com", "a").await.unwrap());
        assert!(data.outbox.due(100, 10).await.unwrap().is_empty());
        assert_eq!(rows(&database).await, 0);
    }

    #[tokio::test]
    async fn test_claim() {
        let (data, _, _temp_dir) = test_data().await;
        data.outbox.hold(&email("a"), 100, 0).await.unwrap();

        // An email isn't taken before its time, and only once
        assert!(!data.outbox.claim("a", 99, 1000).await.unwrap());
        assert!(data.outbox.claim("a", 100, 1000).await.unwrap());
        assert!(!data.outbox.claim("a", 100, 1000).await.unwrap());

        // A claimed email can't be undone, nor is it due while kept
        assert!(!data.outbox.undo("nora@example.com", "a").await.unwrap());
        assert!(data.outbox.due(999, 10).await.unwrap().is_empty());

        // One whose release stopped halfway is due again once kept long enough
        assert_eq!(data.outbox.due(1000, 10).await.unwrap(), vec![email("a")]);
        assert!(data.outbox.claim("a", 1000, 2000).await.unwrap());
    }

    #[tokio::test]
    async fn test_sent() {
        let (data, database, _temp_dir) = test_data().await;
        data.outbox.hold(&email("a"), 100, 0).await.unwrap();
        data.outbox.claim("a", 100, 1000).await.unwrap();

        // An email that left is never due again
        data.outbox.sent("a").await.unwrap();
        assert!(data.outbox.due(i64::MAX, 10).await.unwrap().is_empty());
        assert!(!data.outbox.claim("a", i64::MAX, i64::MAX).await.unwrap());
        assert_eq!(rows(&database).await, 0);
    }
}
