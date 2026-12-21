//! The outbox, where the emails written in the interface are held for a few
//! seconds, so that they can be undone, before they are released.
//!
//! An email is `held` when sent, then `undone`, or claimed as `releasing`
//! and finally `sent`. Its state only moves through these methods, so that
//! two releases never take the same email.

use mailsis_utils::Database;
use sqlx::Row;

use super::DataResult;

/// An email held, waiting for its hold to end.
const HELD: &str = "held";

/// An email taken back by the user before it left.
const UNDONE: &str = "undone";

/// An email claimed by a release, which is on its way.
const RELEASING: &str = "releasing";

/// An email that left the outbox.
const SENT: &str = "sent";

/// An email of the outbox, with who it goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldEmail {
    pub id: String,
    pub account: String,
    pub recipients: Vec<String>,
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
            "INSERT INTO outbox (id, account, recipients, send_at, state, created) \
             VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(&email.id)
        .bind(&email.account)
        .bind(serde_json::to_string(&email.recipients).unwrap_or_default())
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
                .sql("UPDATE outbox SET state = ? WHERE id = ? AND account = ? AND state = ?"),
        )
        .bind(UNDONE)
        .bind(id)
        .bind(account)
        .bind(HELD)
        .execute(self.database.pool())
        .await?
        .rows_affected()
            > 0)
    }

    /// Holds again the emails left half released when the server stopped,
    /// and returns how many.
    pub async fn recover(&self) -> DataResult<u64> {
        Ok(sqlx::query(
            &self
                .database
                .sql("UPDATE outbox SET state = ? WHERE state = ?"),
        )
        .bind(HELD)
        .bind(RELEASING)
        .execute(self.database.pool())
        .await?
        .rows_affected())
    }

    /// Returns up to `limit` held emails whose hold ended by `now`, the
    /// oldest first.
    pub async fn due(&self, now: i64, limit: i64) -> DataResult<Vec<HeldEmail>> {
        sqlx::query(&self.database.sql(
            "SELECT id, account, recipients FROM outbox WHERE state = ? AND send_at <= ? \
             ORDER BY send_at LIMIT ?",
        ))
        .bind(HELD)
        .bind(now)
        .bind(limit)
        .fetch_all(self.database.pool())
        .await?
        .iter()
        .map(|row| {
            Ok(HeldEmail {
                id: row.try_get("id")?,
                account: row.try_get("account")?,
                recipients: serde_json::from_str(&row.try_get::<String, _>("recipients")?)
                    .unwrap_or_default(),
            })
        })
        .collect()
    }

    /// Claims a held email for its release, telling whether it was still
    /// held, so that only one release takes it.
    pub async fn claim(&self, id: &str) -> DataResult<bool> {
        Ok(sqlx::query(
            &self
                .database
                .sql("UPDATE outbox SET state = ? WHERE id = ? AND state = ?"),
        )
        .bind(RELEASING)
        .bind(id)
        .bind(HELD)
        .execute(self.database.pool())
        .await?
        .rows_affected()
            > 0)
    }

    /// Marks an email as sent, once it left.
    pub async fn sent(&self, id: &str) -> DataResult<()> {
        sqlx::query(
            &self
                .database
                .sql("UPDATE outbox SET state = ? WHERE id = ?"),
        )
        .bind(SENT)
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
        }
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
        let (data, _, _temp_dir) = test_data().await;
        data.outbox.hold(&email("a"), 100, 0).await.unwrap();

        // Only the account that sent it takes it back, and once
        assert!(!data.outbox.undo("ravi@example.com", "a").await.unwrap());
        assert!(data.outbox.undo("nora@example.com", "a").await.unwrap());
        assert!(!data.outbox.undo("nora@example.com", "a").await.unwrap());
        assert!(data.outbox.due(100, 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_claim_and_sent() {
        let (data, _, _temp_dir) = test_data().await;
        data.outbox.hold(&email("a"), 100, 0).await.unwrap();

        assert!(data.outbox.claim("a").await.unwrap());
        assert!(!data.outbox.claim("a").await.unwrap());

        // A claimed email can't be undone, nor is it due again
        assert!(!data.outbox.undo("nora@example.com", "a").await.unwrap());
        assert!(data.outbox.due(100, 10).await.unwrap().is_empty());

        data.outbox.sent("a").await.unwrap();
        assert_eq!(data.outbox.recover().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_recover() {
        let (data, _, _temp_dir) = test_data().await;
        data.outbox.hold(&email("a"), 100, 0).await.unwrap();
        data.outbox.claim("a").await.unwrap();

        assert_eq!(data.outbox.recover().await.unwrap(), 1);

        assert_eq!(data.outbox.due(100, 10).await.unwrap(), vec![email("a")]);
    }
}
