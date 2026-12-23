//! The deliveries of the emails written in the interface, one for each
//! recipient, kept so that the queue of other servers survives a restart.

use std::collections::HashMap;

use mailsis_utils::{in_list, text_column, Database};
use serde::Serialize;
use sqlx::{any::AnyRow, Row};
use uuid::Uuid;

use super::DataResult;

/// The columns of a delivery, in the order [`record_of`] reads them.
const COLUMNS: &str =
    "id, account, message, recipient, state, attempts, next_try, reason, host, encrypted, created";

/// Emails whose deliveries are read in one query.
const CHUNK: usize = 100;

/// Where a delivery stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryState {
    /// On its way, before its first try ends.
    Sending,
    /// Accepted by the other server.
    Delivered,
    /// Waiting for another try, after a failure that may pass.
    Retrying,
    /// Given up, or refused.
    Failed,
}

impl DeliveryState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeliveryState::Sending => "sending",
            DeliveryState::Delivered => "delivered",
            DeliveryState::Retrying => "retrying",
            DeliveryState::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "delivered" => DeliveryState::Delivered,
            "retrying" => DeliveryState::Retrying,
            "failed" => DeliveryState::Failed,
            _ => DeliveryState::Sending,
        }
    }
}

/// How a try of a delivery ended.
pub struct Outcome<'a> {
    pub state: DeliveryState,
    /// Why it failed, as the other server said it.
    pub reason: &'a str,
    /// The server that took it, or was tried last.
    pub host: &'a str,
    pub encrypted: bool,
}

/// A delivery, as kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub id: String,
    pub account: String,
    /// The email delivered.
    pub message: String,
    pub recipient: String,
    pub state: DeliveryState,
    /// Tries made so far.
    pub attempts: i64,
    /// When it is tried again, in milliseconds since the epoch.
    pub next_try: i64,
    pub reason: String,
    pub host: String,
    pub encrypted: bool,
    /// When it began, in milliseconds since the epoch.
    pub created: i64,
}

/// Reads a delivery from a row of [`COLUMNS`].
fn record_of(row: &AnyRow) -> DataResult<DeliveryRecord> {
    Ok(DeliveryRecord {
        id: row.try_get("id")?,
        account: row.try_get("account")?,
        message: row.try_get("message")?,
        recipient: row.try_get("recipient")?,
        state: DeliveryState::parse(&row.try_get::<String, _>("state")?),
        attempts: row.try_get("attempts")?,
        next_try: row.try_get("next_try")?,
        reason: text_column(row, "reason")?,
        host: row.try_get("host")?,
        encrypted: row.try_get::<i64, _>("encrypted")? != 0,
        created: row.try_get("created")?,
    })
}

/// Returns the domain of an address, in lowercase.
pub fn domain_of(address: &str) -> String {
    address
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

/// The deliveries of the emails to their recipients.
#[derive(Debug, Clone)]
pub struct Deliveries {
    database: Database,
}

impl Deliveries {
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Records a new delivery of the email `message` of `account` to
    /// `recipient`, as its first try ended, at `now`.
    pub async fn create(
        &self,
        account: &str,
        message: &str,
        recipient: &str,
        outcome: &Outcome<'_>,
        now: i64,
    ) -> DataResult<()> {
        sqlx::query(&self.database.sql(
            "INSERT INTO deliveries (id, account, message, recipient, domain, state, attempts, \
             next_try, kept_until, reason, host, encrypted, created, updated) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(Uuid::new_v4().to_string())
        .bind(account)
        .bind(message)
        .bind(recipient)
        .bind(domain_of(recipient))
        .bind(outcome.state.as_str())
        .bind(0_i64)
        .bind(now)
        .bind(0_i64)
        .bind(outcome.reason)
        .bind(outcome.host)
        .bind(outcome.encrypted as i64)
        .bind(now)
        .bind(now)
        .execute(self.database.pool())
        .await?;
        Ok(())
    }

    /// Returns the deliveries of some emails of `account`, by email, each
    /// by recipient.
    pub async fn of(
        &self,
        account: &str,
        messages: &[String],
    ) -> DataResult<HashMap<String, Vec<DeliveryRecord>>> {
        let mut found: HashMap<String, Vec<DeliveryRecord>> = HashMap::new();
        for chunk in messages.chunks(CHUNK) {
            let sql = format!(
                "SELECT {COLUMNS} FROM deliveries WHERE account = ? AND message IN ({}) \
                 ORDER BY recipient",
                in_list(chunk.len())
            );
            let sql = self.database.sql(&sql);
            let mut query = sqlx::query(&sql).bind(account);
            for message in chunk {
                query = query.bind(message);
            }
            for row in query.fetch_all(self.database.pool()).await? {
                let record = record_of(&row)?;
                found
                    .entry(record.message.clone())
                    .or_default()
                    .push(record);
            }
        }
        Ok(found)
    }

    /// Returns up to `limit` deliveries whose next try came by `now`, the
    /// longest waiting first, but those kept by another try and those to
    /// the domains `besides`.
    pub async fn due(
        &self,
        now: i64,
        besides: &[String],
        limit: i64,
    ) -> DataResult<Vec<DeliveryRecord>> {
        let others = if besides.is_empty() {
            String::new()
        } else {
            format!("AND domain NOT IN ({}) ", in_list(besides.len()))
        };
        let sql = format!(
            "SELECT {COLUMNS} FROM deliveries WHERE state IN (?, ?) AND next_try <= ? \
             AND kept_until <= ? {others}ORDER BY next_try LIMIT ?"
        );
        let sql = self.database.sql(&sql);
        let mut query = sqlx::query(&sql)
            .bind(DeliveryState::Sending.as_str())
            .bind(DeliveryState::Retrying.as_str())
            .bind(now)
            .bind(now);
        for domain in besides {
            query = query.bind(domain);
        }
        query
            .bind(limit)
            .fetch_all(self.database.pool())
            .await?
            .iter()
            .map(record_of)
            .collect()
    }

    /// Takes a delivery due by `now` for a try, keeping it until `until`,
    /// and tells whether it was taken, so that two tries never take the
    /// same one.
    pub async fn claim(&self, id: &str, now: i64, until: i64) -> DataResult<bool> {
        let result = sqlx::query(&self.database.sql(
            "UPDATE deliveries SET kept_until = ? WHERE id = ? AND next_try <= ? \
             AND kept_until <= ? AND state IN (?, ?)",
        ))
        .bind(until)
        .bind(id)
        .bind(now)
        .bind(now)
        .bind(DeliveryState::Sending.as_str())
        .bind(DeliveryState::Retrying.as_str())
        .execute(self.database.pool())
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Records how a try of a delivery ended, its tries so far, and when it
    /// is tried again, no longer kept by that try.
    pub async fn update(
        &self,
        id: &str,
        outcome: &Outcome<'_>,
        attempts: i64,
        next_try: i64,
        updated: i64,
    ) -> DataResult<()> {
        sqlx::query(&self.database.sql(
            "UPDATE deliveries SET state = ?, attempts = ?, next_try = ?, kept_until = 0, \
             reason = ?, host = ?, encrypted = ?, updated = ? WHERE id = ?",
        ))
        .bind(outcome.state.as_str())
        .bind(attempts)
        .bind(next_try)
        .bind(outcome.reason)
        .bind(outcome.host)
        .bind(outcome.encrypted as i64)
        .bind(updated)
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

    const SENDING: Outcome<'static> = Outcome {
        state: DeliveryState::Sending,
        reason: "",
        host: "",
        encrypted: false,
    };

    #[test]
    fn test_delivery_state() {
        for state in [
            DeliveryState::Sending,
            DeliveryState::Delivered,
            DeliveryState::Retrying,
            DeliveryState::Failed,
        ] {
            assert_eq!(DeliveryState::parse(state.as_str()), state);
        }
        assert_eq!(DeliveryState::parse("unknown"), DeliveryState::Sending);
    }

    #[test]
    fn test_domain_of() {
        assert_eq!(domain_of("Ana@NorthPier.example"), "northpier.example");
        assert_eq!(domain_of("nobody"), "nobody");
    }

    #[tokio::test]
    async fn test_create_and_of() {
        let (data, _, _temp_dir) = test_data().await;
        let deliveries = &data.deliveries;
        deliveries
            .create(
                "nora@example.com",
                "m1",
                "tomas@northpier.example",
                &SENDING,
                10,
            )
            .await
            .unwrap();
        let delivered = Outcome {
            state: DeliveryState::Delivered,
            reason: "",
            host: "Mailsis",
            encrypted: true,
        };
        deliveries
            .create("nora@example.com", "m1", "ravi@example.com", &delivered, 10)
            .await
            .unwrap();
        deliveries
            .create("nora@example.com", "m2", "a@b.c", &SENDING, 10)
            .await
            .unwrap();
        deliveries
            .create("ravi@example.com", "m1", "a@b.c", &SENDING, 10)
            .await
            .unwrap();

        let found = deliveries
            .of(
                "nora@example.com",
                &["m1".to_string(), "unknown".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        let m1 = &found["m1"];
        assert_eq!(m1.len(), 2);
        assert_eq!(m1[0].recipient, "ravi@example.com");
        assert_eq!(m1[0].state, DeliveryState::Delivered);
        assert_eq!(m1[0].host, "Mailsis");
        assert!(m1[0].encrypted);
        assert_eq!(m1[1].recipient, "tomas@northpier.example");
        assert_eq!(m1[1].attempts, 0);
        assert_eq!(m1[1].next_try, 10);
        assert_eq!(m1[1].created, 10);
    }

    #[tokio::test]
    async fn test_of_many() {
        let (data, _, _temp_dir) = test_data().await;
        let messages: Vec<String> = (0..CHUNK + 5).map(|index| format!("m{index}")).collect();
        for message in &messages {
            data.deliveries
                .create("nora@example.com", message, "a@b.c", &SENDING, 10)
                .await
                .unwrap();
        }

        let found = data
            .deliveries
            .of("nora@example.com", &messages)
            .await
            .unwrap();

        assert_eq!(found.len(), CHUNK + 5);
    }

    #[tokio::test]
    async fn test_due_and_update() {
        let (data, _, _temp_dir) = test_data().await;
        let deliveries = &data.deliveries;
        deliveries
            .create("nora@example.com", "m1", "late@b.c", &SENDING, 20)
            .await
            .unwrap();
        deliveries
            .create("nora@example.com", "m1", "first@b.c", &SENDING, 10)
            .await
            .unwrap();

        let due = deliveries.due(20, &[], 10).await.unwrap();
        assert_eq!(
            due.iter()
                .map(|record| record.recipient.as_str())
                .collect::<Vec<_>>(),
            vec!["first@b.c", "late@b.c"]
        );
        assert_eq!(deliveries.due(20, &[], 1).await.unwrap().len(), 1);
        assert!(deliveries.due(9, &[], 10).await.unwrap().is_empty());

        // A delivery that waits is due again once its time comes
        let retrying = Outcome {
            state: DeliveryState::Retrying,
            reason: "Busy",
            host: "mx.b.c",
            encrypted: true,
        };
        deliveries
            .update(&due[0].id, &retrying, 1, 100, 30)
            .await
            .unwrap();
        assert_eq!(deliveries.due(99, &[], 10).await.unwrap().len(), 1);
        let again = deliveries.due(100, &[], 10).await.unwrap();
        let first = again.iter().find(|record| record.id == due[0].id).unwrap();
        assert_eq!(first.state, DeliveryState::Retrying);
        assert_eq!(first.attempts, 1);
        assert_eq!(first.reason, "Busy");
        assert_eq!(first.host, "mx.b.c");
        assert!(first.encrypted);

        // One that ended is never due again
        let failed = Outcome {
            state: DeliveryState::Failed,
            reason: "No such user",
            host: "mx.b.c",
            encrypted: false,
        };
        deliveries
            .update(&due[1].id, &failed, 1, 0, 30)
            .await
            .unwrap();
        assert!(deliveries
            .due(i64::MAX, &[], 10)
            .await
            .unwrap()
            .iter()
            .all(|record| record.id != due[1].id));
    }

    #[tokio::test]
    async fn test_due_besides() {
        let (data, _, _temp_dir) = test_data().await;
        let deliveries = &data.deliveries;
        for recipient in ["a@Slow.example", "b@slow.example", "c@quick.example"] {
            deliveries
                .create("nora@example.com", "m1", recipient, &SENDING, 10)
                .await
                .unwrap();
        }

        // The domains left out leave their place to the others
        let due = deliveries
            .due(10, &["slow.example".to_string()], 1)
            .await
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].recipient, "c@quick.example");
    }

    #[tokio::test]
    async fn test_claim() {
        let (data, _, _temp_dir) = test_data().await;
        let deliveries = &data.deliveries;
        deliveries
            .create("nora@example.com", "m1", "a@b.c", &SENDING, 10)
            .await
            .unwrap();
        let due = deliveries.due(10, &[], 10).await.unwrap();

        // Only one try takes it, and not before its time, and keeps it for a while
        assert!(!deliveries.claim(&due[0].id, 9, 500).await.unwrap());
        assert!(deliveries.claim(&due[0].id, 10, 500).await.unwrap());
        assert!(!deliveries.claim(&due[0].id, 10, 500).await.unwrap());
        assert!(deliveries.due(499, &[], 10).await.unwrap().is_empty());
        let again = deliveries.due(500, &[], 10).await.unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].next_try, 10);

        // One that ended can't be taken
        let delivered = Outcome {
            state: DeliveryState::Delivered,
            reason: "",
            host: "mx.b.c",
            encrypted: true,
        };
        deliveries
            .update(&due[0].id, &delivered, 1, 600, 600)
            .await
            .unwrap();
        assert!(!deliveries.claim(&due[0].id, 600, 900).await.unwrap());
    }
}
