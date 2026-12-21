//! The sessions of the users, each kept by the digest of its token.

use mailsis_utils::Database;
use sqlx::Row;

use super::DataResult;

/// A session, as kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// The SHA-256 of the token in the cookie, never the token itself.
    pub token: String,
    pub address: String,
    pub csrf: String,
    /// The SHA-256 of the token with the fingerprint of the credentials of
    /// the user, which no longer matches once they change.
    pub credential: String,
    /// When it began, in milliseconds since the epoch.
    pub created: i64,
    /// When it ends, in milliseconds since the epoch.
    pub expires: i64,
}

/// The sessions of the users.
#[derive(Debug, Clone)]
pub struct Sessions {
    database: Database,
}

impl Sessions {
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Keeps a new session.
    pub async fn create(&self, session: &SessionRecord) -> DataResult<()> {
        sqlx::query(&self.database.sql(
            "INSERT INTO sessions (token, address, csrf, credential, created, expires) \
             VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(&session.token)
        .bind(&session.address)
        .bind(&session.csrf)
        .bind(&session.credential)
        .bind(session.created)
        .bind(session.expires)
        .execute(self.database.pool())
        .await?;
        Ok(())
    }

    /// Returns the session of the digest of a token, when there is one.
    pub async fn find(&self, token: &str) -> DataResult<Option<SessionRecord>> {
        let row = sqlx::query(&self.database.sql(
            "SELECT token, address, csrf, credential, created, expires FROM sessions \
                 WHERE token = ?",
        ))
        .bind(token)
        .fetch_optional(self.database.pool())
        .await?;
        row.map(|row| {
            Ok(SessionRecord {
                token: row.try_get("token")?,
                address: row.try_get("address")?,
                csrf: row.try_get("csrf")?,
                credential: row.try_get("credential")?,
                created: row.try_get("created")?,
                expires: row.try_get("expires")?,
            })
        })
        .transpose()
    }

    /// Removes the session of the digest of a token.
    pub async fn delete(&self, token: &str) -> DataResult<()> {
        sqlx::query(&self.database.sql("DELETE FROM sessions WHERE token = ?"))
            .bind(token)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    /// Removes the sessions that ended at `now` or before, and returns how many.
    pub async fn delete_expired(&self, now: i64) -> DataResult<u64> {
        Ok(
            sqlx::query(&self.database.sql("DELETE FROM sessions WHERE expires <= ?"))
                .bind(now)
                .execute(self.database.pool())
                .await?
                .rows_affected(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::test_data;

    fn session(token: &str, expires: i64) -> SessionRecord {
        SessionRecord {
            token: token.to_string(),
            address: "nora@example.com".to_string(),
            csrf: format!("csrf-{token}"),
            credential: format!("credential-{token}"),
            created: 10,
            expires,
        }
    }

    #[tokio::test]
    async fn test_create_and_find() {
        let (data, _, _temp_dir) = test_data().await;
        data.sessions.create(&session("a", 100)).await.unwrap();

        assert_eq!(
            data.sessions.find("a").await.unwrap(),
            Some(session("a", 100))
        );
        assert_eq!(data.sessions.find("b").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_create_twice() {
        let (data, _, _temp_dir) = test_data().await;
        data.sessions.create(&session("a", 100)).await.unwrap();

        assert!(data.sessions.create(&session("a", 200)).await.is_err());
    }

    #[tokio::test]
    async fn test_delete() {
        let (data, _, _temp_dir) = test_data().await;
        data.sessions.create(&session("a", 100)).await.unwrap();
        data.sessions.create(&session("b", 100)).await.unwrap();

        data.sessions.delete("a").await.unwrap();
        data.sessions.delete("unknown").await.unwrap();

        assert_eq!(data.sessions.find("a").await.unwrap(), None);
        assert!(data.sessions.find("b").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_delete_expired() {
        let (data, _, _temp_dir) = test_data().await;
        data.sessions.create(&session("ended", 100)).await.unwrap();
        data.sessions.create(&session("ending", 200)).await.unwrap();
        data.sessions.create(&session("going", 201)).await.unwrap();

        assert_eq!(data.sessions.delete_expired(200).await.unwrap(), 2);
        assert!(data.sessions.find("going").await.unwrap().is_some());
        assert_eq!(data.sessions.delete_expired(200).await.unwrap(), 0);
    }
}
