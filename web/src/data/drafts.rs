//! The drafts of the users, one each, kept as the JSON the interface sent.

use mailsis_utils::{text_column, Database};

use super::DataResult;

/// The drafts of the users.
#[derive(Debug, Clone)]
pub struct Drafts {
    database: Database,
}

impl Drafts {
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Returns the draft of an account, as it was kept.
    pub async fn find(&self, account: &str) -> DataResult<Option<String>> {
        let row = sqlx::query(
            &self
                .database
                .sql("SELECT data FROM drafts WHERE account = ?"),
        )
        .bind(account)
        .fetch_optional(self.database.pool())
        .await?;
        row.map(|row| text_column(&row, "data")).transpose()
    }

    /// Keeps the draft of an account, in place of the one before.
    pub async fn save(&self, account: &str, data: &str, updated: i64) -> DataResult<()> {
        let sql = self.database.upsert(
            "drafts",
            &["account", "data", "updated"],
            &["account"],
            true,
        );
        sqlx::query(&sql)
            .bind(account)
            .bind(data)
            .bind(updated)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    /// Removes the draft of an account.
    pub async fn delete(&self, account: &str) -> DataResult<()> {
        sqlx::query(&self.database.sql("DELETE FROM drafts WHERE account = ?"))
            .bind(account)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::data::tests::test_data;

    #[tokio::test]
    async fn test_save_and_find() {
        let (data, _, _temp_dir) = test_data().await;
        assert_eq!(data.drafts.find("nora@example.com").await.unwrap(), None);

        data.drafts
            .save("nora@example.com", r#"{"body":"Fish"}"#, 10)
            .await
            .unwrap();
        data.drafts
            .save("nora@example.com", r#"{"body":"Cake"}"#, 20)
            .await
            .unwrap();
        data.drafts
            .save("ravi@example.com", r#"{"body":"Wine"}"#, 30)
            .await
            .unwrap();

        assert_eq!(
            data.drafts.find("nora@example.com").await.unwrap(),
            Some(r#"{"body":"Cake"}"#.to_string())
        );

        // Two tabs saving at once leave one draft, the last one written
        let (first, second) = tokio::join!(
            data.drafts
                .save("nora@example.com", r#"{"body":"Tea"}"#, 40),
            data.drafts
                .save("nora@example.com", r#"{"body":"Tea"}"#, 40)
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(
            data.drafts.find("nora@example.com").await.unwrap(),
            Some(r#"{"body":"Tea"}"#.to_string())
        );
    }

    #[tokio::test]
    async fn test_delete() {
        let (data, _, _temp_dir) = test_data().await;
        data.drafts
            .save("nora@example.com", "{}", 10)
            .await
            .unwrap();
        data.drafts
            .save("ravi@example.com", "{}", 10)
            .await
            .unwrap();

        data.drafts.delete("nora@example.com").await.unwrap();

        assert_eq!(data.drafts.find("nora@example.com").await.unwrap(), None);
        assert!(data
            .drafts
            .find("ravi@example.com")
            .await
            .unwrap()
            .is_some());
    }
}
