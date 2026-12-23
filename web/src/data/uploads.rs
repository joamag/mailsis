//! The files uploaded to be attached, whose bytes wait in a folder of the
//! mailbox, and their names and types here.

use mailsis_utils::Database;
use serde::Serialize;
use sqlx::Row;

use super::DataResult;

/// A file that waits to be sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Upload {
    pub id: String,
    pub name: String,
    pub content_type: String,
    pub size: i64,
}

/// The files uploaded to be attached.
#[derive(Debug, Clone)]
pub struct Uploads {
    database: Database,
}

impl Uploads {
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Keeps a file uploaded by an account.
    pub async fn create(&self, account: &str, upload: &Upload, created: i64) -> DataResult<()> {
        sqlx::query(&self.database.sql(
            "INSERT INTO uploads (id, account, name, content_type, size, created) \
             VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(&upload.id)
        .bind(account)
        .bind(&upload.name)
        .bind(&upload.content_type)
        .bind(upload.size)
        .bind(created)
        .execute(self.database.pool())
        .await?;
        Ok(())
    }

    /// Returns a file uploaded by an account, and none of another's.
    pub async fn find(&self, account: &str, id: &str) -> DataResult<Option<Upload>> {
        let row =
            sqlx::query(&self.database.sql(
                "SELECT id, name, content_type, size FROM uploads WHERE id = ? AND account = ?",
            ))
            .bind(id)
            .bind(account)
            .fetch_optional(self.database.pool())
            .await?;
        row.map(|row| {
            Ok(Upload {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                content_type: row.try_get("content_type")?,
                size: row.try_get("size")?,
            })
        })
        .transpose()
    }

    /// Returns the sizes of the files that an account uploaded, waiting to
    /// be sent.
    pub async fn sizes(&self, account: &str) -> DataResult<Vec<i64>> {
        sqlx::query(
            &self
                .database
                .sql("SELECT size FROM uploads WHERE account = ?"),
        )
        .bind(account)
        .fetch_all(self.database.pool())
        .await?
        .iter()
        .map(|row| row.try_get("size"))
        .collect()
    }

    /// Removes the record of a file.
    pub async fn delete(&self, id: &str) -> DataResult<()> {
        sqlx::query(&self.database.sql("DELETE FROM uploads WHERE id = ?"))
            .bind(id)
            .execute(self.database.pool())
            .await?;
        Ok(())
    }

    /// Returns the files uploaded before `time`, in milliseconds since the epoch.
    pub async fn older_than(&self, time: i64) -> DataResult<Vec<String>> {
        sqlx::query(
            &self
                .database
                .sql("SELECT id FROM uploads WHERE created < ?"),
        )
        .bind(time)
        .fetch_all(self.database.pool())
        .await?
        .iter()
        .map(|row| row.try_get("id"))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::test_data;

    fn upload(id: &str) -> Upload {
        Upload {
            id: id.to_string(),
            name: "menu.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            size: 2048,
        }
    }

    #[tokio::test]
    async fn test_create_and_find() {
        let (data, _, _temp_dir) = test_data().await;
        data.uploads
            .create("nora@example.com", &upload("a"), 10)
            .await
            .unwrap();

        assert_eq!(
            data.uploads.find("nora@example.com", "a").await.unwrap(),
            Some(upload("a"))
        );
        assert_eq!(
            data.uploads.find("ravi@example.com", "a").await.unwrap(),
            None
        );
        assert_eq!(
            data.uploads.find("nora@example.com", "b").await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn test_sizes() {
        let (data, _, _temp_dir) = test_data().await;
        assert!(data
            .uploads
            .sizes("nora@example.com")
            .await
            .unwrap()
            .is_empty());
        data.uploads
            .create("nora@example.com", &upload("a"), 10)
            .await
            .unwrap();
        data.uploads
            .create("nora@example.com", &upload("b"), 10)
            .await
            .unwrap();
        data.uploads
            .create("ravi@example.com", &upload("c"), 10)
            .await
            .unwrap();

        assert_eq!(
            data.uploads.sizes("nora@example.com").await.unwrap(),
            vec![2048, 2048]
        );
    }

    #[tokio::test]
    async fn test_delete() {
        let (data, _, _temp_dir) = test_data().await;
        data.uploads
            .create("nora@example.com", &upload("a"), 10)
            .await
            .unwrap();

        data.uploads.delete("a").await.unwrap();

        assert_eq!(
            data.uploads.find("nora@example.com", "a").await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn test_older_than() {
        let (data, _, _temp_dir) = test_data().await;
        data.uploads
            .create("nora@example.com", &upload("old"), 10)
            .await
            .unwrap();
        data.uploads
            .create("ravi@example.com", &upload("new"), 20)
            .await
            .unwrap();

        assert_eq!(data.uploads.older_than(20).await.unwrap(), vec!["old"]);
        assert!(data.uploads.older_than(10).await.unwrap().is_empty());
    }
}
