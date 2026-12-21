//! The profiles of the users, which hold the names they are shown by.

use mailsis_utils::Database;
use sqlx::Row;

use super::DataResult;

/// The profiles of the users.
#[derive(Debug, Clone)]
pub struct Profiles {
    database: Database,
}

impl Profiles {
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Returns the name of a user, when they have a profile.
    pub async fn name(&self, address: &str) -> DataResult<Option<String>> {
        let row = sqlx::query(
            &self
                .database
                .sql("SELECT name FROM profiles WHERE address = ?"),
        )
        .bind(address)
        .fetch_optional(self.database.pool())
        .await?;
        row.map(|row| row.try_get("name")).transpose()
    }

    /// Creates the profile of a user, which fails when they have one.
    pub async fn create(&self, address: &str, name: &str, created: i64) -> DataResult<()> {
        sqlx::query(
            &self
                .database
                .sql("INSERT INTO profiles (address, name, created) VALUES (?, ?, ?)"),
        )
        .bind(address)
        .bind(name)
        .bind(created)
        .execute(self.database.pool())
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::data::tests::test_data;

    #[tokio::test]
    async fn test_name() {
        let (data, _, _temp_dir) = test_data().await;
        assert_eq!(data.profiles.name("nora@example.com").await.unwrap(), None);

        data.profiles
            .create("nora@example.com", "Nora Vale", 10)
            .await
            .unwrap();

        assert_eq!(
            data.profiles.name("nora@example.com").await.unwrap(),
            Some("Nora Vale".to_string())
        );
    }

    #[tokio::test]
    async fn test_create_twice() {
        let (data, _, _temp_dir) = test_data().await;
        data.profiles
            .create("nora@example.com", "Nora Vale", 10)
            .await
            .unwrap();

        assert!(data
            .profiles
            .create("nora@example.com", "N. Vale", 20)
            .await
            .is_err());
        assert_eq!(
            data.profiles.name("nora@example.com").await.unwrap(),
            Some("Nora Vale".to_string())
        );
    }
}
