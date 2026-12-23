//! The data the web server keeps beside the mailbox, in its database.
//!
//! Each kind of record has a repository here, with the type it stores,
//! and this is the only place of the web server that speaks SQL: the
//! sessions and profiles of the users, their drafts and uploaded files,
//! the outbox of held emails, and the deliveries to other servers. The
//! emails themselves are read through the [`Mailbox`] of the utils crate.
//!
//! [`Mailbox`]: mailsis_utils::Mailbox

mod deliveries;
mod drafts;
mod outbox;
mod profiles;
mod sessions;
mod uploads;

use mailsis_utils::Database;

pub use self::{
    deliveries::{domain_of, Deliveries, DeliveryRecord, DeliveryState, Outcome},
    drafts::Drafts,
    outbox::{HeldEmail, Outbox},
    profiles::Profiles,
    sessions::{SessionRecord, Sessions},
    uploads::{Upload, Uploads},
};

/// What reading or writing the database gives.
pub type DataResult<T> = Result<T, sqlx::Error>;

/// The repositories of the web server, over one database.
#[derive(Debug, Clone)]
pub struct Data {
    pub sessions: Sessions,
    pub profiles: Profiles,
    pub drafts: Drafts,
    pub uploads: Uploads,
    pub outbox: Outbox,
    pub deliveries: Deliveries,
}

impl Data {
    pub fn new(database: Database) -> Self {
        Self {
            sessions: Sessions::new(database.clone()),
            profiles: Profiles::new(database.clone()),
            drafts: Drafts::new(database.clone()),
            uploads: Uploads::new(database.clone()),
            outbox: Outbox::new(database.clone()),
            deliveries: Deliveries::new(database),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use mailsis_utils::Database;
    use tempfile::TempDir;

    use super::Data;

    /// Repositories over a new database with every table, kept as long as
    /// the folder that holds it.
    pub async fn test_data() -> (Data, Database, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            temp_dir.path().join("test.db").display()
        );
        let database = Database::connect(&url).await.unwrap();
        database.migrate().await.unwrap();
        (Data::new(database.clone()), database, temp_dir)
    }
}
