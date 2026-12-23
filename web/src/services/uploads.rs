//! The files attached to the draft, kept on the server until they are sent.
//!
//! Files are uploaded as they are attached, and kept apart from the mailbox,
//! in a folder of their own, until the email that carries them is sent, or
//! for a day at most. Their names and types are cleaned, so that they can't
//! break out of the headers of the email.

use std::path::{Path, PathBuf};

use chrono::Utc;
use uuid::Uuid;

use crate::{
    app::{ApiError, SharedState},
    data::Upload,
};

/// Most bytes of a file attached to an email.
pub const UPLOAD_LIMIT: usize = 25 * 1024 * 1024;

/// Most files an account keeps waiting to be sent.
pub const ACCOUNT_UPLOADS: usize = 50;

/// Most bytes of the files an account keeps waiting to be sent.
const ACCOUNT_BYTES: i64 = 100 * 1024 * 1024;

/// How long a file is kept when no email carries it, in milliseconds.
const UPLOAD_AGE: i64 = 24 * 60 * 60 * 1000;

/// Folder of the mailbox where uploaded files wait, which no user folder
/// can be named, as their names never start with a dot.
const UPLOADS: &str = ".uploads";

/// Returns where an uploaded file is kept.
fn upload_path(root: &Path, id: &str) -> PathBuf {
    root.join(UPLOADS).join(id)
}

/// Keeps a name to its last part, with no character that could break out
/// of a header, and at most 255 characters.
pub fn clean_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = last
        .chars()
        .filter(|char| !char.is_control())
        .take(255)
        .collect();
    let clean = clean.trim();
    if clean.is_empty() || clean == "." || clean == ".." {
        "file".to_string()
    } else {
        clean.to_string()
    }
}

/// Keeps a content type to its type and subtype, made of the characters a
/// token can have, or takes it for bytes of no known type.
pub fn clean_type(content_type: Option<&str>) -> String {
    let value = content_type
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let valid = value.split_once('/').is_some_and(|(main, sub)| {
        let token = |part: &str| {
            !part.is_empty()
                && part.len() <= 64
                && part
                    .chars()
                    .all(|char| char.is_ascii_alphanumeric() || "!#$&-^_.+".contains(char))
        };
        token(main) && token(sub)
    });
    if valid {
        value
    } else {
        "application/octet-stream".to_string()
    }
}

/// Keeps a file uploaded by `account`, with its name and type cleaned,
/// after letting go of the files that waited too long.
pub async fn store(
    state: &SharedState,
    account: &str,
    name: &str,
    content_type: Option<&str>,
    bytes: &[u8],
) -> Result<Upload, ApiError> {
    if bytes.len() > UPLOAD_LIMIT {
        return Err(ApiError::BadRequest("size"));
    }
    forget_old_uploads(state).await?;
    let sizes = state.data.uploads.sizes(account).await?;
    if sizes.len() >= ACCOUNT_UPLOADS
        || sizes.iter().sum::<i64>() + bytes.len() as i64 > ACCOUNT_BYTES
    {
        return Err(ApiError::BadRequest("uploads"));
    }
    let upload = Upload {
        id: Uuid::new_v4().to_string(),
        name: clean_name(name),
        content_type: clean_type(content_type),
        size: bytes.len() as i64,
    };
    let path = upload_path(&state.root, &upload.id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|error| ApiError::Internal(error.to_string()))?;
    }
    tokio::fs::write(&path, bytes)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    state
        .data
        .uploads
        .create(account, &upload, Utc::now().timestamp_millis())
        .await?;
    Ok(upload)
}

/// Reads the bytes of an uploaded file.
pub async fn read_upload(state: &SharedState, id: &str) -> Result<Vec<u8>, ApiError> {
    tokio::fs::read(upload_path(&state.root, id))
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))
}

/// Removes an uploaded file and its record.
pub async fn remove_upload(state: &SharedState, id: &str) -> Result<(), ApiError> {
    state.data.uploads.delete(id).await?;
    match tokio::fs::remove_file(upload_path(&state.root, id)).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ApiError::Internal(error.to_string())),
    }
}

/// Removes the files that waited longer than a day without being sent.
async fn forget_old_uploads(state: &SharedState) -> Result<(), ApiError> {
    let old = state
        .data
        .uploads
        .older_than(Utc::now().timestamp_millis() - UPLOAD_AGE)
        .await?;
    for id in old {
        remove_upload(state, &id).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::TestApp;

    #[test]
    fn test_clean_name() {
        assert_eq!(clean_name("contract.pdf"), "contract.pdf");
        assert_eq!(clean_name("../../etc/passwd"), "passwd");
        assert_eq!(clean_name("C:\\Users\\nora\\photo.jpg"), "photo.jpg");
        assert_eq!(clean_name("a\r\nBcc: x.txt"), "aBcc: x.txt");
        assert_eq!(clean_name(".."), "file");
        assert_eq!(clean_name("   "), "file");
        assert_eq!(clean_name(&"a".repeat(400)).len(), 255);
    }

    #[test]
    fn test_clean_type() {
        assert_eq!(clean_type(Some("image/PNG")), "image/png");
        assert_eq!(clean_type(Some("text/plain; charset=utf-8")), "text/plain");
        assert_eq!(
            clean_type(Some("text/html\r\nX: y")),
            "application/octet-stream"
        );
        assert_eq!(clean_type(Some("nonsense")), "application/octet-stream");
        assert_eq!(clean_type(None), "application/octet-stream");
    }

    #[tokio::test]
    async fn test_store() {
        let app = TestApp::new().await;
        let upload = store(
            &app.state,
            "nora@example.com",
            "../menu.pdf",
            Some("application/pdf"),
            b"%PDF-1.4",
        )
        .await
        .unwrap();
        assert_eq!(upload.name, "menu.pdf");
        assert_eq!(upload.content_type, "application/pdf");
        assert_eq!(upload.size, 8);
        assert_eq!(
            read_upload(&app.state, &upload.id).await.unwrap(),
            b"%PDF-1.4"
        );
        assert_eq!(
            app.state
                .data
                .uploads
                .find("nora@example.com", &upload.id)
                .await
                .unwrap(),
            Some(upload)
        );
    }

    #[tokio::test]
    async fn test_store_too_large() {
        let app = TestApp::new().await;
        assert!(matches!(
            store(
                &app.state,
                "nora@example.com",
                "big.bin",
                None,
                &vec![0; UPLOAD_LIMIT + 1]
            )
            .await,
            Err(ApiError::BadRequest("size"))
        ));
    }

    #[tokio::test]
    async fn test_store_too_many() {
        let app = TestApp::new().await;
        let record = |id: usize, size: i64| Upload {
            id: format!("u{id}"),
            name: "a.txt".to_string(),
            content_type: "text/plain".to_string(),
            size,
        };
        let now = Utc::now().timestamp_millis();
        for id in 0..ACCOUNT_UPLOADS - 1 {
            app.state
                .data
                .uploads
                .create("nora@example.com", &record(id, 1), now)
                .await
                .unwrap();
        }

        // An account keeps a bounded number of files waiting
        store(&app.state, "nora@example.com", "a.txt", None, b"a")
            .await
            .unwrap();
        assert!(matches!(
            store(&app.state, "nora@example.com", "b.txt", None, b"b").await,
            Err(ApiError::BadRequest("uploads"))
        ));

        // And of bounded size, whatever their number
        app.state
            .data
            .uploads
            .create("ravi@example.com", &record(99, ACCOUNT_BYTES), now)
            .await
            .unwrap();
        assert!(matches!(
            store(&app.state, "ravi@example.com", "c.txt", None, b"c").await,
            Err(ApiError::BadRequest("uploads"))
        ));
    }

    #[tokio::test]
    async fn test_remove_upload() {
        let app = TestApp::new().await;
        let upload = store(&app.state, "nora@example.com", "a.txt", None, b"a")
            .await
            .unwrap();

        remove_upload(&app.state, &upload.id).await.unwrap();

        assert!(read_upload(&app.state, &upload.id).await.is_err());
        assert!(app
            .state
            .data
            .uploads
            .find("nora@example.com", &upload.id)
            .await
            .unwrap()
            .is_none());

        // A file already gone is removed all the same
        remove_upload(&app.state, &upload.id).await.unwrap();
    }

    #[tokio::test]
    async fn test_forget_old_uploads() {
        let app = TestApp::new().await;
        let old = store(&app.state, "nora@example.com", "old.txt", None, b"old")
            .await
            .unwrap();
        sqlx::query("UPDATE uploads SET created = 0")
            .execute(app.state.mailbox.database().pool())
            .await
            .unwrap();

        // Another upload sweeps the files that waited too long
        let new = store(&app.state, "nora@example.com", "new.txt", None, b"new")
            .await
            .unwrap();

        assert!(app
            .state
            .data
            .uploads
            .find("nora@example.com", &old.id)
            .await
            .unwrap()
            .is_none());
        assert!(read_upload(&app.state, &old.id).await.is_err());
        assert!(read_upload(&app.state, &new.id).await.is_ok());
    }
}
