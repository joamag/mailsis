//! The draft and the files attached to it, kept on the server.
//!
//! There is one draft at a time, saved as it is typed, so that it survives
//! closing the browser and follows the user to another device. Files are
//! uploaded as they are attached, and kept apart from the mailbox until the
//! email that carries them is sent, or for a day at most.

use std::path::{Path, PathBuf};

use axum::{
    body::Bytes,
    extract::{Path as UrlPath, Query, State},
    http::{header, HeaderMap},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    app::{ApiError, SharedState},
    auth::Session,
};

/// Most bytes of a draft, as JSON.
const DRAFT_LENGTH: usize = 1024 * 1024;

/// Most bytes of a file attached to an email.
pub const UPLOAD_LIMIT: usize = 25 * 1024 * 1024;

/// How long a file is kept when no email carries it, in milliseconds.
const UPLOAD_AGE: i64 = 24 * 60 * 60 * 1000;

/// Folder of the mailbox where uploaded files wait, which no user folder
/// can be named, as their names never start with a dot.
const UPLOADS: &str = ".uploads";

/// Returns the draft of the user, or `null` when there is none.
pub async fn draft(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Json<Value>, ApiError> {
    let database = state.mailbox.database();
    let row = sqlx::query(&database.sql("SELECT data FROM drafts WHERE account = ?"))
        .bind(&session.address)
        .fetch_optional(database.pool())
        .await?;
    let draft = match row {
        Some(row) => serde_json::from_str(&row.try_get::<String, _>(0)?).unwrap_or(Value::Null),
        None => Value::Null,
    };
    Ok(Json(json!({ "draft": draft })))
}

/// Keeps the draft of the user, in place of the one before.
pub async fn save_draft(
    State(state): State<SharedState>,
    session: Session,
    Json(draft): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let data = draft.to_string();
    if data.len() > DRAFT_LENGTH || !draft.is_object() {
        return Err(ApiError::BadRequest("draft"));
    }
    let database = state.mailbox.database();
    let mut transaction = database.pool().begin().await?;
    sqlx::query(&database.sql("DELETE FROM drafts WHERE account = ?"))
        .bind(&session.address)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(&database.sql("INSERT INTO drafts (account, data, updated) VALUES (?, ?, ?)"))
        .bind(&session.address)
        .bind(data)
        .bind(Utc::now().timestamp_millis())
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(Json(json!({})))
}

/// Lets go of the draft of the user, once sent or discarded.
pub async fn drop_draft(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Json<Value>, ApiError> {
    let database = state.mailbox.database();
    sqlx::query(&database.sql("DELETE FROM drafts WHERE account = ?"))
        .bind(&session.address)
        .execute(database.pool())
        .await?;
    Ok(Json(json!({})))
}

/// A file that waits to be sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Upload {
    pub id: String,
    pub name: String,
    pub content_type: String,
    pub size: i64,
}

/// The name of an uploaded file.
#[derive(Debug, Deserialize)]
pub struct UploadParams {
    pub name: String,
}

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

/// Uploads a file to attach to the draft, as the body of the request.
pub async fn upload(
    State(state): State<SharedState>,
    session: Session,
    Query(params): Query<UploadParams>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Upload>, ApiError> {
    if body.len() > UPLOAD_LIMIT {
        return Err(ApiError::BadRequest("size"));
    }
    forget_old_uploads(&state).await?;
    let upload = Upload {
        id: Uuid::new_v4().to_string(),
        name: clean_name(&params.name),
        content_type: clean_type(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
        ),
        size: body.len() as i64,
    };
    let path = upload_path(&state.root, &upload.id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|error| ApiError::Internal(error.to_string()))?;
    }
    tokio::fs::write(&path, &body)
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    let database = state.mailbox.database();
    sqlx::query(&database.sql(
        "INSERT INTO uploads (id, account, name, content_type, size, created) \
         VALUES (?, ?, ?, ?, ?, ?)",
    ))
    .bind(&upload.id)
    .bind(&session.address)
    .bind(&upload.name)
    .bind(&upload.content_type)
    .bind(upload.size)
    .bind(Utc::now().timestamp_millis())
    .execute(database.pool())
    .await?;
    Ok(Json(upload))
}

/// Lets go of a file that was attached and then taken off the draft.
pub async fn drop_upload(
    State(state): State<SharedState>,
    session: Session,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<Value>, ApiError> {
    let upload = find_upload(&state, &session.address, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    remove_upload(&state, &upload.id).await?;
    Ok(Json(json!({})))
}

/// Returns a file the user uploaded, by its identifier, and none of anyone else's.
pub async fn find_upload(
    state: &SharedState,
    account: &str,
    id: &str,
) -> Result<Option<Upload>, ApiError> {
    let database = state.mailbox.database();
    let row = sqlx::query(
        &database
            .sql("SELECT id, name, content_type, size FROM uploads WHERE id = ? AND account = ?"),
    )
    .bind(id)
    .bind(account)
    .fetch_optional(database.pool())
    .await?;
    Ok(match row {
        Some(row) => Some(Upload {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            content_type: row.try_get("content_type")?,
            size: row.try_get("size")?,
        }),
        None => None,
    })
}

/// Reads the bytes of an uploaded file.
pub async fn read_upload(state: &SharedState, id: &str) -> Result<Vec<u8>, ApiError> {
    tokio::fs::read(upload_path(&state.root, id))
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))
}

/// Removes an uploaded file and its record.
pub async fn remove_upload(state: &SharedState, id: &str) -> Result<(), ApiError> {
    let database = state.mailbox.database();
    sqlx::query(&database.sql("DELETE FROM uploads WHERE id = ?"))
        .bind(id)
        .execute(database.pool())
        .await?;
    match tokio::fs::remove_file(upload_path(&state.root, id)).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ApiError::Internal(error.to_string())),
    }
}

/// Removes the files that waited longer than a day without being sent.
async fn forget_old_uploads(state: &SharedState) -> Result<(), ApiError> {
    let database = state.mailbox.database();
    let rows = sqlx::query(&database.sql("SELECT id FROM uploads WHERE created < ?"))
        .bind(Utc::now().timestamp_millis() - UPLOAD_AGE)
        .fetch_all(database.pool())
        .await?;
    for row in rows {
        remove_upload(state, &row.try_get::<String, _>(0)?).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::json;

    use super::*;
    use crate::{app::tests::TestApp, auth::CSRF_HEADER};

    #[tokio::test]
    async fn test_draft() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];

        let (status, _, body) = app.request(Method::GET, "/api/draft", &headers, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "{\"draft\":null}");

        let draft = json!({ "to": "tomas@northpier.example", "body": "Hi" });
        let (status, _, _) = app
            .request(Method::PUT, "/api/draft", &headers, Some(draft.clone()))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, _, body) = app.request(Method::GET, "/api/draft", &headers, None).await;
        assert_eq!(body, json!({ "draft": draft }).to_string());

        // Saving again replaces it, and it is the user's own
        app.request(
            Method::PUT,
            "/api/draft",
            &headers,
            Some(json!({ "body": "Hello" })),
        )
        .await;
        let (other, other_csrf) = app.sign_in("ravi@example.com", "other").await;
        let (_, _, body) = app
            .request(
                Method::GET,
                "/api/draft",
                &[
                    ("Cookie", other.as_str()),
                    (CSRF_HEADER, other_csrf.as_str()),
                ],
                None,
            )
            .await;
        assert_eq!(body, "{\"draft\":null}");

        let (status, _, _) = app
            .request(Method::DELETE, "/api/draft", &headers, None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, _, body) = app.request(Method::GET, "/api/draft", &headers, None).await;
        assert_eq!(body, "{\"draft\":null}");
    }

    #[tokio::test]
    async fn test_save_draft_invalid() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];
        for draft in [json!([1, 2]), json!({ "body": "x".repeat(DRAFT_LENGTH) })] {
            let (status, _, body) = app
                .request(Method::PUT, "/api/draft", &headers, Some(draft))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, "{\"error\":\"draft\"}");
        }
    }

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
    async fn test_upload() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;
        let (status, _, body) = app
            .request_bytes(
                Method::POST,
                "/api/uploads?name=..%2Fmenu.pdf",
                &[
                    ("Cookie", cookie.as_str()),
                    (CSRF_HEADER, csrf.as_str()),
                    ("Content-Type", "application/pdf"),
                ],
                b"%PDF-1.4".to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let upload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(upload["name"], "menu.pdf");
        assert_eq!(upload["content_type"], "application/pdf");
        assert_eq!(upload["size"], 8);
        let id = upload["id"].as_str().unwrap();
        assert_eq!(read_upload(&app.state, id).await.unwrap(), b"%PDF-1.4");

        // It is found by its owner only
        assert!(find_upload(&app.state, "nora@example.com", id)
            .await
            .unwrap()
            .is_some());
        assert!(find_upload(&app.state, "ravi@example.com", id)
            .await
            .unwrap()
            .is_none());
        let (other, other_csrf) = app.sign_in("ravi@example.com", "other").await;
        let (status, _, _) = app
            .request(
                Method::DELETE,
                &format!("/api/uploads/{id}"),
                &[
                    ("Cookie", other.as_str()),
                    (CSRF_HEADER, other_csrf.as_str()),
                ],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _, _) = app
            .request(
                Method::DELETE,
                &format!("/api/uploads/{id}"),
                &[("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(find_upload(&app.state, "nora@example.com", id)
            .await
            .unwrap()
            .is_none());
        assert!(read_upload(&app.state, id).await.is_err());
    }

    #[tokio::test]
    async fn test_upload_too_large() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;
        let (status, _, _) = app
            .request_bytes(
                Method::POST,
                "/api/uploads?name=big.bin",
                &[("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())],
                vec![0; UPLOAD_LIMIT + 1],
            )
            .await;
        assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_forget_old_uploads() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];
        let (_, _, body) = app
            .request_bytes(
                Method::POST,
                "/api/uploads?name=old.txt",
                &headers,
                b"old".to_vec(),
            )
            .await;
        let old: Value = serde_json::from_str(&body).unwrap();
        sqlx::query("UPDATE uploads SET created = 0")
            .execute(app.state.mailbox.database().pool())
            .await
            .unwrap();

        // Another upload sweeps the files that waited too long
        app.request_bytes(
            Method::POST,
            "/api/uploads?name=new.txt",
            &headers,
            b"new".to_vec(),
        )
        .await;
        let id = old["id"].as_str().unwrap();
        assert!(find_upload(&app.state, "nora@example.com", id)
            .await
            .unwrap()
            .is_none());
    }
}
