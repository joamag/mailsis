//! The draft and the files attached to it, kept on the server.
//!
//! There is one draft at a time, saved as it is typed, so that it survives
//! closing the browser and follows the user to another device. Files are
//! uploaded as they are attached, as the body of a request each.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap},
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    actions::session::Session,
    app::{ApiError, SharedState},
    data::Upload,
    services::uploads::{self, remove_upload},
};

/// Most bytes of a draft, as JSON.
const DRAFT_LENGTH: usize = 1024 * 1024;

/// Returns the draft of the user, or `null` when there is none.
pub async fn draft(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Json<Value>, ApiError> {
    let draft = match state.data.drafts.find(&session.address).await? {
        Some(data) => serde_json::from_str(&data).unwrap_or(Value::Null),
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
    state
        .data
        .drafts
        .save(&session.address, &data, Utc::now().timestamp_millis())
        .await?;
    Ok(Json(json!({})))
}

/// Lets go of the draft of the user, once sent or discarded.
pub async fn drop_draft(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Json<Value>, ApiError> {
    state.data.drafts.delete(&session.address).await?;
    Ok(Json(json!({})))
}

/// The name of an uploaded file.
#[derive(Debug, Deserialize)]
pub struct UploadParams {
    pub name: String,
}

/// Uploads a file to attach to the draft, as the body of the request.
pub async fn upload(
    State(state): State<SharedState>,
    session: Session,
    Query(params): Query<UploadParams>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Upload>, ApiError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    let upload =
        uploads::store(&state, &session.address, &params.name, content_type, &body).await?;
    Ok(Json(upload))
}

/// Lets go of a file that was attached and then taken off the draft.
pub async fn drop_upload(
    State(state): State<SharedState>,
    session: Session,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let upload = state
        .data
        .uploads
        .find(&session.address, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    remove_upload(&state, &upload.id).await?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::json;

    use super::*;
    use crate::{
        actions::session::CSRF_HEADER,
        app::tests::TestApp,
        services::uploads::{read_upload, UPLOAD_LIMIT},
    };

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
        assert!(app
            .state
            .data
            .uploads
            .find("nora@example.com", id)
            .await
            .unwrap()
            .is_some());
        assert!(app
            .state
            .data
            .uploads
            .find("ravi@example.com", id)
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
        assert!(app
            .state
            .data
            .uploads
            .find("nora@example.com", id)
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
}
