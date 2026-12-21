//! The web application: its shared state, its routes and its errors.
//!
//! Every route under `/api` answers JSON, and everything else is served
//! from the folder of the built interface. Each response carries headers
//! that keep the page from being framed by other sites or from loading
//! anything that isn't its own.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    extract::DefaultBodyLimit,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use mailsis_utils::{DatabaseError, FileStorageEngine, Mailbox, MailboxError, MemoryAuthEngine};
use serde_json::json;
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};
use tracing::error;

use crate::{
    auth, auth::Throttle, compose, compose::UPLOAD_LIMIT, data::Data, delivery::Delivery, events,
    events::Events, mail, send, send::Sending,
};

/// Content security policy of the interface, which only loads its own files.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; img-src 'self' data: blob:; \
    frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
    frame-ancestors 'none'";

/// The state shared by every request.
pub struct AppState {
    pub mailbox: Mailbox<FileStorageEngine>,
    /// The records of the web server, beside the mailbox in its database.
    pub data: Data,
    pub auth: MemoryAuthEngine,
    pub throttle: Throttle,
    pub events: Events,
    pub sending: Sending,
    pub delivery: Delivery,

    /// The folder of the mailbox, where held emails and uploaded files wait too.
    pub root: PathBuf,

    /// Whether the server is reached over HTTPS, which marks the cookies as secure.
    pub secure: bool,
}

/// The state, as handlers receive it.
pub type SharedState = Arc<AppState>;

/// Errors answered by the API, as a status and a short code.
#[derive(Debug)]
pub enum ApiError {
    /// The request has no valid session.
    Unauthorized,
    /// The request is not allowed, such as one without its CSRF token.
    Forbidden,
    /// What was asked for doesn't exist, or isn't the user's.
    NotFound,
    /// The request is malformed, with a code for what is wrong.
    BadRequest(&'static str),
    /// Too many failed attempts, to be tried again later.
    TooManyRequests,
    /// Something failed on the server, logged and never shown.
    Internal(String),
}

impl ApiError {
    /// Returns the status and the code of this error.
    fn parts(&self) -> (StatusCode, &'static str) {
        match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            ApiError::BadRequest(code) => (StatusCode::BAD_REQUEST, code),
            ApiError::TooManyRequests => (StatusCode::TOO_MANY_REQUESTS, "throttled"),
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Internal(message) = &self {
            error!(error = %message, "Request failed");
        }
        let (status, code) = self.parts();
        (status, Json(json!({ "error": code }))).into_response()
    }
}

impl From<MailboxError> for ApiError {
    fn from(error: MailboxError) -> Self {
        match error {
            MailboxError::NotFound => ApiError::NotFound,
            error => ApiError::Internal(error.to_string()),
        }
    }
}

impl From<DatabaseError> for ApiError {
    fn from(error: DatabaseError) -> Self {
        ApiError::Internal(error.to_string())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        ApiError::Internal(error.to_string())
    }
}

/// Builds the application, with the API and the interface in `ui`.
pub fn app(state: SharedState, ui: &Path) -> Router {
    let interface = ServeDir::new(ui).fallback(ServeFile::new(ui.join("index.html")));
    Router::new()
        .route(
            "/api/session",
            get(auth::session)
                .post(auth::sign_in)
                .delete(auth::sign_out),
        )
        .route("/api/counts", get(mail::counts))
        .route(
            "/api/conversations",
            get(mail::conversations).patch(mail::update_conversations),
        )
        .route(
            "/api/conversations/delete",
            post(mail::delete_conversations),
        )
        .route("/api/conversations/{thread}", get(mail::conversation))
        .route("/api/people/{address}", get(mail::person))
        .route("/api/messages", patch(mail::update))
        .route("/api/messages/delete", post(mail::delete))
        .route("/api/messages/{id}/raw", get(mail::raw))
        .route("/api/messages/{id}/html", get(mail::html))
        .route("/api/messages/{id}/files/{index}", get(mail::file))
        .route("/api/events", get(events::events))
        .route(
            "/api/draft",
            get(compose::draft)
                .put(compose::save_draft)
                .delete(compose::drop_draft),
        )
        .route(
            "/api/uploads",
            post(compose::upload).layer(DefaultBodyLimit::max(UPLOAD_LIMIT + 1)),
        )
        .route("/api/uploads/{id}", delete(compose::drop_upload))
        .route("/api/send", post(send::send))
        .route("/api/send/{id}/undo", post(send::undo))
        .fallback_service(interface)
        .with_state(state)
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
}

#[cfg(test)]
pub mod tests {
    use std::{collections::HashMap, net::SocketAddr};

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{Method, Request},
    };
    use http_body_util::BodyExt;
    use mailsis_utils::{Database, EmailMessage, FileStorageHandler, MessageRouter, StorageEngine};
    use tempfile::TempDir;
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;
    use crate::delivery::opportunistic_tls;

    /// An application over a temporary mailbox, with two users.
    pub struct TestApp {
        pub state: SharedState,
        pub router: Router,
        pub temp_dir: TempDir,
    }

    impl TestApp {
        pub async fn new() -> Self {
            Self::with(|_| {}).await
        }

        /// Builds an application whose state is changed by `configure` first.
        pub async fn with(configure: impl FnOnce(&mut AppState)) -> Self {
            let temp_dir = TempDir::new().unwrap();
            let url = format!(
                "sqlite://{}?mode=rwc",
                temp_dir.path().join("test.db").display()
            );
            let database = Database::connect(&url).await.unwrap();
            database.migrate().await.unwrap();
            let storage = Arc::new(FileStorageEngine::without_metadata(
                temp_dir.path().join("mailbox"),
            ));
            let mut credentials = HashMap::new();
            credentials.insert("nora@example.com".to_string(), "secret".to_string());
            credentials.insert("ravi@example.com".to_string(), "other".to_string());
            let ui = temp_dir.path().join("ui");
            std::fs::create_dir_all(&ui).unwrap();
            std::fs::write(
                ui.join("index.html"),
                "<!DOCTYPE html><title>Mailsis</title>",
            )
            .unwrap();
            let root = temp_dir.path().join("mailbox");
            let mut state = AppState {
                data: Data::new(database.clone()),
                mailbox: Mailbox::new(database, storage, vec![]),
                auth: MemoryAuthEngine::from_map(credentials),
                throttle: Throttle::default(),
                events: Events::default(),
                sending: Sending {
                    router: MessageRouter::new(
                        vec![],
                        Arc::new(FileStorageHandler::new(root.clone(), false)),
                        vec![],
                    ),
                    hostname: "localhost".to_string(),
                    local_domains: vec!["example.com".to_string()],
                    hold: 0,
                    signer: None,
                    wake: Notify::new(),
                },
                delivery: Delivery {
                    hosts: HashMap::new(),
                    retries: vec![60, 300],
                    give_up: 3 * 24 * 60 * 60 * 1000,
                    hostname: "localhost".to_string(),
                    resolver: None,
                    tls: opportunistic_tls().unwrap(),
                },
                root,
                secure: false,
            };
            configure(&mut state);
            let state = Arc::new(state);
            let router = app(state.clone(), &ui);
            Self {
                state,
                router,
                temp_dir,
            }
        }

        /// Stores an email for `account`.
        pub async fn store(&self, account: &str, id: &str, raw: &str) {
            let message = EmailMessage::with_id(
                id.to_string(),
                "sender@example.com".to_string(),
                account.to_string(),
                String::new(),
                raw.to_string(),
            );
            self.state.mailbox.storage().store(&message).await.unwrap();
        }

        /// Sends a request, with a JSON body when there is one.
        pub async fn request(
            &self,
            method: Method,
            uri: &str,
            headers: &[(&str, &str)],
            body: Option<serde_json::Value>,
        ) -> (StatusCode, HashMap<String, String>, String) {
            let mut builder = Request::builder().method(method).uri(uri);
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let body = match body {
                Some(body) => {
                    builder = builder.header("Content-Type", "application/json");
                    Body::from(body.to_string())
                }
                None => Body::empty(),
            };
            let mut request = builder.body(body).unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 5000))));
            let response = self.router.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let headers = response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        value.to_str().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, headers, String::from_utf8_lossy(&bytes).to_string())
        }

        /// Sends a request with a body of bytes, as an upload is.
        pub async fn request_bytes(
            &self,
            method: Method,
            uri: &str,
            headers: &[(&str, &str)],
            body: Vec<u8>,
        ) -> (StatusCode, HashMap<String, String>, String) {
            let mut builder = Request::builder().method(method).uri(uri);
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let mut request = builder.body(Body::from(body)).unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 5000))));
            let response = self.router.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let headers = response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        value.to_str().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, headers, String::from_utf8_lossy(&bytes).to_string())
        }

        /// Signs in, returning the cookie and the CSRF token of the session.
        pub async fn sign_in(&self, address: &str, password: &str) -> (String, String) {
            let (status, headers, body) = self
                .request(
                    Method::POST,
                    "/api/session",
                    &[],
                    Some(json!({ "address": address, "password": password })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let cookie = headers["set-cookie"].split(';').next().unwrap().to_string();
            let session: serde_json::Value = serde_json::from_str(&body).unwrap();
            (cookie, session["csrf"].as_str().unwrap().to_string())
        }
    }

    #[test]
    fn test_api_error_parts() {
        assert_eq!(ApiError::Unauthorized.parts().0, StatusCode::UNAUTHORIZED);
        assert_eq!(ApiError::Forbidden.parts().0, StatusCode::FORBIDDEN);
        assert_eq!(ApiError::NotFound.parts().0, StatusCode::NOT_FOUND);
        assert_eq!(
            ApiError::BadRequest("address").parts(),
            (StatusCode::BAD_REQUEST, "address")
        );
        assert_eq!(
            ApiError::TooManyRequests.parts().0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            ApiError::Internal("disk".to_string()).parts(),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal")
        );
    }

    #[tokio::test]
    async fn test_api_error_into_response() {
        let response = ApiError::Internal("secret detail".to_string()).into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes, "{\"error\":\"internal\"}");
    }

    #[test]
    fn test_api_error_from() {
        assert!(matches!(
            ApiError::from(MailboxError::NotFound),
            ApiError::NotFound
        ));
        assert!(matches!(
            ApiError::from(MailboxError::Database(DatabaseError::Url("x".to_string()))),
            ApiError::Internal(_)
        ));
        assert!(matches!(
            ApiError::from(DatabaseError::Url("x".to_string())),
            ApiError::Internal(_)
        ));
        assert!(matches!(
            ApiError::from(sqlx::Error::RowNotFound),
            ApiError::Internal(_)
        ));
    }

    #[tokio::test]
    async fn test_app_interface() {
        let app = TestApp::new().await;
        let (status, headers, body) = app.request(Method::GET, "/", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<title>Mailsis</title>"));
        assert_eq!(headers["content-security-policy"], CONTENT_SECURITY_POLICY);
        assert_eq!(headers["x-frame-options"], "DENY");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["referrer-policy"], "no-referrer");

        // Any other path that isn't a file serves the interface too
        let (status, _, body) = app.request(Method::GET, "/inbox", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<title>Mailsis</title>"));
    }

    #[tokio::test]
    async fn test_app_api_requires_session() {
        let app = TestApp::new().await;
        for uri in [
            "/api/session",
            "/api/counts",
            "/api/conversations",
            "/api/conversations/x",
            "/api/messages/x/raw",
            "/api/messages/x/html",
            "/api/messages/x/files/0",
            "/api/events",
        ] {
            let (status, _, body) = app.request(Method::GET, uri, &[], None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(body, "{\"error\":\"unauthorized\"}");
        }
    }
}
