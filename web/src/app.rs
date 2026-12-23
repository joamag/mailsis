//! The web application: its shared state and its errors.
//!
//! The state is shared by every request, through the routes, the actions
//! they lead to, the services the actions use and the data underneath.
//! Errors are answered as a status and a short code, and those of the
//! server are logged and never shown.

use std::{net::IpAddr, path::PathBuf, sync::Arc};

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use mailsis_utils::{
    DatabaseError, FileStorageEngine, Mailbox, MailboxError, MemoryAuthEngine, Throttle,
};
use serde_json::json;
use tracing::error;

use crate::{
    data::Data,
    services::{delivery::Delivery, events::Events, send::Sending},
};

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

    /// The proxies in front of the server, whose forwarded headers are trusted.
    pub proxies: Vec<IpAddr>,
}

/// The state, as actions receive it.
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

#[cfg(test)]
pub mod tests {
    use std::{collections::HashMap, net::SocketAddr};

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{Method, Request},
        Router,
    };
    use http_body_util::BodyExt;
    use mailsis_utils::{Database, EmailMessage, FileStorageHandler, MessageRouter, StorageEngine};
    use tempfile::TempDir;
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;
    use crate::{routes::routes, services::delivery::opportunistic_tls};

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
                proxies: Vec::new(),
            };
            configure(&mut state);
            let state = Arc::new(state);
            let router = routes(state.clone(), &ui);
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
}
