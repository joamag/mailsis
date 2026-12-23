//! The routes of the web application, each leading to its action.
//!
//! Every route under `/api` answers JSON, and everything else is served
//! from the folder of the built interface. Each response carries headers
//! that keep the page from being framed by other sites or from loading
//! anything that isn't its own.

use std::path::Path;

use axum::{
    extract::DefaultBodyLimit,
    http::{header, HeaderValue},
    routing::{any, delete, get, patch, post},
    Router,
};
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};

use crate::{
    actions::{compose, events, mail, send, session},
    app::{ApiError, SharedState},
    services::uploads::UPLOAD_LIMIT,
};

/// Content security policy of the interface, which only loads its own files.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; img-src 'self' data: blob:; \
    frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
    frame-ancestors 'none'";

/// Builds the routes of the application, with the API and the interface
/// in `ui`.
pub fn routes(state: SharedState, ui: &Path) -> Router {
    let interface = ServeDir::new(ui).fallback(ServeFile::new(ui.join("index.html")));
    Router::new()
        .route(
            "/api/session",
            get(session::session)
                .post(session::sign_in)
                .delete(session::sign_out),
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
        .route("/api/{*path}", any(|| async { ApiError::NotFound }))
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
mod tests {
    use axum::http::{Method, StatusCode};

    use super::*;
    use crate::app::tests::TestApp;

    #[tokio::test]
    async fn test_routes_interface() {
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

        // But not a path of the API, which answers that it doesn't know it
        for method in [Method::GET, Method::POST] {
            let (status, _, body) = app.request(method, "/api/unknown/path", &[], None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body, "{\"error\":\"not_found\"}");
        }
    }

    #[tokio::test]
    async fn test_routes_api_requires_session() {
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
