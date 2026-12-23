//! New email, pushed to the browser as it arrives, as server-sent events.

use std::convert::Infallible;

use axum::{
    extract::State,
    response::sse::{Event, KeepAlive, Sse},
};
use tokio_stream::{wrappers::BroadcastStream, Stream, StreamExt};
use tracing::warn;

use crate::{actions::session::Session, app::SharedState};

/// Streams the events of the mailbox of the signed-in user.
pub async fn events(
    State(state): State<SharedState>,
    session: Session,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let receiver = state.events.subscribe(&session.address);

    // Sync once subscribed, so that what arrived while no interface was open,
    // or while the stream was reconnecting, reaches this one
    if let Err(error) = state.events.sync(&state, &session.address).await {
        warn!(account = %session.address, error = ?error, "Failed to sync mailbox");
    }
    let stream = BroadcastStream::new(receiver).filter_map(|event| {
        let event = event.ok()?;
        Event::default().event("mail").json_data(event).ok().map(Ok)
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::http::StatusCode;
    use tokio::time::timeout;

    use super::*;
    use crate::app::tests::TestApp;

    #[tokio::test]
    async fn test_events() {
        let app = TestApp::new().await;
        let (cookie, _) = app.sign_in("nora@example.com", "secret").await;
        let request = axum::http::Request::builder()
            .uri("/api/events")
            .header("Cookie", &cookie)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app.router.clone(), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/event-stream");

        app.store("nora@example.com", "new", "Subject: New\r\n\r\nHello")
            .await;
        app.state
            .events
            .sync(&app.state, "nora@example.com")
            .await
            .unwrap();
        let mut body = response.into_body().into_data_stream();
        let chunk = timeout(Duration::from_secs(5), body.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&chunk),
            "event: mail\ndata: {\"added\":[\"new\"],\"removed\":[]}\n\n"
        );
    }

    #[tokio::test]
    async fn test_events_catch_up() {
        let app = TestApp::new().await;
        let (cookie, _) = app.sign_in("nora@example.com", "secret").await;
        app.request(
            axum::http::Method::GET,
            "/api/session",
            &[("Cookie", &cookie)],
            None,
        )
        .await;

        // An email that arrived while no interface was open reaches the next one
        app.store("nora@example.com", "missed", "Subject: Missed\r\n\r\nHi")
            .await;
        let request = axum::http::Request::builder()
            .uri("/api/events")
            .header("Cookie", &cookie)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app.router.clone(), request)
            .await
            .unwrap();
        let mut body = response.into_body().into_data_stream();
        let chunk = timeout(Duration::from_secs(5), body.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&chunk),
            "event: mail\ndata: {\"added\":[\"missed\"],\"removed\":[]}\n\n"
        );
    }
}
