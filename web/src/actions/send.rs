//! Sending the emails written in the interface, and undoing them while
//! they are held.

use axum::{
    extract::{Path, State},
    Json,
};
use chrono::Utc;
use serde_json::{json, Value};

use crate::{
    actions::session::{Secure, Session},
    app::{ApiError, SharedState},
    services::send::{self, Outgoing},
};

/// Sends an email: builds it and holds it for a few seconds, telling when
/// it leaves, and in how many milliseconds by the clock of the server, so
/// that it can be undone until then whatever the clock of the browser.
pub async fn send(
    State(state): State<SharedState>,
    Secure(secure): Secure,
    session: Session,
    Json(outgoing): Json<Outgoing>,
) -> Result<Json<Value>, ApiError> {
    let held = send::hold(&state, &session.address, &outgoing, secure).await?;
    let wait = (held.send_at - Utc::now().timestamp_millis()).max(0);
    Ok(Json(
        json!({ "id": held.id, "send_at": held.send_at, "wait": wait }),
    ))
}

/// Undoes an email that is still held, so that nothing of it ever leaves.
pub async fn undo(
    State(state): State<SharedState>,
    session: Session,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    send::undo(&state, &session.address, &id).await?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use mailsis_utils::Folder;
    use serde_json::json;
    use sqlx::Row;

    use super::*;
    use crate::{
        actions::session::CSRF_HEADER,
        app::tests::TestApp,
        services::send::{release_due, BODY_LENGTH, OUTBOX, RECIPIENTS},
    };

    /// Signs in as Nora, returning her headers.
    async fn nora(app: &TestApp) -> (String, String) {
        app.sign_in("nora@example.com", "secret").await
    }

    async fn send_json(
        app: &TestApp,
        session: &(String, String),
        body: Value,
    ) -> (StatusCode, String) {
        let (status, _, response) = app
            .request(
                Method::POST,
                "/api/send",
                &[
                    ("Cookie", session.0.as_str()),
                    (CSRF_HEADER, session.1.as_str()),
                ],
                Some(body),
            )
            .await;
        (status, response)
    }

    #[tokio::test]
    async fn test_send() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let (status, body) = send_json(
            &app,
            &session,
            json!({
                "to": ["Tomás Reis <tomas@northpier.example>"],
                "cc": ["ravi@example.com", " "],
                "bcc": ["sofia@marchetti.example"],
                "subject": " Menu for Saturday ",
                "body": "Hi Tomás,\r\nEveryone eats fish."
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let sent: Value = serde_json::from_str(&body).unwrap();
        let id = sent["id"].as_str().unwrap();
        assert!(sent["send_at"].as_i64().unwrap() > 0);
        let wait = sent["wait"].as_i64().unwrap();
        assert!((0..=app.state.sending.hold).contains(&wait), "{wait}");

        // The email waits in the outbox, with its recipients, Bcc included
        let raw = tokio::fs::read_to_string(app.state.root.join(OUTBOX).join(format!("{id}.eml")))
            .await
            .unwrap();
        assert!(raw.contains("From: \"Nora\" <nora@example.com>"));
        assert!(raw.contains("To: \"=?utf-8?Q?Tom=C3=A1s_Reis?=\" <tomas@northpier.example>"));
        assert!(raw.contains("Cc: <ravi@example.com>"));
        assert!(!raw.contains("sofia@marchetti.example"));
        assert!(raw.contains("Subject: Menu for Saturday\r\n"));
        assert!(raw.contains(&format!("Message-ID: <{id}@example.com>")));
        let row = sqlx::query("SELECT recipients, state FROM outbox WHERE id = ?")
            .bind(id)
            .fetch_one(app.state.mailbox.database().pool())
            .await
            .unwrap();
        let recipients: Vec<String> =
            serde_json::from_str(&row.try_get::<String, _>(0).unwrap()).unwrap();
        assert_eq!(
            recipients,
            vec![
                "tomas@northpier.example",
                "ravi@example.com",
                "sofia@marchetti.example"
            ]
        );
        assert_eq!(row.try_get::<String, _>(1).unwrap(), "held");
    }

    #[tokio::test]
    async fn test_send_invalid() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let many: Vec<String> = (0..=RECIPIENTS)
            .map(|index| format!("p{index}@x.com"))
            .collect();
        for (body, code) in [
            (json!({ "to": [] }), "address"),
            (json!({ "to": ["nobody"] }), "address"),
            (json!({ "to": ["a@b.c"], "cc": ["broken"] }), "address"),
            (json!({ "to": many }), "address"),
            (
                json!({ "to": ["a@b.c"], "body": "x".repeat(BODY_LENGTH + 1) }),
                "size",
            ),
            (
                json!({ "to": ["a@b.c"], "subject": "x".repeat(999) }),
                "size",
            ),
            (
                json!({ "to": ["a@b.c"], "reply_to": "unknown" }),
                "reply_to",
            ),
            (json!({ "to": ["a@b.c"], "uploads": ["unknown"] }), "upload"),
        ] {
            let (status, response) = send_json(&app, &session, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
            assert_eq!(response, format!("{{\"error\":\"{code}\"}}"));
        }
        let (status, _) = send_json(
            &app,
            &session,
            json!({ "to": ["a@b.c"], "forward": "unknown" }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_send_reply_and_forward() {
        let app = TestApp::new().await;
        app.store(
            "nora@example.com",
            "menu-2",
            "From: Tomás <tomas@northpier.example>\r\nSubject: Re: Menu\r\nMessage-ID: <menu-2@northpier.example>\r\nReferences: <menu-1@northpier.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nFish\r\n--b\r\nContent-Type: application/pdf; name=\"menu.pdf\"\r\nContent-Disposition: attachment; filename=\"menu.pdf\"\r\n\r\n%PDF-1.4\r\n--b--\r\n",
        )
        .await;
        let session = nora(&app).await;
        app.state
            .events
            .ensure_synced(&app.state, "nora@example.com")
            .await
            .unwrap();
        let (_, _, body) = app
            .request_bytes(
                Method::POST,
                "/api/uploads?name=notes.txt",
                &[
                    ("Cookie", session.0.as_str()),
                    (CSRF_HEADER, session.1.as_str()),
                ],
                b"notes".to_vec(),
            )
            .await;
        let upload: Value = serde_json::from_str(&body).unwrap();

        let (status, body) = send_json(
            &app,
            &session,
            json!({
                "to": ["tomas@northpier.example"],
                "subject": "Re: Menu",
                "body": "Yes",
                "reply_to": "menu-2",
                "forward": "menu-2",
                "uploads": [upload["id"]]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let raw = tokio::fs::read_to_string(app.state.root.join(OUTBOX).join(format!("{id}.eml")))
            .await
            .unwrap();
        assert!(raw.contains("In-Reply-To: <menu-2@northpier.example>"));
        assert!(raw.contains("References: <menu-1@northpier.example> <menu-2@northpier.example>"));
        assert!(raw.contains("menu.pdf"));
        assert!(raw.contains("notes.txt"));

        // The uploaded file waits until the email leaves, so that it can be undone
        let upload_id = upload["id"].as_str().unwrap();
        assert!(app
            .state
            .data
            .uploads
            .find("nora@example.com", upload_id)
            .await
            .unwrap()
            .is_some());
        release_due(&app.state).await.unwrap();
        assert!(app
            .state
            .data
            .uploads
            .find("nora@example.com", upload_id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_undo() {
        let app = TestApp::new().await;
        let session = nora(&app).await;
        let headers = [
            ("Cookie", session.0.as_str()),
            (CSRF_HEADER, session.1.as_str()),
        ];
        let (_, body) = send_json(&app, &session, json!({ "to": ["a@b.c"], "body": "Oops" })).await;
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Someone else can't undo it
        let (other, other_csrf) = app.sign_in("ravi@example.com", "other").await;
        let (status, _, _) = app
            .request(
                Method::POST,
                &format!("/api/send/{id}/undo"),
                &[
                    ("Cookie", other.as_str()),
                    (CSRF_HEADER, other_csrf.as_str()),
                ],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _, _) = app
            .request(
                Method::POST,
                &format!("/api/send/{id}/undo"),
                &headers,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!app
            .state
            .root
            .join(OUTBOX)
            .join(format!("{id}.eml"))
            .exists());

        // Nothing of it leaves, and it can't be undone twice
        assert_eq!(release_due(&app.state).await.unwrap(), 0);
        let (status, _, body) = app
            .request(
                Method::POST,
                &format!("/api/send/{id}/undo"),
                &headers,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "{\"error\":\"sent\"}");
        assert!(app
            .state
            .mailbox
            .entries("nora@example.com", Folder::Sent)
            .await
            .unwrap()
            .is_empty());
    }
}
