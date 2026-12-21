//! The API that reads the mailbox and changes its state.
//!
//! Every route works on the mailbox of the signed-in user only: the
//! identifiers that come from the browser are looked up in the index of
//! that user, so that they never reach anyone else's emails or files.

use std::collections::BTreeMap;

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use mail_parser::MimeHeaders;
use mailsis_utils::{
    Conversation, ConversationPage, ConversationQuery, Folder, MailboxError, MessageEntry,
    MessageKind, PersonStats, StorageEngine, UnreadCounts, PAGE_LIMIT,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    actions::session::Session,
    app::{ApiError, SharedState},
    data::DeliveryState,
    services::{
        delivery::{deliveries_of, summary},
        view::{clean_html, content_type, disposition, parse, MessageView},
    },
};

/// Longest search accepted, in characters.
const SEARCH_LENGTH: usize = 200;

/// Longest address of a person looked up, in characters.
const ADDRESS_LENGTH: usize = 320;

/// How many other conversations with a person their card shows.
const PERSON_CONVERSATIONS: i64 = 3;

/// Most emails changed by a single request.
const UPDATE_LIMIT: usize = 1000;

/// Most emails of a conversation shown at once, the newest, the earlier
/// ones read apart when asked for.
const CONVERSATION_PAGE: usize = 50;

/// Types of files opened in the browser rather than downloaded.
const INLINE_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "application/pdf",
];

/// Returns the unread conversations in each folder and type.
pub async fn counts(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Json<UnreadCounts>, ApiError> {
    Ok(Json(state.mailbox.unread_counts(&session.address).await?))
}

/// Which conversations to list, as the browser asks for them.
#[derive(Debug, Deserialize)]
pub struct ListParams {
    pub folder: Option<String>,
    pub kind: Option<String>,
    pub q: Option<String>,
    pub offset: Option<i64>,
    pub limit: Option<i64>,
}

/// A conversation of a list, with where its newest email stands when it
/// is one the user sent.
#[derive(Debug, Serialize)]
pub struct Row {
    #[serde(flatten)]
    pub conversation: Conversation,
    pub delivery: Option<DeliveryState>,
}

/// A page of conversations, as the interface lists them.
#[derive(Debug, Serialize)]
pub struct Page {
    pub total: i64,
    pub conversations: Vec<Row>,
}

/// Adds to each conversation where its newest email stands, when the user sent it.
async fn with_deliveries(
    state: &SharedState,
    account: &str,
    page: ConversationPage,
) -> Result<Page, ApiError> {
    let sent: Vec<String> = page
        .conversations
        .iter()
        .filter(|conversation| conversation.latest.from.address == account)
        .map(|conversation| conversation.latest.id.clone())
        .collect();
    let deliveries = deliveries_of(state, account, &sent).await?;
    Ok(Page {
        total: page.total,
        conversations: page
            .conversations
            .into_iter()
            .map(|conversation| Row {
                delivery: deliveries
                    .get(&conversation.latest.id)
                    .map(|deliveries| summary(deliveries)),
                conversation,
            })
            .collect(),
    })
}

/// Lists a page of conversations, of a folder or of a search.
pub async fn conversations(
    State(state): State<SharedState>,
    session: Session,
    Query(params): Query<ListParams>,
) -> Result<Json<Page>, ApiError> {
    let folder = match params.folder.as_deref() {
        None | Some("") => None,
        Some(folder) => Some(Folder::parse(folder).ok_or(ApiError::BadRequest("folder"))?),
    };
    let kind = match params.kind.as_deref() {
        None | Some("") => None,
        Some(kind) => Some(MessageKind::parse(kind).ok_or(ApiError::BadRequest("kind"))?),
    };
    let text = params
        .q
        .map(|text| text.chars().take(SEARCH_LENGTH).collect::<String>())
        .filter(|text| !text.trim().is_empty());
    let query = ConversationQuery {
        folder,
        kind,
        text,
        offset: params.offset.unwrap_or(0),
        limit: params.limit.unwrap_or(50),
    };
    let page = state
        .mailbox
        .conversations(&session.address, &query)
        .await?;
    Ok(Json(with_deliveries(&state, &session.address, page).await?))
}

/// Whether a conversation is read from the trash, and the email before
/// which its earlier emails are read.
#[derive(Debug, Deserialize)]
pub struct ConversationParams {
    pub trash: Option<bool>,
    pub before: Option<String>,
}

/// Returns the newest emails of a conversation, or those before the email
/// `before`, oldest first, ready to be shown, with how many come earlier.
pub async fn conversation(
    State(state): State<SharedState>,
    session: Session,
    Path(thread): Path<String>,
    Query(params): Query<ConversationParams>,
) -> Result<Response, ApiError> {
    let entries = state
        .mailbox
        .conversation(&session.address, &thread, params.trash.unwrap_or(false))
        .await?;
    if entries.is_empty() {
        return Err(ApiError::NotFound);
    }
    let end = match &params.before {
        Some(before) => entries
            .iter()
            .position(|entry| &entry.id == before)
            .ok_or(ApiError::NotFound)?,
        None => entries.len(),
    };
    let earlier = end.saturating_sub(CONVERSATION_PAGE);
    let entries = &entries[earlier..end];
    let sent: Vec<String> = entries
        .iter()
        .filter(|entry| entry.from.address == session.address)
        .map(|entry| entry.id.clone())
        .collect();
    let mut deliveries = deliveries_of(&state, &session.address, &sent).await?;

    // Read the files of the entries just found in the user's index, and
    // parse them off the workers that answer the other requests
    let mut emails = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = state
            .mailbox
            .storage()
            .retrieve(&session.address, &entry.id)
            .await
            .map_err(MailboxError::from)?;
        emails.push((entry.clone(), raw));
    }
    let mut messages = tokio::task::spawn_blocking(move || {
        emails
            .into_iter()
            .map(|(entry, raw)| MessageView::new(entry, &raw))
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|error| ApiError::Internal(error.to_string()))?;
    for view in &mut messages {
        view.deliveries = deliveries.remove(&view.entry.id).unwrap_or_default();
    }
    Ok(Json(json!({ "thread": thread, "messages": messages, "earlier": earlier })).into_response())
}

/// The conversation shown, left out of the other conversations with a person.
#[derive(Debug, Deserialize)]
pub struct PersonParams {
    pub thread: Option<String>,
}

/// Returns what the mailbox holds of a person, as their card shows it: the
/// emails from them and to them, the files they sent, and a few of their
/// other conversations.
pub async fn person(
    State(state): State<SharedState>,
    session: Session,
    Path(address): Path<String>,
    Query(params): Query<PersonParams>,
) -> Result<Json<PersonStats>, ApiError> {
    let address = address.trim().to_lowercase();
    if address.is_empty() || address.chars().count() > ADDRESS_LENGTH {
        return Err(ApiError::BadRequest("address"));
    }
    Ok(Json(
        state
            .mailbox
            .person(
                &session.address,
                &address,
                params.thread.as_deref(),
                PERSON_CONVERSATIONS,
            )
            .await?,
    ))
}

/// Returns the raw content of an email, as it is stored.
pub async fn raw(
    State(state): State<SharedState>,
    session: Session,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let raw = state.mailbox.raw(&session.address, &id).await?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        raw,
    )
        .into_response())
}

/// Whether the pictures of other sites are shown in the HTML of an email.
#[derive(Debug, Deserialize)]
pub struct HtmlParams {
    pub pictures: Option<bool>,
}

/// Returns the cleaned HTML of an email, as a document for a sandboxed
/// frame, which can run no script and load nothing but the pictures
/// that were asked for.
pub async fn html(
    State(state): State<SharedState>,
    session: Session,
    Path(id): Path<String>,
    Query(params): Query<HtmlParams>,
) -> Result<Response, ApiError> {
    let raw = state.mailbox.raw(&session.address, &id).await?;
    let pictures = params.pictures.unwrap_or(false);
    let html = clean_html(&parse(&raw), pictures);
    let images = if pictures {
        "data: https: http:"
    } else {
        "data:"
    };
    let policy = format!(
        "default-src 'none'; img-src {images}; style-src 'unsafe-inline'; font-src data:; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'self'; \
         sandbox allow-same-origin allow-popups allow-popups-to-escape-sandbox"
    );
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_str(&policy)
                    .map_err(|error| ApiError::Internal(error.to_string()))?,
            ),
            (
                header::X_FRAME_OPTIONS,
                HeaderValue::from_static("SAMEORIGIN"),
            ),
        ],
        html,
    )
        .into_response())
}

/// Whether a file is downloaded even when it could be opened.
#[derive(Debug, Deserialize)]
pub struct FileParams {
    pub download: Option<bool>,
}

/// Returns a file attached to an email, by its position.
///
/// Pictures and PDFs open in the browser, everything else is downloaded,
/// and no file can be read as a page of the interface.
pub async fn file(
    State(state): State<SharedState>,
    session: Session,
    Path((id, index)): Path<(String, usize)>,
    Query(params): Query<FileParams>,
) -> Result<Response, ApiError> {
    let raw = state.mailbox.raw(&session.address, &id).await?;
    let message = parse(&raw);
    let part = message.attachments().nth(index).ok_or(ApiError::NotFound)?;
    let name = part
        .attachment_name()
        .map(str::to_string)
        .unwrap_or_else(|| format!("file-{}", index + 1));
    let content_type = content_type(part);
    let inline = INLINE_TYPES.contains(&content_type.as_str()) && !params.download.unwrap_or(false);
    let (content_type, kind) = if inline {
        (content_type, "inline")
    } else {
        ("application/octet-stream".to_string(), "attachment")
    };
    let header_value = |value: String| {
        HeaderValue::from_str(&value).map_err(|error| ApiError::Internal(error.to_string()))
    };
    Ok((
        [
            (header::CONTENT_TYPE, header_value(content_type)?),
            (
                header::CONTENT_DISPOSITION,
                header_value(disposition(kind, &name))?,
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
        ],
        part.contents().to_vec(),
    )
        .into_response())
}

/// A change to the state of some emails.
#[derive(Debug, Deserialize)]
pub struct Update {
    pub ids: Vec<String>,
    pub seen: Option<bool>,
    pub starred: Option<bool>,
    pub folder: Option<String>,
}

/// Changes the read and starred flags, or the folder, of some emails.
pub async fn update(
    State(state): State<SharedState>,
    session: Session,
    Json(update): Json<Update>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if update.ids.len() > UPDATE_LIMIT {
        return Err(ApiError::BadRequest("ids"));
    }
    let folder = match update.folder.as_deref() {
        Some(folder) => Some(Folder::parse(folder).ok_or(ApiError::BadRequest("folder"))?),
        None => None,
    };
    let mut changed = 0;
    if let Some(seen) = update.seen {
        changed = changed.max(
            state
                .mailbox
                .set_seen(&session.address, &update.ids, seen)
                .await?,
        );
    }
    if let Some(starred) = update.starred {
        changed = changed.max(
            state
                .mailbox
                .set_starred(&session.address, &update.ids, starred)
                .await?,
        );
    }
    if let Some(folder) = folder {
        changed = changed.max(
            state
                .mailbox
                .move_to(&session.address, &update.ids, folder)
                .await?,
        );
    }
    Ok(Json(json!({ "changed": changed })))
}

/// Which emails to delete for good.
#[derive(Debug, Deserialize)]
pub struct Delete {
    pub ids: Vec<String>,
}

/// Deletes emails for good, only those that are already in the trash.
pub async fn delete(
    State(state): State<SharedState>,
    session: Session,
    Json(delete): Json<Delete>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if delete.ids.len() > UPDATE_LIMIT {
        return Err(ApiError::BadRequest("ids"));
    }
    let mut trashed = Vec::with_capacity(delete.ids.len());
    for id in delete.ids {
        if let Some(entry) = state.mailbox.entry(&session.address, &id).await? {
            if entry.folder == Folder::Trash {
                trashed.push(id);
            }
        }
    }
    let deleted = state.mailbox.delete(&session.address, &trashed).await?;
    Ok(Json(json!({ "deleted": deleted })))
}

/// A change to some conversations, to the emails of each in one folder.
#[derive(Debug, Deserialize)]
pub struct ConversationUpdate {
    pub threads: Vec<String>,
    /// The folder whose emails change, every folder but the trash when absent.
    pub from: Option<String>,
    pub seen: Option<bool>,
    pub starred: Option<bool>,
    pub folder: Option<String>,
}

/// Returns the emails of some conversations in a folder, or in every folder
/// but the trash, refusing more conversations than one page holds.
async fn thread_entries(
    state: &SharedState,
    account: &str,
    threads: &[String],
    from: Option<&str>,
) -> Result<Vec<MessageEntry>, ApiError> {
    if threads.len() > PAGE_LIMIT as usize {
        return Err(ApiError::BadRequest("threads"));
    }
    let from = match from {
        Some(folder) => Some(Folder::parse(folder).ok_or(ApiError::BadRequest("from"))?),
        None => None,
    };
    let mut found = Vec::new();
    for thread in threads {
        let entries = state
            .mailbox
            .conversation(account, thread, from == Some(Folder::Trash))
            .await?;
        found.extend(
            entries
                .into_iter()
                .filter(|entry| from.is_none_or(|from| entry.folder == from)),
        );
    }
    Ok(found)
}

/// Changes the read and starred flags, or the folder, of the emails of some
/// conversations, and tells which emails changed and the folder each was in,
/// so that the change can be undone on those alone, each to its folder.
pub async fn update_conversations(
    State(state): State<SharedState>,
    session: Session,
    Json(update): Json<ConversationUpdate>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let folder = match update.folder.as_deref() {
        Some(folder) => Some(Folder::parse(folder).ok_or(ApiError::BadRequest("folder"))?),
        None => None,
    };
    let entries = thread_entries(
        &state,
        &session.address,
        &update.threads,
        update.from.as_deref(),
    )
    .await?;
    let ids: Vec<String> = entries.iter().map(|entry| entry.id.clone()).collect();
    let folders: BTreeMap<&str, &str> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.folder.as_str()))
        .collect();
    if let Some(seen) = update.seen {
        state.mailbox.set_seen(&session.address, &ids, seen).await?;
    }
    if let Some(starred) = update.starred {
        state
            .mailbox
            .set_starred(&session.address, &ids, starred)
            .await?;
    }
    if let Some(folder) = folder {
        state
            .mailbox
            .move_to(&session.address, &ids, folder)
            .await?;
    }
    Ok(Json(json!({ "ids": ids, "folders": folders })))
}

/// Which conversations to delete for good.
#[derive(Debug, Deserialize)]
pub struct ConversationDelete {
    pub threads: Vec<String>,
}

/// Deletes the emails of some conversations for good, those in the trash.
pub async fn delete_conversations(
    State(state): State<SharedState>,
    session: Session,
    Json(delete): Json<ConversationDelete>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ids: Vec<String> = thread_entries(&state, &session.address, &delete.threads, Some("trash"))
        .await?
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    let deleted = state.mailbox.delete(&session.address, &ids).await?;
    Ok(Json(json!({ "deleted": deleted })))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::{json, Value};

    use super::*;
    use crate::{actions::session::CSRF_HEADER, app::tests::TestApp};

    const NORA: &str = "nora@example.com";

    /// Signs in as Nora, with two conversations and a lone email stored.
    async fn signed_in() -> (TestApp, String, String) {
        let app = TestApp::new().await;
        app.store(
            NORA,
            "menu-1",
            "From: Tomás Reis <tomas@northpier.example>\r\nTo: nora@example.com\r\n\
             Subject: Menu for Saturday\r\nDate: Fri, 18 Dec 2026 20:15:00 +0000\r\n\
             Message-ID: <menu-1@northpier.example>\r\n\r\nAre we still on?",
        )
        .await;
        app.store(
            NORA,
            "menu-2",
            "From: Tomás Reis <tomas@northpier.example>\r\nTo: nora@example.com\r\n\
             Subject: Re: Menu for Saturday\r\nDate: Sat, 19 Dec 2026 17:42:00 +0000\r\n\
             Message-ID: <menu-2@northpier.example>\r\n\
             In-Reply-To: <menu-1@northpier.example>\r\n\r\nGrilled sea bass.",
        )
        .await;
        app.store(
            NORA,
            "contract",
            "From: Lena Okafor <lena@okafor.example>\r\nTo: nora@example.com\r\n\
             Subject: The contract\r\nDate: Sat, 19 Dec 2026 16:58:00 +0000\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/html\r\n\r\n<p>Clause <b>7</b><script>x()</script></p>\r\n\
             --b\r\nContent-Type: application/pdf; name=\"contract.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"contract.pdf\"\r\n\r\n%PDF-1.4\r\n\
             --b\r\nContent-Type: text/html; name=\"page.html\"\r\n\
             Content-Disposition: attachment; filename=\"page.html\"\r\n\r\n<script>x()</script>\r\n\
             --b--\r\n",
        )
        .await;
        app.store(
            "ravi@example.com",
            "ravi-secret",
            "Subject: Ravi's\r\n\r\nPrivate",
        )
        .await;
        let (cookie, csrf) = app.sign_in(NORA, "secret").await;
        app.state
            .events
            .ensure_synced(&app.state, NORA)
            .await
            .unwrap();
        (app, cookie, csrf)
    }

    async fn get(app: &TestApp, cookie: &str, uri: &str) -> (StatusCode, String) {
        let (status, _, body) = app
            .request(Method::GET, uri, &[("Cookie", cookie)], None)
            .await;
        (status, body)
    }

    #[tokio::test]
    async fn test_counts() {
        let (app, cookie, _) = signed_in().await;
        let (status, body) = get(&app, &cookie, "/api/counts").await;
        assert_eq!(status, StatusCode::OK);
        let counts: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(counts["folders"]["inbox"], 2);
        assert_eq!(counts["kinds"]["people"], 2);
    }

    #[tokio::test]
    async fn test_conversations() {
        let (app, cookie, _) = signed_in().await;
        let (status, body) = get(&app, &cookie, "/api/conversations?folder=inbox&limit=10").await;
        assert_eq!(status, StatusCode::OK);
        let page: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["total"], 2);
        let conversations = page["conversations"].as_array().unwrap();
        assert_eq!(conversations[0]["thread"], "menu-1@northpier.example");
        assert_eq!(conversations[0]["count"], 2);
        assert_eq!(conversations[0]["latest"]["from"]["name"], "Tomás Reis");
        assert_eq!(conversations[1]["latest"]["id"], "contract");

        // Search, by type, and the emails of others never show
        let (_, body) = get(&app, &cookie, "/api/conversations?q=sea%20bass").await;
        let page: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["total"], 1);
        let (_, body) = get(&app, &cookie, "/api/conversations?q=private").await;
        let page: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["total"], 0);
        let (_, body) = get(&app, &cookie, "/api/conversations?folder=&kind=alerts").await;
        let page: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["total"], 0);
    }

    #[tokio::test]
    async fn test_conversations_invalid() {
        let (app, cookie, _) = signed_in().await;
        let (status, body) = get(&app, &cookie, "/api/conversations?folder=spam").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "{\"error\":\"folder\"}");
        let (status, body) = get(&app, &cookie, "/api/conversations?kind=spam").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "{\"error\":\"kind\"}");

        // A very long search is cut, not refused
        let uri = format!("/api/conversations?q={}", "a".repeat(10000));
        let (status, _) = get(&app, &cookie, &uri).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn test_conversation() {
        let (app, cookie, _) = signed_in().await;
        let (status, body) = get(
            &app,
            &cookie,
            "/api/conversations/menu-1%40northpier.example",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let conversation: Value = serde_json::from_str(&body).unwrap();
        let messages = conversation["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["id"], "menu-1");
        assert_eq!(messages[1]["text"], "Grilled sea bass.");
        assert_eq!(messages[1]["html"], false);

        let (status, _) = get(&app, &cookie, "/api/conversations/unknown").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(conversation["earlier"], 0);
    }

    #[tokio::test]
    async fn test_conversation_pages() {
        let (app, cookie, _) = signed_in().await;
        for index in 0..CONVERSATION_PAGE + 5 {
            app.store(
                NORA,
                &format!("long-{index:03}"),
                &format!(
                    "From: Ci <ci@builds.example>\r\nTo: nora@example.com\r\n\
                     Subject: Build {index}\r\nDate: Fri, 18 Dec 2026 10:{:02}:{:02} +0000\r\n\
                     References: <long@builds.example>\r\n\r\nBuild {index}",
                    index / 60,
                    index % 60
                ),
            )
            .await;
        }
        app.state.mailbox.sync(NORA).await.unwrap();

        // The newest emails come first, and the earlier ones when asked for
        let (status, body) = get(&app, &cookie, "/api/conversations/long%40builds.example").await;
        assert_eq!(status, StatusCode::OK);
        let page: Value = serde_json::from_str(&body).unwrap();
        let messages = page["messages"].as_array().unwrap();
        assert_eq!(messages.len(), CONVERSATION_PAGE);
        assert_eq!(page["earlier"], 5);
        assert_eq!(messages[0]["id"], "long-005");
        assert_eq!(messages[CONVERSATION_PAGE - 1]["id"], "long-054");

        let (status, body) = get(
            &app,
            &cookie,
            "/api/conversations/long%40builds.example?before=long-005",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let page: Value = serde_json::from_str(&body).unwrap();
        let ids: Vec<&str> = page["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| message["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec!["long-000", "long-001", "long-002", "long-003", "long-004"]
        );
        assert_eq!(page["earlier"], 0);

        // An email that isn't in the conversation is nowhere to start from
        let (status, _) = get(
            &app,
            &cookie,
            "/api/conversations/long%40builds.example?before=menu-1",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_conversation_trash() {
        let (app, cookie, csrf) = signed_in().await;
        app.request(
            Method::PATCH,
            "/api/messages",
            &[("Cookie", &cookie), (CSRF_HEADER, &csrf)],
            Some(json!({ "ids": ["contract"], "folder": "trash" })),
        )
        .await;
        let (status, _) = get(&app, &cookie, "/api/conversations/contract").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = get(&app, &cookie, "/api/conversations/contract?trash=true").await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn test_person() {
        let (app, cookie, _) = signed_in().await;
        let (status, body) = get(
            &app,
            &cookie,
            "/api/people/Tomas@Northpier.example?thread=other",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let person: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(person["address"], "tomas@northpier.example");
        assert_eq!(person["from_them"], 2);
        assert_eq!(person["from_you"], 0);
        assert_eq!(person["automatic"], false);
        assert_eq!(person["sent"], Value::Null);
        assert_eq!(
            person["conversations"][0]["thread"],
            "menu-1@northpier.example"
        );

        // The conversation shown is left out
        let (_, body) = get(
            &app,
            &cookie,
            "/api/people/tomas@northpier.example?thread=menu-1@northpier.example",
        )
        .await;
        let person: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(person["conversations"], json!([]));
    }

    #[tokio::test]
    async fn test_person_reaches_only_the_own_mailbox() {
        let (app, cookie, _) = signed_in().await;
        let (_, body) = get(&app, &cookie, "/api/people/ravi@example.com").await;
        let person: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(person["from_them"], 0);
        assert_eq!(person["conversations"], json!([]));

        let (_, body) = get(&app, &cookie, "/api/people/nora@example.com").await;
        let person: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(person["sent"], 0);

        let (status, _, _) = app
            .request(
                Method::GET,
                "/api/people/tomas@northpier.example",
                &[],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_person_invalid() {
        let (app, cookie, _) = signed_in().await;
        let long = format!("/api/people/{}@example.com", "a".repeat(320));
        for uri in ["/api/people/%20", long.as_str()] {
            let (status, body) = get(&app, &cookie, uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert!(body.contains("address"), "{uri}");
        }
    }

    #[tokio::test]
    async fn test_raw() {
        let (app, cookie, _) = signed_in().await;
        let (status, headers, body) = app
            .request(
                Method::GET,
                "/api/messages/menu-1/raw",
                &[("Cookie", &cookie)],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
        assert!(body.starts_with("From: Tomás Reis"));

        // Another user's email, or a path, is not found
        let (status, _) = get(&app, &cookie, "/api/messages/ravi-secret/raw").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = get(
            &app,
            &cookie,
            "/api/messages/..%2F..%2Fravi_example_com%2Fravi-secret/raw",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_html() {
        let (app, cookie, _) = signed_in().await;
        let (status, headers, body) = app
            .request(
                Method::GET,
                "/api/messages/contract/html",
                &[("Cookie", &cookie)],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "text/html; charset=utf-8");
        assert_eq!(headers["x-frame-options"], "SAMEORIGIN");
        let policy = &headers["content-security-policy"];
        assert!(policy.contains("img-src data:;"));
        assert!(policy.contains("sandbox allow-same-origin"));
        assert!(!policy.contains("allow-scripts"));
        assert!(body.contains("Clause <b>7</b>"));
        assert!(!body.contains("<script"));

        let (_, headers, _) = app
            .request(
                Method::GET,
                "/api/messages/contract/html?pictures=true",
                &[("Cookie", &cookie)],
                None,
            )
            .await;
        assert!(headers["content-security-policy"].contains("img-src data: https: http:;"));
    }

    #[tokio::test]
    async fn test_file() {
        let (app, cookie, _) = signed_in().await;
        let (status, headers, body) = app
            .request(
                Method::GET,
                "/api/messages/contract/files/0",
                &[("Cookie", &cookie)],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "application/pdf");
        assert!(headers["content-disposition"].starts_with("inline; filename=\"contract.pdf\""));
        assert_eq!(
            headers["content-security-policy"],
            "default-src 'none'; sandbox"
        );
        assert!(body.starts_with("%PDF"));

        // Asked to download, it is downloaded
        let (_, headers, _) = app
            .request(
                Method::GET,
                "/api/messages/contract/files/0?download=true",
                &[("Cookie", &cookie)],
                None,
            )
            .await;
        assert_eq!(headers["content-type"], "application/octet-stream");
        assert!(headers["content-disposition"].starts_with("attachment;"));

        // A page is never served as one
        let (_, headers, _) = app
            .request(
                Method::GET,
                "/api/messages/contract/files/1",
                &[("Cookie", &cookie)],
                None,
            )
            .await;
        assert_eq!(headers["content-type"], "application/octet-stream");
        assert!(headers["content-disposition"].starts_with("attachment; filename=\"page.html\""));

        let (status, _) = get(&app, &cookie, "/api/messages/contract/files/9").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = get(&app, &cookie, "/api/messages/contract/files/x").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_update() {
        let (app, cookie, csrf) = signed_in().await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];
        let (status, _, body) = app
            .request(
                Method::PATCH,
                "/api/messages",
                &headers,
                Some(json!({ "ids": ["menu-1", "menu-2", "ravi-secret"], "seen": true, "starred": true, "folder": "archive" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "{\"changed\":2}");
        let entry = app
            .state
            .mailbox
            .entry(NORA, "menu-1")
            .await
            .unwrap()
            .unwrap();
        assert!(entry.seen);
        assert!(entry.starred);
        assert_eq!(entry.folder, Folder::Archive);

        let (status, _, body) = app
            .request(
                Method::PATCH,
                "/api/messages",
                &headers,
                Some(json!({ "ids": ["menu-1"], "folder": "spam" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "{\"error\":\"folder\"}");

        let ids: Vec<String> = (0..=UPDATE_LIMIT).map(|index| index.to_string()).collect();
        let (status, _, _) = app
            .request(
                Method::PATCH,
                "/api/messages",
                &headers,
                Some(json!({ "ids": ids, "seen": true })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Without its token, nothing changes
        let (status, _, _) = app
            .request(
                Method::PATCH,
                "/api/messages",
                &[("Cookie", &cookie)],
                Some(json!({ "ids": ["contract"], "seen": true })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            !app.state
                .mailbox
                .entry(NORA, "contract")
                .await
                .unwrap()
                .unwrap()
                .seen
        );
    }

    #[tokio::test]
    async fn test_delete() {
        let (app, cookie, csrf) = signed_in().await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];

        // Only what is in the trash is deleted for good
        let (status, _, body) = app
            .request(
                Method::POST,
                "/api/messages/delete",
                &headers,
                Some(json!({ "ids": ["contract"] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "{\"deleted\":0}");
        app.state
            .mailbox
            .move_to(NORA, &["contract".to_string()], Folder::Trash)
            .await
            .unwrap();
        let (_, _, body) = app
            .request(
                Method::POST,
                "/api/messages/delete",
                &headers,
                Some(json!({ "ids": ["contract", "ravi-secret", "missing"] })),
            )
            .await;
        assert_eq!(body, "{\"deleted\":1}");
        assert!(app
            .state
            .mailbox
            .entry(NORA, "contract")
            .await
            .unwrap()
            .is_none());

        let ids: Vec<String> = (0..=UPDATE_LIMIT).map(|index| index.to_string()).collect();
        let (status, _, _) = app
            .request(
                Method::POST,
                "/api/messages/delete",
                &headers,
                Some(json!({ "ids": ids })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_update_conversations() {
        let (app, cookie, csrf) = signed_in().await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];

        // Every email of the conversation is read, and the ones in the inbox archived
        app.state
            .mailbox
            .move_to(NORA, &["menu-1".to_string()], Folder::Later)
            .await
            .unwrap();
        let (status, _, body) = app
            .request(
                Method::PATCH,
                "/api/conversations",
                &headers,
                Some(json!({ "threads": ["menu-1@northpier.example"], "from": "inbox", "seen": true, "folder": "archive" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({ "ids": ["menu-2"], "folders": { "menu-2": "inbox" } })
        );
        let first = app
            .state
            .mailbox
            .entry(NORA, "menu-1")
            .await
            .unwrap()
            .unwrap();
        let second = app
            .state
            .mailbox
            .entry(NORA, "menu-2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.folder, Folder::Later);
        assert!(!first.seen);
        assert_eq!(second.folder, Folder::Archive);
        assert!(second.seen);

        // Without a folder, every email but the trashed ones changes
        let (_, _, body) = app
            .request(
                Method::PATCH,
                "/api/conversations",
                &headers,
                Some(json!({ "threads": ["menu-1@northpier.example", "ravi-secret"], "starred": true })),
            )
            .await;
        // Each email tells the folder it was in, to be undone back to it
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({
                "ids": ["menu-1", "menu-2"],
                "folders": { "menu-1": "later", "menu-2": "archive" }
            })
        );
        assert!(
            app.state
                .mailbox
                .entry(NORA, "menu-1")
                .await
                .unwrap()
                .unwrap()
                .starred
        );

        for (body, code) in [
            (json!({ "threads": ["x"], "from": "spam" }), "from"),
            (json!({ "threads": ["x"], "folder": "spam" }), "folder"),
            (json!({ "threads": vec!["x"; 201] }), "threads"),
        ] {
            let (status, _, response) = app
                .request(Method::PATCH, "/api/conversations", &headers, Some(body))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(response, format!("{{\"error\":\"{code}\"}}"));
        }
    }

    #[tokio::test]
    async fn test_delete_conversations() {
        let (app, cookie, csrf) = signed_in().await;
        let headers = [("Cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())];
        app.state
            .mailbox
            .move_to(NORA, &["menu-2".to_string()], Folder::Trash)
            .await
            .unwrap();

        // Only the emails of the conversation in the trash are deleted
        let (status, _, body) = app
            .request(
                Method::POST,
                "/api/conversations/delete",
                &headers,
                Some(json!({ "threads": ["menu-1@northpier.example"] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "{\"deleted\":1}");
        assert!(app
            .state
            .mailbox
            .entry(NORA, "menu-2")
            .await
            .unwrap()
            .is_none());
        assert!(app
            .state
            .mailbox
            .entry(NORA, "menu-1")
            .await
            .unwrap()
            .is_some());
    }
}
