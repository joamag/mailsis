//! New email, pushed to the browser as it arrives.
//!
//! The mailbox folder is watched for new and removed `.eml` files. When the
//! folder of a user with the interface open changes, their index is synced
//! and the browser is told with a server-sent event, so that the new rows
//! come in at once. A slower sync of every open mailbox covers the changes
//! that the watcher may miss, as on some network file systems.

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::State,
    response::sse::{Event, KeepAlive, Sse},
};
use mailsis_utils::{safe_user, MailboxError};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use tokio::{
    sync::{broadcast, mpsc},
    time::{interval, sleep},
};
use tokio_stream::{wrappers::BroadcastStream, Stream, StreamExt};
use tracing::{debug, warn};

use crate::{
    app::{ApiError, AppState, SharedState},
    auth::Session,
};

/// Time to gather the changes that come together before syncing.
const DEBOUNCE: Duration = Duration::from_millis(150);

/// Time between two syncs of every open mailbox.
const FALLBACK: Duration = Duration::from_secs(60);

/// Most changed folders waiting to be synced, the others are left to the
/// next sync of every open mailbox.
const PENDING: usize = 1024;

/// Most events kept for a browser that is slow to read them.
const BACKLOG: usize = 16;

/// What changed in a mailbox, as sent to the browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MailEvent {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// The open mailboxes and their channels of events.
#[derive(Debug, Default)]
pub struct Events {
    /// The channel of each account with the interface open.
    channels: Mutex<HashMap<String, broadcast::Sender<MailEvent>>>,

    /// The accounts synced since the server started.
    synced: Mutex<HashSet<String>>,

    /// A lock for each account, so that its index is synced once at a time.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Events {
    /// Subscribes to the events of an account.
    pub fn subscribe(&self, account: &str) -> broadcast::Receiver<MailEvent> {
        let mut channels = self.channels.lock().unwrap();
        channels
            .entry(account.to_string())
            .or_insert_with(|| broadcast::channel(BACKLOG).0)
            .subscribe()
    }

    /// Returns the accounts with the interface open whose emails are stored
    /// in the folder `folder`, dropping the channels nobody listens to.
    pub fn accounts(&self, folder: Option<&str>) -> Vec<String> {
        let mut channels = self.channels.lock().unwrap();
        channels.retain(|_, sender| sender.receiver_count() > 0);
        channels
            .keys()
            .filter(|account| folder.is_none_or(|folder| safe_user(account) == folder))
            .cloned()
            .collect()
    }

    /// Tells the open interfaces of an account that something changed in
    /// its mailbox, such as where a sent email stands.
    pub fn changed(&self, account: &str) {
        if let Some(sender) = self.channels.lock().unwrap().get(account) {
            let _ = sender.send(MailEvent {
                added: Vec::new(),
                removed: Vec::new(),
            });
        }
    }

    /// Syncs the index of an account, unless it was already synced since
    /// the server started, so that the first listing is complete.
    pub async fn ensure_synced(&self, state: &AppState, account: &str) -> Result<(), ApiError> {
        if self.synced.lock().unwrap().contains(account) {
            return Ok(());
        }
        self.sync(state, account).await?;
        Ok(())
    }

    /// Syncs the index of an account, telling its open interfaces when
    /// emails were added or removed.
    pub async fn sync(&self, state: &AppState, account: &str) -> Result<(), MailboxError> {
        let lock = self
            .locks
            .lock()
            .unwrap()
            .entry(account.to_string())
            .or_default()
            .clone();
        let _guard = lock.lock().await;
        let result = state.mailbox.sync(account).await?;
        self.synced.lock().unwrap().insert(account.to_string());
        if result.added.is_empty() && result.removed.is_empty() {
            return Ok(());
        }
        if let Some(sender) = self.channels.lock().unwrap().get(account) {
            let _ = sender.send(MailEvent {
                added: result.added,
                removed: result.removed,
            });
        }
        Ok(())
    }
}

/// Streams the events of the mailbox of the signed-in user.
pub async fn events(
    State(state): State<SharedState>,
    session: Session,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let receiver = state.events.subscribe(&session.address);
    let stream = BroadcastStream::new(receiver).filter_map(|event| {
        let event = event.ok()?;
        Event::default().event("mail").json_data(event).ok().map(Ok)
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

/// Returns the folder of the user whose email changed at `path`, under the
/// mailbox folder `root`, for `.eml` files only.
fn user_folder(root: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).ok()?;
    let mut components = relative.components();
    let folder = components.next()?.as_os_str().to_str()?.to_string();
    let file = components.next()?;
    if components.next().is_some() || Path::new(file.as_os_str()).extension()? != "eml" {
        return None;
    }
    Some(folder)
}

/// Watches the mailbox folder `root`, syncing the open mailboxes whose
/// folder changed, and every open mailbox now and then.
///
/// The watcher stops when the returned value is dropped.
pub fn watch(state: SharedState, root: PathBuf) -> notify::Result<RecommendedWatcher> {
    std::fs::create_dir_all(&root)?;
    let root = root.canonicalize()?;
    let (sender, mut receiver) = mpsc::channel::<String>(PENDING);
    let watched = root.clone();
    let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
        let Ok(event) = result else {
            return;
        };
        for path in event.paths {
            if let Some(folder) = user_folder(&watched, &path) {
                let _ = sender.try_send(folder);
            }
        }
    })?;
    watcher.watch(&root, RecursiveMode::Recursive)?;

    tokio::spawn(async move {
        let mut fallback = interval(FALLBACK);
        loop {
            let folders = tokio::select! {
                folder = receiver.recv() => {
                    let Some(folder) = folder else {
                        break;
                    };
                    sleep(DEBOUNCE).await;
                    let mut folders = HashSet::from([folder]);
                    while let Ok(folder) = receiver.try_recv() {
                        folders.insert(folder);
                    }
                    folders.into_iter().map(Some).collect::<Vec<_>>()
                }
                _ = fallback.tick() => vec![None],
            };
            for folder in folders {
                for account in state.events.accounts(folder.as_deref()) {
                    debug!(account = %account, "Syncing changed mailbox");
                    if let Err(error) = state.events.sync(&state, &account).await {
                        warn!(account = %account, error = %error, "Failed to sync mailbox");
                    }
                }
            }
        }
    });
    Ok(watcher)
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use tokio::time::timeout;

    use super::*;
    use crate::app::tests::TestApp;

    #[test]
    fn test_events_subscribe() {
        let events = Events::default();
        let receiver = events.subscribe("nora@example.com");
        assert_eq!(events.accounts(None), vec!["nora@example.com".to_string()]);
        assert_eq!(
            events.accounts(Some("nora_example_com")),
            vec!["nora@example.com".to_string()]
        );
        assert!(events.accounts(Some("ravi_example_com")).is_empty());

        // Channels without listeners are dropped
        drop(receiver);
        assert!(events.accounts(None).is_empty());
    }

    #[tokio::test]
    async fn test_events_sync() {
        let app = TestApp::new().await;
        let events = &app.state.events;
        let mut receiver = events.subscribe("nora@example.com");

        // Nothing is sent when nothing changed
        events.sync(&app.state, "nora@example.com").await.unwrap();
        assert!(receiver.try_recv().is_err());

        app.store("nora@example.com", "new", "Subject: New\r\n\r\nHello")
            .await;
        events.sync(&app.state, "nora@example.com").await.unwrap();
        assert_eq!(
            receiver.try_recv().unwrap(),
            MailEvent {
                added: vec!["new".to_string()],
                removed: vec![],
            }
        );
    }

    #[tokio::test]
    async fn test_events_ensure_synced() {
        let app = TestApp::new().await;
        let events = &app.state.events;
        app.store("nora@example.com", "one", "Subject: One\r\n\r\n1")
            .await;
        events
            .ensure_synced(&app.state, "nora@example.com")
            .await
            .unwrap();
        assert!(app
            .state
            .mailbox
            .entry("nora@example.com", "one")
            .await
            .unwrap()
            .is_some());

        // The next email waits for the watcher
        app.store("nora@example.com", "two", "Subject: Two\r\n\r\n2")
            .await;
        events
            .ensure_synced(&app.state, "nora@example.com")
            .await
            .unwrap();
        assert!(app
            .state
            .mailbox
            .entry("nora@example.com", "two")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_events_concurrent_sync() {
        let app = TestApp::new().await;
        for index in 0..20 {
            app.store(
                "nora@example.com",
                &index.to_string(),
                "Subject: Hi\r\n\r\nBody",
            )
            .await;
        }
        let (first, second) = tokio::join!(
            app.state.events.sync(&app.state, "nora@example.com"),
            app.state.events.sync(&app.state, "nora@example.com")
        );
        first.unwrap();
        second.unwrap();
        let entries = app
            .state
            .mailbox
            .entries("nora@example.com", mailsis_utils::Folder::Inbox)
            .await
            .unwrap();
        assert_eq!(entries.len(), 20);
    }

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

    #[test]
    fn test_user_folder() {
        let root = Path::new("/srv/mailbox");
        assert_eq!(
            user_folder(root, Path::new("/srv/mailbox/nora_example_com/abc.eml")),
            Some("nora_example_com".to_string())
        );
        assert_eq!(
            user_folder(root, Path::new("/srv/mailbox/mailsis.db")),
            None
        );
        assert_eq!(
            user_folder(root, Path::new("/srv/mailbox/nora_example_com/x.tmp")),
            None
        );
        assert_eq!(
            user_folder(
                root,
                Path::new("/srv/mailbox/nora_example_com/INBOX.mbox/x.eml")
            ),
            None
        );
        assert_eq!(user_folder(root, Path::new("/elsewhere/a/b.eml")), None);
    }

    #[tokio::test]
    async fn test_watch() {
        let app = TestApp::new().await;
        let root = app.temp_dir.path().join("mailbox");
        let _watcher = watch(app.state.clone(), root).unwrap();
        let mut receiver = app.state.events.subscribe("nora@example.com");
        app.store("nora@example.com", "watched", "Subject: Hi\r\n\r\nBody")
            .await;
        let event = timeout(Duration::from_secs(10), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.added, vec!["watched".to_string()]);
    }
}
