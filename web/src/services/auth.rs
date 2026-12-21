//! Signing in and the sessions, and the protections around them.
//!
//! Users sign in with the same address and password as in SMTP and IMAP,
//! checked by the [`AuthEngine`]. A session is a random token, stored in
//! the database only as its SHA-256, so that a copy of the database gives
//! no session away. Failed sign-ins are counted by address and by client,
//! to slow down anyone guessing passwords.

use std::{collections::HashMap, net::IpAddr, sync::Mutex};

use chrono::Utc;
use mailsis_utils::AuthEngine;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{
    app::{ApiError, SharedState},
    data::SessionRecord,
};

/// Days a session lasts after signing in.
pub const SESSION_DAYS: i64 = 30;

/// Window in which failed sign-ins are counted, in milliseconds.
const THROTTLE_WINDOW: i64 = 15 * 60 * 1000;

/// Failed sign-ins allowed for an address in a window.
pub const ADDRESS_FAILURES: u32 = 5;

/// Failed sign-ins allowed for a client in a window, higher than for an
/// address, as many people may share the address of a proxy.
pub const CLIENT_FAILURES: u32 = 50;

/// Most addresses and clients whose failures are remembered at once.
const THROTTLE_ENTRIES: usize = 10_000;

/// Longest address accepted, as in RFC 5321.
const ADDRESS_LENGTH: usize = 254;

/// Longest password accepted.
const PASSWORD_LENGTH: usize = 1024;

/// A session opened by signing in, with the token for its cookie, given
/// out once and kept only as its digest.
#[derive(Debug, Clone)]
pub struct SignedIn {
    pub address: String,
    pub name: String,
    pub csrf: String,
    pub token: String,
}

/// Signs in with an address and a password, from a client when it is
/// known, opening a session.
pub async fn sign_in(
    state: &SharedState,
    address: &str,
    password: &str,
    client: Option<IpAddr>,
) -> Result<SignedIn, ApiError> {
    let address = address.trim();
    if address.len() > ADDRESS_LENGTH
        || address.chars().any(char::is_whitespace)
        || !address
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
    {
        return Err(ApiError::BadRequest("address"));
    }
    if password.is_empty() || password.len() > PASSWORD_LENGTH {
        return Err(ApiError::BadRequest("password"));
    }

    let now = Utc::now().timestamp_millis();
    let address_key = format!("address:{}", address.to_lowercase());
    let client_key = client.map(|client| format!("client:{client}"));
    let throttled = !state.throttle.allowed(&address_key, ADDRESS_FAILURES, now)
        || client_key
            .as_ref()
            .is_some_and(|key| !state.throttle.allowed(key, CLIENT_FAILURES, now));
    if throttled {
        warn!(address = %address, "Sign-in throttled");
        return Err(ApiError::TooManyRequests);
    }
    if state.auth.authenticate(address, password).is_err() {
        warn!(address = %address, "Sign-in failed");
        state.throttle.fail(&address_key, now);
        if let Some(key) = &client_key {
            state.throttle.fail(key, now);
        }
        return Err(ApiError::BadRequest("wrong"));
    }
    state.throttle.clear(&address_key);

    let token = random_token();
    let csrf = random_token();
    let expires = now + SESSION_DAYS * 24 * 60 * 60 * 1000;
    let credential = credential(state, &token, address).ok_or(ApiError::BadRequest("wrong"))?;
    state.data.sessions.delete_expired(now).await?;
    state
        .data
        .sessions
        .create(&SessionRecord {
            token: digest(&token),
            address: address.to_string(),
            csrf: csrf.clone(),
            credential,
            created: now,
            expires,
        })
        .await?;

    let name = profile_name(state, address).await?;
    info!(address = %address, "Signed in");
    Ok(SignedIn {
        address: address.to_string(),
        name,
        csrf,
        token,
    })
}

/// Returns the session of a token, and ends it when it expired, when its
/// user is gone, or when the credentials of its user changed since.
pub async fn session_of(state: &SharedState, token: &str) -> Result<SessionRecord, ApiError> {
    let digested = digest(token);
    let record = state
        .data
        .sessions
        .find(&digested)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let current = credential(state, token, &record.address)
        .is_some_and(|credential| constant_eq(credential.as_bytes(), record.credential.as_bytes()));
    if record.expires <= Utc::now().timestamp_millis() || !current {
        state.data.sessions.delete(&digested).await?;
        return Err(ApiError::Unauthorized);
    }
    Ok(record)
}

/// Returns the digest of a session token with the fingerprint of the
/// credentials of `address`, or nothing when the user is gone, so that a
/// copy of the database, without the tokens, tells nothing of them.
fn credential(state: &SharedState, token: &str, address: &str) -> Option<String> {
    let fingerprint = state.auth.fingerprint(address).ok().flatten()?;
    Some(digest(&format!("{token}:{fingerprint}")))
}

/// Ends the session of `address`, by the digest of its token.
pub async fn sign_out(state: &SharedState, address: &str, token: &str) -> Result<(), ApiError> {
    state.data.sessions.delete(token).await?;
    info!(address = %address, "Signed out");
    Ok(())
}

/// Counts failed sign-ins in a window of time, by key.
#[derive(Debug, Default)]
pub struct Throttle {
    /// Key to the number of failures and the start of their window.
    failures: Mutex<HashMap<String, (u32, i64)>>,
}

impl Throttle {
    /// Tells whether `key` may try again, having failed less than `limit`
    /// times in the current window.
    pub fn allowed(&self, key: &str, limit: u32, now: i64) -> bool {
        let failures = self.failures.lock().unwrap();
        match failures.get(key) {
            Some((count, start)) if now - start < THROTTLE_WINDOW => *count < limit,
            _ => true,
        }
    }

    /// Records a failure of `key`, forgetting the oldest keys when too
    /// many are remembered.
    pub fn fail(&self, key: &str, now: i64) {
        let mut failures = self.failures.lock().unwrap();
        if failures.len() >= THROTTLE_ENTRIES && !failures.contains_key(key) {
            failures.retain(|_, (_, start)| now - *start < THROTTLE_WINDOW);
            if failures.len() >= THROTTLE_ENTRIES {
                if let Some(oldest) = failures
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(key, _)| key.clone())
                {
                    failures.remove(&oldest);
                }
            }
        }
        let entry = failures.entry(key.to_string()).or_insert((0, now));
        if now - entry.1 >= THROTTLE_WINDOW {
            *entry = (0, now);
        }
        entry.0 += 1;
    }

    /// Forgets the failures of `key`.
    pub fn clear(&self, key: &str) {
        self.failures.lock().unwrap().remove(key);
    }

    /// Returns how many keys are remembered.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.failures.lock().unwrap().len()
    }
}

/// Returns the name of a user, creating their profile on first use with
/// a name made from their address.
pub async fn profile_name(state: &SharedState, address: &str) -> Result<String, ApiError> {
    let profiles = &state.data.profiles;
    if let Some(name) = profiles.name(address).await? {
        return Ok(name);
    }
    let name = name_from_address(address);
    let created = profiles
        .create(address, &name, Utc::now().timestamp_millis())
        .await;

    // Read the profile again, as another request may have created it at the same time
    if created.is_err() {
        if let Some(name) = profiles.name(address).await? {
            return Ok(name);
        }
        created?;
    }
    Ok(name)
}

/// Makes a name from the local part of an address, so that
/// `nora.vale@example.com` is `Nora Vale`.
pub fn name_from_address(address: &str) -> String {
    let local = address.split('@').next().unwrap_or_default();
    let name = local
        .split(['.', '_', '-', '+'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().chain(chars).collect::<String>(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    if name.is_empty() {
        address.to_string()
    } else {
        name
    }
}

/// Returns 32 random bytes from the operating system, as hexadecimal.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

/// Returns the SHA-256 of a value, as hexadecimal.
pub fn digest(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

/// Encodes bytes as lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Compares two values in a time that doesn't tell where they differ.
pub fn constant_eq(first: &[u8], second: &[u8]) -> bool {
    first.len() == second.len()
        && first
            .iter()
            .zip(second)
            .fold(0, |result, (a, b)| result | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use sqlx::Row;

    use super::*;
    use crate::app::tests::TestApp;

    #[tokio::test]
    async fn test_sign_in() {
        let app = TestApp::new().await;
        let signed = sign_in(&app.state, " nora@example.com ", "secret", None)
            .await
            .unwrap();
        assert_eq!(signed.address, "nora@example.com");
        assert_eq!(signed.name, "Nora");
        assert_eq!(signed.token.len(), 64);

        // The session is kept by the digest of its token only
        let record = session_of(&app.state, &signed.token).await.unwrap();
        assert_eq!(record.token, digest(&signed.token));
        assert_eq!(record.csrf, signed.csrf);
    }

    #[tokio::test]
    async fn test_sign_in_throttled() {
        let app = TestApp::new().await;
        let client = Some("10.0.0.2".parse().unwrap());
        for _ in 0..ADDRESS_FAILURES {
            assert!(matches!(
                sign_in(&app.state, "nora@example.com", "guess", client).await,
                Err(ApiError::BadRequest("wrong"))
            ));
        }
        assert!(matches!(
            sign_in(&app.state, "nora@example.com", "secret", client).await,
            Err(ApiError::TooManyRequests)
        ));
    }

    #[tokio::test]
    async fn test_session_of() {
        let app = TestApp::new().await;
        let signed = sign_in(&app.state, "nora@example.com", "secret", None)
            .await
            .unwrap();
        assert!(matches!(
            session_of(&app.state, "forged").await,
            Err(ApiError::Unauthorized)
        ));

        // An expired session is ended as it is found
        sqlx::query("UPDATE sessions SET expires = 0")
            .execute(app.state.mailbox.database().pool())
            .await
            .unwrap();
        assert!(matches!(
            session_of(&app.state, &signed.token).await,
            Err(ApiError::Unauthorized)
        ));
        let row = sqlx::query("SELECT COUNT(*) FROM sessions")
            .fetch_one(app.state.mailbox.database().pool())
            .await
            .unwrap();
        assert_eq!(row.try_get::<i64, _>(0).unwrap(), 0);
    }

    #[tokio::test]
    async fn test_session_of_changed() {
        let app = TestApp::new().await;
        let signed = sign_in(&app.state, "nora@example.com", "secret", None)
            .await
            .unwrap();
        assert!(session_of(&app.state, &signed.token).await.is_ok());

        // A session opened before the password changed is ended
        sqlx::query("UPDATE sessions SET credential = 'older'")
            .execute(app.state.mailbox.database().pool())
            .await
            .unwrap();
        assert!(matches!(
            session_of(&app.state, &signed.token).await,
            Err(ApiError::Unauthorized)
        ));
        assert!(app
            .state
            .data
            .sessions
            .find(&digest(&signed.token))
            .await
            .unwrap()
            .is_none());

        // And so is one of a user who is gone
        app.state
            .data
            .sessions
            .create(&SessionRecord {
                token: digest("gone"),
                address: "gone@example.com".to_string(),
                csrf: "csrf".to_string(),
                credential: "any".to_string(),
                created: 0,
                expires: i64::MAX,
            })
            .await
            .unwrap();
        assert!(matches!(
            session_of(&app.state, "gone").await,
            Err(ApiError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn test_credential() {
        let app = TestApp::new().await;
        let first = credential(&app.state, "a", "nora@example.com").unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(
            credential(&app.state, "a", "nora@example.com").unwrap(),
            first
        );
        assert_ne!(
            credential(&app.state, "b", "nora@example.com").unwrap(),
            first
        );
        assert_ne!(
            credential(&app.state, "a", "ravi@example.com").unwrap(),
            first
        );
        assert_eq!(credential(&app.state, "a", "gone@example.com"), None);
    }

    #[tokio::test]
    async fn test_sign_out() {
        let app = TestApp::new().await;
        let signed = sign_in(&app.state, "nora@example.com", "secret", None)
            .await
            .unwrap();

        sign_out(&app.state, "nora@example.com", &digest(&signed.token))
            .await
            .unwrap();

        assert!(session_of(&app.state, &signed.token).await.is_err());
    }

    #[test]
    fn test_throttle() {
        let throttle = Throttle::default();
        for _ in 0..3 {
            assert!(throttle.allowed("a", 3, 1000));
            throttle.fail("a", 1000);
        }
        assert!(!throttle.allowed("a", 3, 1000));
        assert!(throttle.allowed("b", 3, 1000));

        // The window passes, and the count starts again
        assert!(throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));
        throttle.fail("a", 1000 + THROTTLE_WINDOW);
        assert!(throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));

        throttle.fail("a", 1000 + THROTTLE_WINDOW);
        throttle.fail("a", 1000 + THROTTLE_WINDOW);
        assert!(!throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));
        throttle.clear("a");
        assert!(throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));
    }

    #[test]
    fn test_throttle_bounded() {
        let throttle = Throttle::default();
        for index in 0..THROTTLE_ENTRIES {
            throttle.fail(&index.to_string(), index as i64);
        }
        assert_eq!(throttle.len(), THROTTLE_ENTRIES);

        // The oldest key is forgotten for a new one
        throttle.fail("new", THROTTLE_ENTRIES as i64);
        assert_eq!(throttle.len(), THROTTLE_ENTRIES);
        assert!(throttle.allowed("0", 1, THROTTLE_ENTRIES as i64));
        assert!(!throttle.allowed("new", 1, THROTTLE_ENTRIES as i64));

        // Expired keys are dropped first
        throttle.fail("later", THROTTLE_WINDOW * 10);
        assert_eq!(throttle.len(), 1);
    }

    #[tokio::test]
    async fn test_profile_name() {
        let app = TestApp::new().await;
        assert_eq!(
            profile_name(&app.state, "nora.vale@example.com")
                .await
                .unwrap(),
            "Nora Vale"
        );
        let database = app.state.mailbox.database();
        sqlx::query("UPDATE profiles SET name = 'N. Vale'")
            .execute(database.pool())
            .await
            .unwrap();
        assert_eq!(
            profile_name(&app.state, "nora.vale@example.com")
                .await
                .unwrap(),
            "N. Vale"
        );
    }

    #[tokio::test]
    async fn test_profile_name_concurrent() {
        let app = TestApp::new().await;
        let state = &app.state;
        let names = futures_join(state).await;
        assert!(names.iter().all(|name| name == "Lena Okafor"));
        let row = sqlx::query("SELECT COUNT(*) FROM profiles")
            .fetch_one(state.mailbox.database().pool())
            .await
            .unwrap();
        assert_eq!(row.try_get::<i64, _>(0).unwrap(), 1);
    }

    /// Creates the same profile from eight requests at once.
    async fn futures_join(state: &SharedState) -> Vec<String> {
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let state = state.clone();
                tokio::spawn(async move {
                    profile_name(&state, "lena.okafor@example.com")
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut names = Vec::new();
        for task in tasks {
            names.push(task.await.unwrap());
        }
        names
    }

    #[test]
    fn test_name_from_address() {
        assert_eq!(name_from_address("nora@example.com"), "Nora");
        assert_eq!(name_from_address("nora.vale@example.com"), "Nora Vale");
        assert_eq!(name_from_address("tomás_reis-2@x"), "Tomás Reis 2");
        assert_eq!(name_from_address("...@example.com"), "...@example.com");
    }

    #[test]
    fn test_random_token() {
        let first = random_token();
        assert_eq!(first.len(), 64);
        assert!(first.chars().all(|char| char.is_ascii_hexdigit()));
        assert_ne!(first, random_token());
    }

    #[test]
    fn test_digest() {
        assert_eq!(
            digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_constant_eq() {
        assert!(constant_eq(b"abc", b"abc"));
        assert!(!constant_eq(b"abc", b"abd"));
        assert!(!constant_eq(b"abc", b"ab"));
        assert!(constant_eq(b"", b""));
    }
}
