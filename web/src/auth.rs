//! Signing in, sessions and the protections around them.
//!
//! Users sign in with the same address and password as in SMTP and IMAP,
//! checked by the [`AuthEngine`]. A session is a random token kept in a
//! cookie that scripts can't read, and stored in the database only as its
//! SHA-256, so that a copy of the database gives no session away.
//!
//! Every request that changes something must also carry the CSRF token of
//! its session in a header, which a form on another site can't set, and the
//! sign-in only takes JSON, which another site can't send without asking.
//! Failed sign-ins are counted by address and by client, to slow down
//! anyone guessing passwords.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use mailsis_utils::AuthEngine;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tracing::{info, warn};

use crate::app::{ApiError, SharedState};

/// Name of the cookie that holds the session token.
pub const COOKIE: &str = "mailsis_session";

/// Header that carries the CSRF token of the session.
pub const CSRF_HEADER: &str = "x-mailsis-csrf";

/// Days a session lasts after signing in.
const SESSION_DAYS: i64 = 30;

/// Window in which failed sign-ins are counted, in milliseconds.
const THROTTLE_WINDOW: i64 = 15 * 60 * 1000;

/// Failed sign-ins allowed for an address in a window.
const ADDRESS_FAILURES: u32 = 5;

/// Failed sign-ins allowed for a client in a window, higher than for an
/// address, as many people may share the address of a proxy.
const CLIENT_FAILURES: u32 = 50;

/// Most addresses and clients whose failures are remembered at once.
const THROTTLE_ENTRIES: usize = 10_000;

/// Longest address accepted, as in RFC 5321.
const ADDRESS_LENGTH: usize = 254;

/// Longest password accepted.
const PASSWORD_LENGTH: usize = 1024;

/// A signed-in user, taken from the session cookie of a request.
///
/// Requests other than `GET` and `HEAD` are refused unless they carry the
/// CSRF token of the session. The mailbox of the user is indexed before
/// the first request after the server starts is answered.
#[derive(Debug, Clone)]
pub struct Session {
    pub address: String,
    pub csrf: String,

    /// SHA-256 of the session token, as stored.
    token: String,
}

impl FromRequestParts<SharedState> for Session {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let token = cookie(&parts.headers, COOKIE).ok_or(ApiError::Unauthorized)?;
        let token = digest(&token);
        let database = state.mailbox.database();
        let row = sqlx::query(
            &database.sql("SELECT address, csrf, expires FROM sessions WHERE token = ?"),
        )
        .bind(&token)
        .fetch_optional(database.pool())
        .await?
        .ok_or(ApiError::Unauthorized)?;
        if row.try_get::<i64, _>("expires")? <= Utc::now().timestamp_millis() {
            sqlx::query(&database.sql("DELETE FROM sessions WHERE token = ?"))
                .bind(&token)
                .execute(database.pool())
                .await?;
            return Err(ApiError::Unauthorized);
        }
        let session = Session {
            address: row.try_get("address")?,
            csrf: row.try_get("csrf")?,
            token,
        };
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            let header = parts
                .headers
                .get(CSRF_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            if !constant_eq(header.as_bytes(), session.csrf.as_bytes()) {
                return Err(ApiError::Forbidden);
            }
        }

        // Index the mailbox of the user once after the server starts, so
        // that every request sees the emails stored while it was off
        state.events.ensure_synced(state, &session.address).await?;
        Ok(session)
    }
}

/// The address of the client of a request, when the server knows it.
pub struct ClientIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(address)| address.ip()),
        ))
    }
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

/// What the browser sends to sign in.
#[derive(Debug, Deserialize)]
pub struct SignIn {
    pub address: String,
    pub password: String,
}

/// The session, as the interface sees it.
#[derive(Debug, Serialize)]
pub struct SessionView {
    pub address: String,
    pub name: String,
    pub csrf: String,
}

/// Signs in with an address and a password, setting the session cookie.
pub async fn sign_in(
    State(state): State<SharedState>,
    ClientIp(client): ClientIp,
    Json(body): Json<SignIn>,
) -> Result<Response, ApiError> {
    let address = body.address.trim();
    if address.len() > ADDRESS_LENGTH
        || address.chars().any(char::is_whitespace)
        || !address
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
    {
        return Err(ApiError::BadRequest("address"));
    }
    if body.password.is_empty() || body.password.len() > PASSWORD_LENGTH {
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
    if state.auth.authenticate(address, &body.password).is_err() {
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
    let database = state.mailbox.database();
    sqlx::query(&database.sql("DELETE FROM sessions WHERE expires <= ?"))
        .bind(now)
        .execute(database.pool())
        .await?;
    sqlx::query(&database.sql(
        "INSERT INTO sessions (token, address, csrf, created, expires) VALUES (?, ?, ?, ?, ?)",
    ))
    .bind(digest(&token))
    .bind(address)
    .bind(&csrf)
    .bind(now)
    .bind(expires)
    .execute(database.pool())
    .await?;

    let name = profile_name(&state, address).await?;
    info!(address = %address, "Signed in");
    let cookie = session_cookie(&token, SESSION_DAYS * 24 * 60 * 60, state.secure);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(SessionView {
            address: address.to_string(),
            name,
            csrf,
        }),
    )
        .into_response())
}

/// Returns the session of the signed-in user.
pub async fn session(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Json<SessionView>, ApiError> {
    let name = profile_name(&state, &session.address).await?;
    Ok(Json(SessionView {
        address: session.address,
        name,
        csrf: session.csrf,
    }))
}

/// Signs out, ending the session and clearing its cookie.
pub async fn sign_out(
    State(state): State<SharedState>,
    session: Session,
) -> Result<Response, ApiError> {
    let database = state.mailbox.database();
    sqlx::query(&database.sql("DELETE FROM sessions WHERE token = ?"))
        .bind(&session.token)
        .execute(database.pool())
        .await?;
    info!(address = %session.address, "Signed out");
    let cookie = session_cookie("", 0, state.secure);
    Ok(([(header::SET_COOKIE, cookie)], Json(serde_json::json!({}))).into_response())
}

/// Returns the name of a user, creating their profile on first use with
/// a name made from their address.
pub async fn profile_name(state: &SharedState, address: &str) -> Result<String, ApiError> {
    let database = state.mailbox.database();
    let select = database.sql("SELECT name FROM profiles WHERE address = ?");
    if let Some(row) = sqlx::query(&select)
        .bind(address)
        .fetch_optional(database.pool())
        .await?
    {
        return Ok(row.try_get("name")?);
    }
    let name = name_from_address(address);
    let insert = sqlx::query(
        &database.sql("INSERT INTO profiles (address, name, created) VALUES (?, ?, ?)"),
    )
    .bind(address)
    .bind(&name)
    .bind(Utc::now().timestamp_millis())
    .execute(database.pool())
    .await;

    // Another request may have created the profile at the same time
    if insert.is_err() {
        if let Some(row) = sqlx::query(&select)
            .bind(address)
            .fetch_optional(database.pool())
            .await?
        {
            return Ok(row.try_get("name")?);
        }
        insert?;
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

/// Builds the session cookie, which scripts can't read and other sites
/// can't send, secure when the server is reached over HTTPS.
fn session_cookie(token: &str, max_age: i64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Returns the value of a cookie.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
        .filter(|value| !value.is_empty())
}

/// Returns 32 random bytes from the operating system, as hexadecimal.
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

/// Returns the SHA-256 of a value, as hexadecimal.
fn digest(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

/// Encodes bytes as lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Compares two values in a time that doesn't tell where they differ.
fn constant_eq(first: &[u8], second: &[u8]) -> bool {
    first.len() == second.len()
        && first
            .iter()
            .zip(second)
            .fold(0, |result, (a, b)| result | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::json;

    use super::*;
    use crate::app::tests::TestApp;

    #[tokio::test]
    async fn test_session_extractor() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;

        // A read needs only the cookie
        let (status, _, body) = app
            .request(Method::GET, "/api/session", &[("Cookie", &cookie)], None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let view: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(view["address"], "nora@example.com");
        assert_eq!(view["csrf"], csrf.as_str());

        // A change needs the CSRF token too
        let (status, _, _) = app
            .request(Method::DELETE, "/api/session", &[("Cookie", &cookie)], None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = app
            .request(
                Method::DELETE,
                "/api/session",
                &[("Cookie", &cookie), (CSRF_HEADER, "wrong")],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // An unknown token is refused
        let (status, _, _) = app
            .request(
                Method::GET,
                "/api/session",
                &[("Cookie", "mailsis_session=forged")],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_session_extractor_expired() {
        let app = TestApp::new().await;
        let (cookie, _) = app.sign_in("nora@example.com", "secret").await;
        let database = app.state.mailbox.database();
        sqlx::query("UPDATE sessions SET expires = 0")
            .execute(database.pool())
            .await
            .unwrap();
        let (status, _, _) = app
            .request(Method::GET, "/api/session", &[("Cookie", &cookie)], None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // The expired session is removed
        let row = sqlx::query("SELECT COUNT(*) FROM sessions")
            .fetch_one(database.pool())
            .await
            .unwrap();
        assert_eq!(row.try_get::<i64, _>(0).unwrap(), 0);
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
    async fn test_sign_in() {
        let app = TestApp::new().await;
        let (status, headers, body) = app
            .request(
                Method::POST,
                "/api/session",
                &[],
                Some(json!({ "address": " nora@example.com ", "password": "secret" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let cookie = &headers["set-cookie"];
        assert!(cookie.starts_with("mailsis_session="));
        assert!(cookie.contains("; HttpOnly"));
        assert!(cookie.contains("; SameSite=Strict"));
        assert!(!cookie.contains("; Secure"));
        let view: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(view["address"], "nora@example.com");
        assert_eq!(view["name"], "Nora");
        assert_eq!(view["csrf"].as_str().unwrap().len(), 64);

        // The token is stored only as its digest
        let token = cookie.split(';').next().unwrap().split('=').nth(1).unwrap();
        let row = sqlx::query("SELECT token FROM sessions")
            .fetch_one(app.state.mailbox.database().pool())
            .await
            .unwrap();
        let stored: String = row.try_get(0).unwrap();
        assert_ne!(stored, token);
        assert_eq!(stored, digest(token));
    }

    #[tokio::test]
    async fn test_sign_in_invalid() {
        let app = TestApp::new().await;
        let attempt =
            |address: &str, password: &str| json!({ "address": address, "password": password });
        for (body, code) in [
            (attempt("nora", "secret"), "address"),
            (attempt("@example.com", "secret"), "address"),
            (attempt("nora@", "secret"), "address"),
            (attempt("no ra@example.com", "secret"), "address"),
            (
                attempt(&format!("{}@x.com", "a".repeat(300)), "x"),
                "address",
            ),
            (attempt("nora@example.com", ""), "password"),
            (attempt("nora@example.com", &"x".repeat(2000)), "password"),
            (attempt("nora@example.com", "wrong"), "wrong"),
            (attempt("ravi@example.com", "secret"), "wrong"),
            (attempt("nobody@example.com", "secret"), "wrong"),
        ] {
            let (status, headers, response) = app
                .request(Method::POST, "/api/session", &[], Some(body))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(response, format!("{{\"error\":\"{code}\"}}"));
            assert!(!headers.contains_key("set-cookie"));
        }
    }

    #[tokio::test]
    async fn test_sign_in_throttled() {
        let app = TestApp::new().await;
        let body = json!({ "address": "nora@example.com", "password": "guess" });
        for _ in 0..ADDRESS_FAILURES {
            let (status, _, _) = app
                .request(Method::POST, "/api/session", &[], Some(body.clone()))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        // Even the right password is refused until the window passes
        let (status, _, response) = app
            .request(
                Method::POST,
                "/api/session",
                &[],
                Some(json!({ "address": "NORA@example.com", "password": "secret" })),
            )
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response, "{\"error\":\"throttled\"}");

        // Other addresses can still sign in from the same client
        app.sign_in("ravi@example.com", "other").await;
    }

    #[tokio::test]
    async fn test_sign_in_throttled_client() {
        let app = TestApp::new().await;
        let now = Utc::now().timestamp_millis();
        for _ in 0..CLIENT_FAILURES {
            app.state.throttle.fail("client:10.0.0.1", now);
        }
        let (status, _, _) = app
            .request(
                Method::POST,
                "/api/session",
                &[],
                Some(json!({ "address": "nora@example.com", "password": "secret" })),
            )
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn test_sign_in_requires_json() {
        let app = TestApp::new().await;
        let (status, _, _) = app
            .request(
                Method::POST,
                "/api/session",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn test_session() {
        let app = TestApp::new().await;
        let (cookie, _) = app.sign_in("nora@example.com", "secret").await;
        let database = app.state.mailbox.database();
        sqlx::query("UPDATE profiles SET name = 'Nora Vale'")
            .execute(database.pool())
            .await
            .unwrap();
        let (_, _, body) = app
            .request(Method::GET, "/api/session", &[("Cookie", &cookie)], None)
            .await;
        let view: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(view["name"], "Nora Vale");
    }

    #[tokio::test]
    async fn test_sign_out() {
        let app = TestApp::new().await;
        let (cookie, csrf) = app.sign_in("nora@example.com", "secret").await;
        let (other, _) = app.sign_in("nora@example.com", "secret").await;
        let (status, headers, _) = app
            .request(
                Method::DELETE,
                "/api/session",
                &[("Cookie", &cookie), (CSRF_HEADER, &csrf)],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers["set-cookie"].starts_with("mailsis_session=; "));
        assert!(headers["set-cookie"].contains("Max-Age=0"));
        let (status, _, _) = app
            .request(Method::GET, "/api/session", &[("Cookie", &cookie)], None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Other sessions of the same user go on
        let (status, _, _) = app
            .request(Method::GET, "/api/session", &[("Cookie", &other)], None)
            .await;
        assert_eq!(status, StatusCode::OK);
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
    fn test_session_cookie() {
        assert_eq!(
            session_cookie("abc", 60, false),
            "mailsis_session=abc; Path=/; HttpOnly; SameSite=Strict; Max-Age=60"
        );
        assert_eq!(
            session_cookie("abc", 60, true),
            "mailsis_session=abc; Path=/; HttpOnly; SameSite=Strict; Max-Age=60; Secure"
        );
    }

    #[test]
    fn test_cookie() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("theme=dark; a=1"));
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("mailsis_session=token"),
        );
        assert_eq!(cookie(&headers, COOKIE).as_deref(), Some("token"));
        assert_eq!(cookie(&headers, "a").as_deref(), Some("1"));
        assert_eq!(cookie(&headers, "missing"), None);
        headers.insert(header::COOKIE, HeaderValue::from_static("mailsis_session="));
        assert_eq!(cookie(&headers, COOKIE), None);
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
