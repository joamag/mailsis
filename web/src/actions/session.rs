//! The session of the user: signing in and out, and the cookie and the
//! CSRF token that every request is checked by.
//!
//! The token of a session is kept in a cookie that scripts can't read and
//! other sites can't send. Every request that changes something must also
//! carry the CSRF token of its session in a header, which a form on another
//! site can't set, and the sign-in only takes JSON, which another site
//! can't send without asking.

use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::{
    app::{ApiError, SharedState},
    services::auth::{self, constant_eq, profile_name, SESSION_DAYS},
};

/// Name of the cookie that holds the session token.
pub const COOKIE: &str = "mailsis_session";

/// Header that carries the CSRF token of the session.
pub const CSRF_HEADER: &str = "x-mailsis-csrf";

/// Header where proxies add the address of the client they forward.
const FORWARDED_FOR: &str = "x-forwarded-for";

/// Header where a proxy tells the protocol its client used.
const FORWARDED_PROTO: &str = "x-forwarded-proto";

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
        let record = auth::session_of(state, &token).await?;
        let session = Session {
            address: record.address,
            csrf: record.csrf,
            token: record.token,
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

/// The address of the client of a request, when the server knows it, as
/// forwarded by a trusted proxy in front of the server.
pub struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<SharedState> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(peer(parts).map(|peer| {
            client_of(peer, &parts.headers, &state.proxies)
        })))
    }
}

/// Whether a request reached the server over HTTPS: always when the server
/// serves HTTPS itself, and when a trusted proxy in front of it says so.
pub struct Secure(pub bool);

impl FromRequestParts<SharedState> for Secure {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let proxied = peer(parts).is_some_and(|peer| state.proxies.contains(&peer));
        let https = parts
            .headers
            .get(FORWARDED_PROTO)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"));
        Ok(Secure(state.secure || (proxied && https)))
    }
}

/// Returns the address that the connection of a request comes from, an IPv4
/// one written as such even when the server listens on IPv6 as well.
fn peer(parts: &Parts) -> Option<IpAddr> {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip().to_canonical())
}

/// Returns the client of a request whose connection comes from `peer`:
/// when `peer` is a trusted proxy, the last address of `X-Forwarded-For`
/// that isn't one too, as anyone else could write the addresses before it,
/// and `peer` itself otherwise.
fn client_of(peer: IpAddr, headers: &HeaderMap, proxies: &[IpAddr]) -> IpAddr {
    if !proxies.contains(&peer) {
        return peer;
    }
    let forwarded: Vec<&str> = headers
        .get_all(FORWARDED_FOR)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .collect();
    for address in forwarded.iter().rev() {
        match address
            .trim()
            .parse()
            .map(|address: IpAddr| address.to_canonical())
        {
            Ok(address) if proxies.contains(&address) => continue,
            Ok(address) => return address,
            Err(_) => return peer,
        }
    }
    peer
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
    Secure(secure): Secure,
    Json(body): Json<SignIn>,
) -> Result<Response, ApiError> {
    let signed = auth::sign_in(&state, &body.address, &body.password, client).await?;
    let cookie = session_cookie(&signed.token, SESSION_DAYS * 24 * 60 * 60, secure);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(SessionView {
            address: signed.address,
            name: signed.name,
            csrf: signed.csrf,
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
    Secure(secure): Secure,
    session: Session,
) -> Result<Response, ApiError> {
    auth::sign_out(&state, &session.address, &session.token).await?;
    let cookie = session_cookie("", 0, secure);
    Ok(([(header::SET_COOKIE, cookie)], Json(serde_json::json!({}))).into_response())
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

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use chrono::Utc;
    use serde_json::json;
    use sqlx::Row;

    use super::*;
    use crate::{
        app::tests::TestApp,
        services::auth::{digest, ADDRESS_FAILURES, CLIENT_FAILURES},
    };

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
    fn test_peer() {
        let (mut parts, ()) = axum::http::Request::new(()).into_parts();
        assert_eq!(peer(&parts), None);
        for (address, expected) in [
            ("[::ffff:127.0.0.1]:5000", "127.0.0.1"),
            ("127.0.0.1:5000", "127.0.0.1"),
            ("[::1]:5000", "::1"),
        ] {
            let address: SocketAddr = address.parse().unwrap();
            parts.extensions.insert(ConnectInfo(address));
            assert_eq!(peer(&parts), Some(expected.parse().unwrap()));
        }
    }

    #[test]
    fn test_client_of() {
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "10.0.0.2".parse().unwrap();
        let headers = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(FORWARDED_FOR, HeaderValue::from_str(value).unwrap());
            }
            headers
        };
        let forwarded = headers(&["198.51.100.7, 203.0.113.9"]);

        // Only a trusted proxy is believed, and only for what it added
        assert_eq!(client_of(other, &forwarded, &[proxy]), other);
        assert_eq!(
            client_of(proxy, &forwarded, &[proxy]),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_of(
                proxy,
                &headers(&["198.51.100.7", "10.0.0.2"]),
                &[proxy, other]
            ),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );

        // An IPv4 address counts the same however the proxy writes it
        assert_eq!(
            client_of(
                proxy,
                &headers(&["::ffff:203.0.113.9, ::ffff:10.0.0.2"]),
                &[proxy, other]
            ),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );

        // Without a client to read, the proxy is the client
        assert_eq!(client_of(proxy, &HeaderMap::new(), &[proxy]), proxy);
        assert_eq!(client_of(proxy, &headers(&["10.0.0.1"]), &[proxy]), proxy);
        assert_eq!(
            client_of(proxy, &headers(&["198.51.100.7, unknown"]), &[proxy]),
            proxy
        );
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
    async fn test_sign_in_behind_proxy() {
        /// Signs in Nora through a proxy, for the client `client`, over HTTPS.
        async fn sign_in(
            app: &TestApp,
            client: &str,
        ) -> (
            StatusCode,
            std::collections::HashMap<String, String>,
            String,
        ) {
            app.request(
                Method::POST,
                "/api/session",
                &[(FORWARDED_FOR, client), (FORWARDED_PROTO, "https")],
                Some(json!({ "address": "nora@example.com", "password": "secret" })),
            )
            .await
        }

        // A proxy that isn't trusted is taken for the client, and its headers ignored
        let app = TestApp::new().await;
        let (status, headers, _) = sign_in(&app, "203.0.113.9").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers["set-cookie"].contains("; Secure"));

        // A trusted one tells the client and that it used HTTPS
        let app = TestApp::with(|state| state.proxies = vec!["10.0.0.1".parse().unwrap()]).await;
        let (status, headers, _) = sign_in(&app, "203.0.113.9").await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers["set-cookie"].contains("; Secure"));

        // Its clients are throttled each on their own
        let now = Utc::now().timestamp_millis();
        for _ in 0..CLIENT_FAILURES {
            app.state.throttle.fail("client:203.0.113.9", now);
        }
        let (status, _, _) = sign_in(&app, "203.0.113.9").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let (status, _, _) = sign_in(&app, "198.51.100.7").await;
        assert_eq!(status, StatusCode::OK);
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
}
