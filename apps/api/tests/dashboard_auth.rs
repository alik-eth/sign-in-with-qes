//! Integration tests for the operator dashboard auth surface
//! ([`dashboard_router`]): magic-link request, the single-use callback that
//! starts an operator session, and the `whoami` probe.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use tower::ServiceExt;

use siwq_api::committee::MockCommitteeClient;
use siwq_api::config::Config;
use siwq_api::dashboard::{dashboard_router, DashboardState};
use siwq_api::db;
use siwq_api::email::DevLogSender;

/// A dashboard router over a fresh in-memory DB plus the handles a test
/// needs: the pool (to assert rows) and the capturing email sender (to read
/// the magic link back out).
struct Harness {
    router: Router,
    db: SqlitePool,
    sender: Arc<DevLogSender>,
}

async fn harness() -> Harness {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    let sender = Arc::new(DevLogSender::capturing());
    let state = DashboardState {
        db: db.clone(),
        config: Arc::new(Config::for_test()),
        email: sender.clone(),
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    };
    Harness {
        router: dashboard_router(state),
        db,
        sender,
    }
}

/// `POST /dashboard/auth/request` for `email`.
fn request_req(email: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/dashboard/auth/request")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "email": email }).to_string()))
        .unwrap()
}

/// `GET /dashboard/auth/callback?token=…`.
fn callback_req(token: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("/dashboard/auth/callback?token={token}"))
        .body(Body::empty())
        .unwrap()
}

async fn json_body(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

/// The `name=value` of the operator session cookie from a `Set-Cookie`.
fn session_cookie(resp: &Response) -> String {
    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .expect("a Set-Cookie header")
        .to_str()
        .unwrap();
    set_cookie
        .split(';')
        .next()
        .expect("a name=value pair")
        .to_string()
}

/// Request a magic link for `email` and return its token (read out of the
/// capturing dev sender).
async fn request_and_extract_token(h: &Harness, email: &str) -> String {
    let resp = h.router.clone().oneshot(request_req(email)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let captured = h.sender.captured();
    let link = captured.last().expect("a captured link");
    // "email|http://host/dashboard/auth/callback?token=TOKEN"
    link.rsplit("token=")
        .next()
        .expect("a token query param")
        .to_string()
}

/// `POST /dashboard/auth/request` mints a `magic_links` row and sends
/// exactly one link to the requested address.
#[tokio::test]
async fn request_mints_and_sends_a_magic_link() {
    let h = harness().await;

    let resp = h
        .router
        .clone()
        .oneshot(request_req("op@idp.test"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM magic_links WHERE email = ?")
        .bind("op@idp.test")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(count, 1, "exactly one magic-link row for the operator");

    let captured = h.sender.captured();
    assert_eq!(captured.len(), 1, "exactly one link sent");
    assert!(
        captured[0].starts_with("op@idp.test|"),
        "the link is addressed to the operator"
    );
    assert!(
        captured[0].contains("/dashboard/auth/callback?token="),
        "the link points at the callback"
    );
}

/// Following a magic link consumes it, starts an operator session, sets the
/// `siwq_operator_session` cookie, and redirects (302) into `/dashboard`.
#[tokio::test]
async fn callback_consumes_the_link_and_starts_a_session() {
    let h = harness().await;
    let token = request_and_extract_token(&h, "op@idp.test").await;

    let resp = h.router.clone().oneshot(callback_req(&token)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers().get("location").unwrap(), "/dashboard");

    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .expect("a Set-Cookie header")
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("siwq_operator_session="));
    assert!(set_cookie.contains("HttpOnly"));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operator_sessions WHERE email = ?")
        .bind("op@idp.test")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(count, 1, "an operator session row exists");
}

/// A magic link is single-use — a second callback with the same token does
/// not start another session.
#[tokio::test]
async fn a_magic_link_cannot_be_followed_twice() {
    let h = harness().await;
    let token = request_and_extract_token(&h, "op@idp.test").await;

    let first = h.router.clone().oneshot(callback_req(&token)).await.unwrap();
    assert_eq!(first.status(), StatusCode::FOUND);

    let second = h.router.clone().oneshot(callback_req(&token)).await.unwrap();
    assert_ne!(
        second.status(),
        StatusCode::FOUND,
        "a consumed magic link must not start a second session"
    );
}

/// An expired magic link is rejected.
#[tokio::test]
async fn an_expired_magic_link_is_rejected() {
    let h = harness().await;
    sqlx::query(
        "INSERT INTO magic_links (token, email, expires_at, consumed)
         VALUES (?, ?, datetime('now', '-3600 seconds'), 0)",
    )
    .bind("stale-token")
    .bind("op@idp.test")
    .execute(&h.db)
    .await
    .unwrap();

    let resp = h
        .router
        .clone()
        .oneshot(callback_req("stale-token"))
        .await
        .unwrap();
    assert_ne!(
        resp.status(),
        StatusCode::FOUND,
        "an expired magic link must not start a session"
    );
}

/// `GET /dashboard/api/whoami` returns the operator email for a valid
/// session, and `401` with no cookie.
#[tokio::test]
async fn whoami_needs_a_session() {
    let h = harness().await;

    let anon = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/whoami")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    let token = request_and_extract_token(&h, "op@idp.test").await;
    let cb = h.router.clone().oneshot(callback_req(&token)).await.unwrap();
    let cookie = session_cookie(&cb);

    let resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/whoami")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(json_body(resp).await["email"], "op@idp.test");
}

/// `POST /dashboard/auth/logout` ends the session — `whoami` then fails.
#[tokio::test]
async fn logout_ends_the_session() {
    let h = harness().await;
    let token = request_and_extract_token(&h, "op@idp.test").await;
    let cb = h.router.clone().oneshot(callback_req(&token)).await.unwrap();
    let cookie = session_cookie(&cb);

    let out = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/dashboard/auth/logout")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(out.status(), StatusCode::OK);

    let after = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/whoami")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        after.status(),
        StatusCode::UNAUTHORIZED,
        "the session must not survive logout"
    );
}
