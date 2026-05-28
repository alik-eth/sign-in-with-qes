//! Integration tests for the admin dashboard surface
//! (`/dashboard/api/admin/*`) introduced in v2.
//!
//! Today this covers the committee-status endpoint (`apps/web` Task 5,
//! `apps/dashboard` committee panel). The other admin endpoints
//! (`/admin/pending`, `/admin/clients/{id}/{approve,reject}`,
//! `/admin/accounts/lookup-by-pairwise`) predate this file and are
//! exercised via their consumers.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use serde_json::Value;
use sqlx::SqlitePool;
use tower::ServiceExt;

use siwq_api::committee::{MockCommitteeClient, TimeoutCommitteeClient};
use siwq_api::config::Config;
use siwq_api::dashboard::{dashboard_router, DashboardState};
use siwq_api::db;
use siwq_api::email::DevLogSender;
use siwq_api::operators;

/// Seed an operator session and return the `Cookie` header value.
async fn operator_cookie(db: &SqlitePool, email: &str) -> String {
    let session = operators::create_operator_session(db, email)
        .await
        .expect("seed an operator session");
    format!("siwq_operator_session={session}")
}

async fn json_body(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

/// `Config::for_test` seeds `admin_emails = ["admin@test"]`; the
/// non-admin email below is intentionally distinct.
const ADMIN_EMAIL: &str = "admin@test";
const NON_ADMIN_EMAIL: &str = "operator@test";

/// The committee-status endpoint returns the mock's canned 3-of-5 all-online
/// payload in the exact shape `apps/dashboard` parses.
#[tokio::test]
async fn committee_status_returns_mock_canned_payload() {
    let db = db::connect("sqlite::memory:").await.unwrap();
    let state = DashboardState {
        db: db.clone(),
        config: Arc::new(Config::for_test()),
        email: Arc::new(DevLogSender::new()),
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    };
    let router = dashboard_router(state);
    let cookie = operator_cookie(&db, ADMIN_EMAIL).await;

    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/dashboard/api/admin/committee/status")
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = json_body(resp).await;
    assert_eq!(body["committee_threshold"], serde_json::json!([3, 5]));
    let nodes = body["ciphernodes"].as_array().expect("ciphernodes array");
    assert_eq!(nodes.len(), 5);
    assert!(nodes.iter().all(|n| n["status"] == "online"));
    assert!(body["committee_pubkey_fingerprint"].is_null());
    assert!(body["last_successful_round_unix"].is_number());
}

/// With a configured committee pubkey, the response carries the dashboard
/// fingerprint (first 16 hex chars of `SHA-256(pubkey)`).
#[tokio::test]
async fn committee_status_includes_pubkey_fingerprint_when_configured() {
    let db = db::connect("sqlite::memory:").await.unwrap();
    // Deterministic 32-byte pubkey for the KAT — `01 02 ... 20`.
    let pubkey_hex: String = (1u8..=32).fold(String::new(), |mut acc, b| {
        acc.push_str(&format!("{b:02x}"));
        acc
    });
    let state = DashboardState {
        db: db.clone(),
        config: Arc::new(Config::for_test()),
        email: Arc::new(DevLogSender::new()),
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: Some(pubkey_hex.clone()),
    };
    let router = dashboard_router(state);
    let cookie = operator_cookie(&db, ADMIN_EMAIL).await;

    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/dashboard/api/admin/committee/status")
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = json_body(resp).await;
    let fp = body["committee_pubkey_fingerprint"]
        .as_str()
        .expect("fingerprint string");
    assert_eq!(fp.len(), 16);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
}

/// With the timeout committee the panel still renders — every node
/// flips to `offline` rather than the endpoint erroring out.
#[tokio::test]
async fn committee_status_with_timeout_committee_is_all_offline() {
    let db = db::connect("sqlite::memory:").await.unwrap();
    let state = DashboardState {
        db: db.clone(),
        config: Arc::new(Config::for_test()),
        email: Arc::new(DevLogSender::new()),
        committee: Arc::new(TimeoutCommitteeClient),
        committee_pubkey_hex: None,
    };
    let router = dashboard_router(state);
    let cookie = operator_cookie(&db, ADMIN_EMAIL).await;

    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/dashboard/api/admin/committee/status")
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = json_body(resp).await;
    let nodes = body["ciphernodes"].as_array().unwrap();
    assert!(nodes.iter().all(|n| n["status"] == "offline"));
}

/// Non-admin operators are rejected with `403`; unauthenticated requests
/// fall through to the `Operator` extractor's `401`.
#[tokio::test]
async fn committee_status_rejects_non_admin_and_anonymous() {
    let db = db::connect("sqlite::memory:").await.unwrap();
    let state = DashboardState {
        db: db.clone(),
        config: Arc::new(Config::for_test()),
        email: Arc::new(DevLogSender::new()),
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    };
    let router = dashboard_router(state);

    // Non-admin operator → 403.
    let cookie = operator_cookie(&db, NON_ADMIN_EMAIL).await;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/dashboard/api/admin/committee/status")
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // No cookie at all → 401.
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/dashboard/api/admin/committee/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
