//! Integration tests for the operator dashboard client-CRUD API
//! (`/dashboard/api/clients`) — create, list, edit, rotate-secret, the
//! per-operator ownership boundary, and the re-review-on-edit rule.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use tower::ServiceExt;

use siwq_api::clients;
use siwq_api::config::Config;
use siwq_api::dashboard::{dashboard_router, DashboardState};
use siwq_api::db;
use siwq_api::email::DevLogSender;
use siwq_api::operators;

async fn harness() -> (Router, SqlitePool) {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    let state = DashboardState {
        db: db.clone(),
        config: Arc::new(Config::for_test()),
        email: Arc::new(DevLogSender::new()),
    };
    (dashboard_router(state), db)
}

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

/// `POST /dashboard/api/clients` — returns `(status, body)`.
async fn create_client(
    router: &Router,
    cookie: &str,
    client_name: &str,
    redirect_uris: &[&str],
    confidential: bool,
) -> (StatusCode, Value) {
    let body = json!({
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "confidential": confidential,
    });
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/dashboard/api/clients")
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, json_body(resp).await)
}

/// `POST /dashboard/api/clients` with an explicit JSON body — returns
/// `(status, body)`.
async fn create_client_raw(router: &Router, cookie: &str, body: Value) -> (StatusCode, Value) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/dashboard/api/clients")
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, json_body(resp).await)
}

/// Read a relying party's `status` straight from the database.
async fn client_status(db: &SqlitePool, client_id: &str) -> String {
    sqlx::query_scalar("SELECT status FROM relying_parties WHERE client_id = ?")
        .bind(client_id)
        .fetch_one(db)
        .await
        .expect("the client row exists")
}

/// A created public client is `pending`, owned by the operator, and carries
/// no `client_secret`.
#[tokio::test]
async fn create_public_client_is_pending_with_no_secret() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, body) =
        create_client(&router, &cookie, "Public RP", &["https://rp.test/cb"], false).await;
    assert_eq!(status, StatusCode::CREATED);

    let client_id = body["client_id"].as_str().expect("a client_id");
    assert!(
        body.get("client_secret").is_none() || body["client_secret"].is_null(),
        "a public client has no secret"
    );

    let (st, operator): (String, String) =
        sqlx::query_as("SELECT status, operator_email FROM relying_parties WHERE client_id = ?")
            .bind(client_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(st, "pending");
    assert_eq!(operator, "op-a@idp.test");
}

/// A confidential client is created with a `client_secret`, returned once.
#[tokio::test]
async fn create_confidential_client_returns_a_secret() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, body) =
        create_client(&router, &cookie, "Confidential RP", &["https://rp.test/cb"], true).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        body["client_secret"].as_str().is_some_and(|s| !s.is_empty()),
        "a confidential client is handed a secret at creation"
    );
}

/// `GET /dashboard/api/clients` lists only the calling operator's clients.
#[tokio::test]
async fn list_shows_only_the_callers_clients() {
    let (router, db) = harness().await;
    let cookie_a = operator_cookie(&db, "op-a@idp.test").await;
    let cookie_b = operator_cookie(&db, "op-b@idp.test").await;

    create_client(&router, &cookie_a, "A-one", &["https://a.test/1"], false).await;
    create_client(&router, &cookie_a, "A-two", &["https://a.test/2"], false).await;
    create_client(&router, &cookie_b, "B-one", &["https://b.test/1"], false).await;

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/clients")
                .header("cookie", &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let clients = body.as_array().expect("a JSON array of clients");
    assert_eq!(clients.len(), 2, "operator A sees exactly their two clients");
    for c in clients {
        assert!(c["client_name"].as_str().unwrap().starts_with("A-"));
    }
}

/// `PATCH` updates a client the operator owns.
#[tokio::test]
async fn patch_updates_a_clients_name() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    let (_, body) = create_client(&router, &cookie, "Old Name", &["https://rp.test/cb"], false).await;
    let client_id = body["client_id"].as_str().unwrap().to_string();

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/dashboard/api/clients/{client_id}"))
                .header("cookie", &cookie)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "client_name": "New Name" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let name: String =
        sqlx::query_scalar("SELECT client_name FROM relying_parties WHERE client_id = ?")
            .bind(&client_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(name, "New Name");
}

/// Editing another operator's client is a `404` — the row is invisible.
#[tokio::test]
async fn patch_another_operators_client_is_404() {
    let (router, db) = harness().await;
    let cookie_a = operator_cookie(&db, "op-a@idp.test").await;
    let cookie_b = operator_cookie(&db, "op-b@idp.test").await;
    let (_, body) =
        create_client(&router, &cookie_a, "A's client", &["https://a.test/cb"], false).await;
    let client_id = body["client_id"].as_str().unwrap().to_string();

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/dashboard/api/clients/{client_id}"))
                .header("cookie", &cookie_b)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "client_name": "hijacked" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// Editing a sensitive field on an *approved* client reverts it to
/// `pending` for re-review.
#[tokio::test]
async fn editing_a_sensitive_field_reverts_an_approved_client_to_pending() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    let (_, body) = create_client(&router, &cookie, "RP", &["https://rp.test/cb"], false).await;
    let client_id = body["client_id"].as_str().unwrap().to_string();

    // Admin-approve it directly (the admin API arrives in Task 5).
    sqlx::query("UPDATE relying_parties SET status = 'approved' WHERE client_id = ?")
        .bind(&client_id)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(client_status(&db, &client_id).await, "approved");

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/dashboard/api/clients/{client_id}"))
                .header("cookie", &cookie)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "client_name": "Renamed RP" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        client_status(&db, &client_id).await,
        "pending",
        "a sensitive edit must send an approved client back for re-review"
    );
}

/// Rotating the secret issues a fresh secret and does **not** change status.
#[tokio::test]
async fn rotate_secret_issues_a_new_secret_without_changing_status() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    let (_, created) =
        create_client(&router, &cookie, "RP", &["https://rp.test/cb"], true).await;
    let client_id = created["client_id"].as_str().unwrap().to_string();
    let original_secret = created["client_secret"].as_str().unwrap().to_string();

    sqlx::query("UPDATE relying_parties SET status = 'approved' WHERE client_id = ?")
        .bind(&client_id)
        .execute(&db)
        .await
        .unwrap();

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/dashboard/api/clients/{client_id}/rotate-secret"))
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rotated = json_body(resp).await;
    let new_secret = rotated["client_secret"].as_str().expect("a new secret");
    assert_ne!(new_secret, original_secret, "the secret must actually change");

    assert_eq!(
        client_status(&db, &client_id).await,
        "approved",
        "rotating the secret must not trigger re-review"
    );
}

// ---------------------------------------------------------------------------
// Admin approval API — Task 5.
// ---------------------------------------------------------------------------

/// An admin (email in `SIWQ_ADMIN_EMAILS`) sees every `pending` client,
/// across all operators.
#[tokio::test]
async fn admin_sees_the_pending_queue_across_operators() {
    let (router, db) = harness().await;
    let cookie_a = operator_cookie(&db, "op-a@idp.test").await;
    let cookie_b = operator_cookie(&db, "op-b@idp.test").await;
    create_client(&router, &cookie_a, "A RP", &["https://a.test/cb"], false).await;
    create_client(&router, &cookie_b, "B RP", &["https://b.test/cb"], false).await;

    // `Config::for_test()` lists `admin@test` in `admin_emails`.
    let admin = operator_cookie(&db, "admin@test").await;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/admin/pending")
                .header("cookie", &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(
        body.as_array().expect("a JSON array").len(),
        2,
        "the admin sees both operators' pending clients"
    );
}

/// A non-admin operator is forbidden (`403`) from the pending queue.
#[tokio::test]
async fn a_non_admin_operator_cannot_see_the_pending_queue() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/admin/pending")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// Admin approve flips a client to `approved`.
#[tokio::test]
async fn admin_approve_sets_status_approved() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    let (_, body) = create_client(&router, &cookie, "RP", &["https://rp.test/cb"], false).await;
    let client_id = body["client_id"].as_str().unwrap().to_string();

    let admin = operator_cookie(&db, "admin@test").await;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/dashboard/api/admin/clients/{client_id}/approve"))
                .header("cookie", &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(client_status(&db, &client_id).await, "approved");
}

/// Admin reject flips a client to `rejected` and records the reason.
#[tokio::test]
async fn admin_reject_sets_status_and_records_the_reason() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    let (_, body) = create_client(&router, &cookie, "RP", &["https://rp.test/cb"], false).await;
    let client_id = body["client_id"].as_str().unwrap().to_string();

    let admin = operator_cookie(&db, "admin@test").await;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/dashboard/api/admin/clients/{client_id}/reject"))
                .header("cookie", &admin)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "reason": "redirect_uris must be HTTPS" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(client_status(&db, &client_id).await, "rejected");

    let reason: Option<String> =
        sqlx::query_scalar("SELECT rejection_reason FROM relying_parties WHERE client_id = ?")
            .bind(&client_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("redirect_uris must be HTTPS"));
}

// ---------------------------------------------------------------------------
// Verification mode — 3a Task 4.
// ---------------------------------------------------------------------------

/// Creating a client with `mode:"privacy"` records it, and `is_privacy()`
/// reflects it.
#[tokio::test]
async fn create_client_with_privacy_mode_records_it() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, body) = create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Privacy RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
            "mode": "privacy",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let client_id = body["client_id"].as_str().expect("a client_id");

    let mode: String = sqlx::query_scalar("SELECT mode FROM relying_parties WHERE client_id = ?")
        .bind(client_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(mode, "privacy");

    let rp = clients::get_client(&db, client_id)
        .await
        .unwrap()
        .expect("the client exists");
    assert!(rp.is_privacy(), "is_privacy() is true for a privacy client");
}

/// Omitting `mode` defaults the client to `regular`.
#[tokio::test]
async fn create_client_defaults_to_regular_mode() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, body) = create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Default RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let client_id = body["client_id"].as_str().expect("a client_id");

    let mode: String = sqlx::query_scalar("SELECT mode FROM relying_parties WHERE client_id = ?")
        .bind(client_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(mode, "regular", "mode defaults to regular");

    let rp = clients::get_client(&db, client_id)
        .await
        .unwrap()
        .expect("the client exists");
    assert!(!rp.is_privacy(), "is_privacy() is false for a regular client");
}

/// An unrecognized `mode` value is rejected with `400`.
#[tokio::test]
async fn create_client_rejects_an_invalid_mode() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, _) = create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Bad RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
            "mode": "surveillance",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// Proof-of-Adulthood require_adulthood — 3b Task 5.
// ---------------------------------------------------------------------------

/// Creating a client with `require_adulthood:true` records it, the create-view
/// surfaces it, and `requires_adulthood()` reflects it.
#[tokio::test]
async fn create_client_with_require_adulthood_records_it() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, body) = create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Adult RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
            "require_adulthood": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let client_id = body["client_id"].as_str().expect("a client_id");

    let raw: bool =
        sqlx::query_scalar("SELECT require_adulthood FROM relying_parties WHERE client_id = ?")
            .bind(client_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(raw, "require_adulthood column is set");

    let rp = clients::get_client(&db, client_id)
        .await
        .unwrap()
        .expect("the client exists");
    assert!(
        rp.requires_adulthood(),
        "requires_adulthood() is true for an adulthood client",
    );
}

/// Omitting `require_adulthood` defaults the client to `false`.
#[tokio::test]
async fn create_client_defaults_require_adulthood_to_false() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (status, body) = create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Plain RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let client_id = body["client_id"].as_str().expect("a client_id");

    let raw: bool =
        sqlx::query_scalar("SELECT require_adulthood FROM relying_parties WHERE client_id = ?")
            .bind(client_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(!raw, "require_adulthood defaults to false");

    let rp = clients::get_client(&db, client_id)
        .await
        .unwrap()
        .expect("the client exists");
    assert!(
        !rp.requires_adulthood(),
        "requires_adulthood() is false for a plain client",
    );
}

/// `require_adulthood` is **immutable** — `PATCH` ignores it (the field is
/// not on the edit body), and a sensitive edit that reverts the client to
/// `pending` still preserves the original `require_adulthood` value.
#[tokio::test]
async fn require_adulthood_is_immutable_through_patch() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    let (_, body) = create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Adult RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
            "require_adulthood": true,
        }),
    )
    .await;
    let client_id = body["client_id"].as_str().unwrap().to_string();

    // A PATCH that tries to flip require_adulthood is silently ignored —
    // it is not on the edit body's serde shape.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/dashboard/api/clients/{client_id}"))
                .header("cookie", &cookie)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "client_name": "Renamed Adult RP",
                        "require_adulthood": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let still: bool =
        sqlx::query_scalar("SELECT require_adulthood FROM relying_parties WHERE client_id = ?")
            .bind(&client_id)
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(still, "require_adulthood survived the PATCH");
}

/// The dashboard client view surfaces `require_adulthood` so the operator
/// console can render the adulthood badge.
#[tokio::test]
async fn list_view_exposes_require_adulthood() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;

    create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Adult RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
            "require_adulthood": true,
        }),
    )
    .await;

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/clients")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let entry = body
        .as_array()
        .expect("a JSON array")
        .iter()
        .find(|c| c["client_name"] == "Adult RP")
        .expect("the adulthood client appears in the list");
    assert_eq!(
        entry["require_adulthood"], true,
        "the client view exposes require_adulthood",
    );
}

/// The admin pending-queue view surfaces `require_adulthood` so an admin
/// reviewer can see at a glance which clients are gated on adulthood.
#[tokio::test]
async fn admin_pending_view_exposes_require_adulthood() {
    let (router, db) = harness().await;
    let cookie = operator_cookie(&db, "op-a@idp.test").await;
    create_client_raw(
        &router,
        &cookie,
        json!({
            "client_name": "Adult Pending RP",
            "redirect_uris": ["https://rp.test/cb"],
            "confidential": false,
            "require_adulthood": true,
        }),
    )
    .await;

    let admin = operator_cookie(&db, "admin@test").await;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/api/admin/pending")
                .header("cookie", &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let entry = body
        .as_array()
        .expect("a JSON array")
        .iter()
        .find(|c| c["client_name"] == "Adult Pending RP")
        .expect("the adulthood client is in the pending queue");
    assert_eq!(
        entry["require_adulthood"], true,
        "the admin view exposes require_adulthood",
    );
}
