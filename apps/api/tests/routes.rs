//! Integration tests for the non-OIDC HTTP routes ([`build_router`]):
//! liveness and the QES freshness-challenge endpoint.
//!
//! The OpenID Connect surface is covered by `oidc_flow.rs`,
//! `oidc_authorize.rs`, and `oidc_token.rs`.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::Value;
use tower::ServiceExt;

use siwq_api::config::Config;
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;
use siwq_api::{build_router, db, util};

/// The verifier is expensive to build (circuit decode) — share one across
/// the binary. These routes never verify a proof, but `AppState` needs it.
fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
}

/// Build the non-OIDC router over a fresh in-memory database.
async fn router_with(config: Config) -> Router {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    build_router(AppState {
        verifier: test_verifier(),
        trusted_list: Arc::new(TrustedList::embedded_default().expect("build trusted list")),
        db,
        config: Arc::new(config),
    })
}

async fn json_body(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

/// `GET /healthz` is a liveness probe.
#[tokio::test]
async fn healthz_responds_ok() {
    let app = router_with(Config::for_test()).await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "siwq-api");
}

/// In `SIWQ_DEV` mode, `POST /auth/challenge` returns the fixed fixture
/// nonce + context, with a fresh, unique `challenge_id` each call.
#[tokio::test]
async fn dev_mode_challenge_is_fixture_bound() {
    let mut config = Config::for_test();
    config.dev_mode = true;
    config.dev_nonce = Some(vec![0xABu8; 32]);
    config.dev_context = Some("siwq-dev-fixture-context".to_string());
    let app = router_with(config).await;

    let expected_nonce = util::b64_encode(&[0xABu8; 32]);
    let mut seen_ids = HashSet::new();
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/challenge")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = json_body(resp).await;
        assert_eq!(
            v["nonce"].as_str().unwrap(),
            expected_nonce,
            "dev mode must return the fixed fixture nonce"
        );
        assert_eq!(v["context"].as_str().unwrap(), "siwq-dev-fixture-context");
        assert!(
            seen_ids.insert(v["challenge_id"].as_str().unwrap().to_string()),
            "each dev challenge must still get a unique challenge_id"
        );
    }
}

/// In `SIWQ_DEV` mode the dev RP's `redirect_uri` target answers `200`, so
/// the post-proof `window.location.assign` browser navigation completes
/// cleanly onto a real page rather than a 404.
#[tokio::test]
async fn dev_rp_callback_responds_in_dev_mode() {
    let mut config = Config::for_test();
    config.dev_mode = true;
    let app = router_with(config).await;

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/dev-rp/callback")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

/// The dev RP callback route exists **only** under `SIWQ_DEV` — outside dev
/// mode it is absent (`404`), never reachable in production.
#[tokio::test]
async fn dev_rp_callback_is_absent_without_dev_mode() {
    // `Config::for_test()` has `dev_mode = false`.
    let app = router_with(Config::for_test()).await;

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/dev-rp/callback")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
