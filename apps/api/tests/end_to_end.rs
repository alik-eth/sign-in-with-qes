//! End-to-end tests for the `siwq-api` verification backend.
//!
//! Exercises the real Longfellow verifier and the full `/auth/verify`
//! flow, including the "1 human = 1 account" registry guarantee.
//!
//! The proof is generated in-test from the committed witness/public
//! fixtures via the prover (a dev-only feature) so it always matches the
//! *current* circuit — the committed serialized proof goes stale every
//! time the circuit is regenerated.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

use siwq_api::config::Config;
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;
use siwq_api::{build_router, db, public_blob, registry, util};

/// Committed p7s test fixtures (TestAnchorA) — witness + public blob.
const WITNESS_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_witness.bin"
));
const PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_public.bin"
));

/// TestIssuerB QTSP root — a distinct CA the default trusted list does NOT
/// contain. Used to build a trusted list that rejects the TestAnchorA proof.
const TESTISSUER_B_ROOT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/testissuer-b-root.der"
));

/// A valid proof for the current circuit, generated once per test binary.
fn fixture_proof() -> &'static [u8] {
    static PROOF: OnceLock<Vec<u8>> = OnceLock::new();
    PROOF.get_or_init(|| {
        longfellow::p7s_zk::prove_v12(WITNESS_BLOB, PUBLIC_BLOB)
            .expect("prove fixture witness against current circuit")
    })
}

/// The verifier is expensive to build (circuit decode) — share one across
/// every test in the binary.
fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
}

async fn test_state() -> AppState {
    test_state_full(
        Config::for_test(),
        TrustedList::embedded_default().expect("build trusted list"),
    )
    .await
}

async fn test_state_trusting(trusted_list: TrustedList) -> AppState {
    test_state_full(Config::for_test(), trusted_list).await
}

async fn test_state_full(config: Config, trusted_list: TrustedList) -> AppState {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    AppState {
        verifier: test_verifier(),
        trusted_list: Arc::new(trusted_list),
        db,
        config: Arc::new(config),
    }
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

fn verify_request(challenge_id: &str) -> Request<Body> {
    let body = serde_json::json!({
        "challenge_id": challenge_id,
        "proof": util::b64_encode(fixture_proof()),
        "public_blob": util::b64_encode(PUBLIC_BLOB),
    })
    .to_string();
    Request::builder()
        .method("POST")
        .uri("/auth/verify")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// The verifier accepts a freshly-generated proof and extracts outputs.
#[tokio::test]
async fn verifier_accepts_fresh_proof() {
    let verifier = ProofVerifier::from_embedded_circuit().expect("build verifier");
    let outputs = verifier
        .verify(PUBLIC_BLOB, fixture_proof())
        .expect("a fresh proof must verify");
    assert_ne!(outputs.enroll_nullifier, [0u8; 32]);
}

/// Full flow: verify a proof end-to-end, then prove the registry enforces
/// a unique `enroll_nullifier` (the same human resolves to one account).
#[tokio::test]
#[ignore = "pre-2a verify flow; superseded by the OIDC /authorize flow — end_to_end.rs is replaced by oidc_flow.rs at task 9 (#38)"]
async fn full_flow_verifies_and_enforces_unique_enrollment() {
    let state = test_state().await;
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse fixture public blob");

    // Seed a challenge bound to the proof's nonce + context_hash.
    registry::insert_challenge(
        &state.db,
        "chal_one",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed challenge one");

    let app = build_router(state.clone());

    // First verification — creates a new account.
    let resp1 = app
        .clone()
        .oneshot(verify_request("chal_one"))
        .await
        .unwrap();
    assert_eq!(
        resp1.status(),
        StatusCode::OK,
        "first verify should succeed"
    );
    let v1 = json_body(resp1).await;
    assert_eq!(v1["is_new_account"], Value::Bool(true));
    let account_id = v1["account_id"].as_str().unwrap().to_string();
    let session_token = v1["session_token"].as_str().unwrap().to_string();

    // Second challenge, same human (same enroll_nullifier in the proof).
    registry::insert_challenge(
        &state.db,
        "chal_two",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed challenge two");

    let resp2 = app
        .clone()
        .oneshot(verify_request("chal_two"))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let v2 = json_body(resp2).await;
    assert_eq!(
        v2["is_new_account"],
        Value::Bool(false),
        "1 human = 1 account: a second proof must NOT create a new account"
    );
    assert_eq!(
        v2["account_id"].as_str().unwrap(),
        account_id,
        "the same enroll_nullifier must resolve to the same account"
    );

    // The issued session resolves.
    let session_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/session")
                .header("authorization", format!("Bearer {session_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_resp.status(), StatusCode::OK);
    let sv = json_body(session_resp).await;
    assert_eq!(sv["account_id"].as_str().unwrap(), account_id);
}

/// A consumed challenge cannot be reused.
#[tokio::test]
#[ignore = "pre-2a verify flow; superseded by the OIDC /authorize flow — end_to_end.rs is replaced by oidc_flow.rs at task 9 (#38)"]
async fn consumed_challenge_is_rejected_on_reuse() {
    let state = test_state().await;
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse fixture public blob");
    registry::insert_challenge(
        &state.db,
        "chal_once",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .unwrap();
    let app = build_router(state);

    let first = app
        .clone()
        .oneshot(verify_request("chal_once"))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let replay = app.oneshot(verify_request("chal_once")).await.unwrap();
    assert_eq!(
        replay.status(),
        StatusCode::CONFLICT,
        "a consumed challenge must not be replayable"
    );
}

/// A proof whose nonce does not match the issued challenge is rejected
/// before any cryptographic work.
#[tokio::test]
async fn mismatched_nonce_is_rejected() {
    let state = test_state().await;
    registry::insert_challenge(
        &state.db,
        "chal_bad",
        &[0x11u8; 32],
        "ctx",
        &[0x22u8; 32],
        300,
    )
    .await
    .unwrap();
    let app = build_router(state);

    let resp = app.oneshot(verify_request("chal_bad")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// A cryptographically VALID proof whose `issuer_pk` is not in the trusted
/// list is rejected with `403` — distinct from the `401` crypto-rejection.
///
/// The trusted list here contains only TestIssuerB, so the TestAnchorA
/// proof verifies (the ZK layer is satisfied) yet the issuer is untrusted.
#[tokio::test]
async fn untrusted_issuer_is_rejected_403() {
    let list = TrustedList::from_ders(&[("TestIssuerB QTSP Root", TESTISSUER_B_ROOT)], &[])
        .expect("build TestIssuerB-only trusted list");
    let state = test_state_trusting(list).await;
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse fixture public blob");
    registry::insert_challenge(
        &state.db,
        "chal_untrusted",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .unwrap();
    let app = build_router(state);

    let resp = app.oneshot(verify_request("chal_untrusted")).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "valid proof + untrusted issuer must be 403, not 401"
    );
    let body = json_body(resp).await;
    assert_eq!(body["error"], "issuer not trusted");
}

/// In `SIWQ_DEV` mode, `/auth/challenge` returns the fixed fixture nonce +
/// context (with a fresh, unique `challenge_id` each call).
#[tokio::test]
async fn dev_mode_challenge_is_fixture_bound() {
    let mut config = Config::for_test();
    config.dev_mode = true;
    config.dev_nonce = Some(vec![0xABu8; 32]);
    config.dev_context = Some("siwq-dev-fixture-context".to_string());
    let state = test_state_full(config, TrustedList::embedded_default().unwrap()).await;
    let app = build_router(state);

    let expected_nonce = util::b64_encode(&[0xABu8; 32]);
    let mut seen_ids = std::collections::HashSet::new();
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

/// Task #18 regression — two logins for the SAME `enroll_nullifier` must
/// resolve to ONE account. Run directly against an on-disk SQLite **file**
/// (the in-memory `full_flow` test already covers `:memory:`; the live bug
/// surfaced on a file-backed DB, so the file path is the one to pin).
#[tokio::test]
#[ignore = "pre-2a verify flow; superseded by the OIDC /authorize flow — end_to_end.rs is replaced by oidc_flow.rs at task 9 (#38)"]
async fn register_or_login_same_nullifier_is_one_account_on_file_db() {
    let path = std::env::temp_dir().join(format!("siwq-t18-{}.db", util::random_hex(8)));
    let url = format!("sqlite://{}", path.display());
    let db = db::connect(&url).await.expect("open file db");

    let nullifier = [0x42u8; 32];
    let issuer = [0x04u8; 65];

    let one = registry::register_or_login(&db, &nullifier, &issuer)
        .await
        .expect("first login");
    assert!(one.is_new_account, "run 1 → new account");

    let two = registry::register_or_login(&db, &nullifier, &issuer)
        .await
        .expect("second login must NOT error");
    assert!(
        !two.is_new_account,
        "run 2 with the same enroll_nullifier must NOT be a new account"
    );
    assert_eq!(
        two.account_id, one.account_id,
        "the same enroll_nullifier must resolve to the same account"
    );

    drop(db);
    let _ = std::fs::remove_file(&path);
}

/// Task #18 — faithful reproduction of the #8 harness flow end-to-end
/// through the router: SIWQ_DEV `/auth/challenge` → `/auth/verify`, twice,
/// against an on-disk SQLite **file**, the same fixture both times. The
/// live "1 human = 1 account" path must hold on a file DB exactly as the
/// in-memory `full_flow` test asserts it does in `:memory:`.
#[tokio::test]
#[ignore = "pre-2a verify flow; superseded by the OIDC /authorize flow — end_to_end.rs is replaced by oidc_flow.rs at task 9 (#38)"]
async fn dev_mode_two_verifies_file_db_is_one_account() {
    let path = std::env::temp_dir().join(format!("siwq-t18e2e-{}.db", util::random_hex(8)));
    let url = format!("sqlite://{}", path.display());
    let db = db::connect(&url).await.expect("open file db");

    // SIWQ_DEV with the committed fixture's baked nonce (0xAA×32) + context.
    let mut config = Config::for_test();
    config.dev_mode = true;
    config.dev_nonce = Some(vec![0xAAu8; 32]);
    config.dev_context = Some("0x".to_string());
    let state = AppState {
        verifier: test_verifier(),
        trusted_list: Arc::new(TrustedList::embedded_default().unwrap()),
        db,
        config: Arc::new(config),
    };
    let app = build_router(state);

    // One full login: dev `/auth/challenge` → `/auth/verify` of the fixture.
    async fn login(app: &axum::Router) -> Value {
        let ch = app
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
        assert_eq!(ch.status(), StatusCode::OK, "/auth/challenge");
        let cid = json_body(ch).await["challenge_id"]
            .as_str()
            .unwrap()
            .to_string();
        let resp = app.clone().oneshot(verify_request(&cid)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "/auth/verify must accept");
        json_body(resp).await
    }

    let v1 = login(&app).await;
    assert_eq!(
        v1["is_new_account"],
        Value::Bool(true),
        "run 1 → a new account"
    );
    let account_id = v1["account_id"].as_str().unwrap().to_string();

    let v2 = login(&app).await;
    assert_eq!(
        v2["is_new_account"],
        Value::Bool(false),
        "run 2, same human → must NOT create a new account (file-DB Sybil guard)"
    );
    assert_eq!(
        v2["account_id"].as_str().unwrap(),
        account_id,
        "run 2 → the same account as run 1"
    );

    let _ = std::fs::remove_file(&path);
}

/// Health endpoint responds.
#[tokio::test]
async fn healthz_responds_ok() {
    let state = test_state().await;
    let app = build_router(state);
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
}
