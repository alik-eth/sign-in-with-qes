//! Integration tests for the 2b user-consent flow: first-login consent,
//! the `/authorize/consent` decision endpoint, and consent being remembered
//! so a returning user skips the screen.
//!
//! The proof is generated in-test from the committed fixtures via the prover
//! (a dev-only feature) so it always matches the current circuit.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::Value;
use tower::ServiceExt;

use siwq_api::committee::MockCommitteeClient;
use siwq_api::config::Config;
use siwq_api::oidc::jwt::OidcKeys;
use siwq_api::oidc::{self, OidcState};
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;
use siwq_api::{challenges, clients, db, public_blob, util};

/// Committed p7s test fixtures (TestAnchorA) — witness + public blob.
const WITNESS_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_witness.bin"
));
const PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_public.bin"
));

/// RFC 7636 Appendix B known-answer PKCE pair.
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A fixed P-256 PKCS#8 signing key (`openssl genpkey`) — test-only.
const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

/// The verifier is expensive to build (circuit decode) — share one.
fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
}

/// A valid proof for the current circuit, generated once per test binary.
fn fixture_proof() -> &'static [u8] {
    static PROOF: OnceLock<Vec<u8>> = OnceLock::new();
    PROOF
        .get_or_init(|| {
            longfellow::p7s_zk::prove_v12(WITNESS_BLOB, PUBLIC_BLOB)
                .expect("prove the fixture witness against the current circuit")
        })
        .as_slice()
}

async fn test_state() -> OidcState {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    let app = AppState {
        verifier: test_verifier(),
        trusted_list: Arc::new(TrustedList::embedded_default().expect("build trusted list")),
        db,
        config: Arc::new(Config::for_test()),
    };
    clients::register_client(
        &app.db,
        "rp-1",
        "Consent Test RP",
        &["https://rp.test/cb".to_string()],
        None,
    )
    .await
    .expect("register the test relying party");
    let keys = Arc::new(
        OidcKeys::from_pem(TEST_SIGNING_KEY_PEM, "http://localhost:8787").expect("load key"),
    );
    OidcState {
        app,
        keys,
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    }
}

async fn json_body(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Seed a QES freshness challenge bound to the fixture proof.
async fn seed_challenge(state: &OidcState, challenge_id: &str) {
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse the fixture public blob");
    challenges::insert_challenge(
        &state.app.db,
        challenge_id,
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");
}

/// `POST /authorize/verify` — submit the fixture proof.
async fn submit_proof(app: Router, challenge_id: &str) -> Response {
    let body = serde_json::json!({
        "client_id": "rp-1",
        "redirect_uri": "https://rp.test/cb",
        "state": "rp-state",
        "nonce": "oidc-nonce",
        "code_challenge": PKCE_CHALLENGE,
        "challenge_id": challenge_id,
        "proof": util::b64_encode(fixture_proof()),
        "public_blob": util::b64_encode(PUBLIC_BLOB),
    })
    .to_string();
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/authorize/verify")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// `POST /authorize/consent` — submit a consent decision.
async fn post_consent(app: Router, ticket: &str, decision: &str) -> Response {
    let body = serde_json::json!({ "ticket": ticket, "decision": decision }).to_string();
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/authorize/consent")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// The first login to an RP requires consent — `/authorize/verify` returns
/// `consent_required` with a ticket and mints no code; submitting `allow`
/// then completes the login with a real authorization code.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn first_login_requires_consent_then_allow_mints_a_code() {
    let state = test_state().await;
    seed_challenge(&state, "chal-1").await;
    let app = oidc::router(state.clone());

    // First submission: a verified proof, but no prior consent.
    let resp = submit_proof(app.clone(), "chal-1").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["consent_required"], true);
    assert_eq!(body["client_name"], "Consent Test RP");
    let ticket = body["ticket"]
        .as_str()
        .filter(|t| !t.is_empty())
        .expect("a consent ticket")
        .to_string();

    // No authorization code is minted before consent is given.
    let codes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM authorization_codes")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(codes, 0, "no code is minted before consent");
    let tickets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM consent_tickets")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(tickets, 1, "the verified context is stashed as a ticket");

    // Allow → a redirect target carrying a fresh authorization code.
    let consent = post_consent(app, &ticket, "allow").await;
    assert_eq!(consent.status(), StatusCode::OK);
    let to = json_body(consent).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    assert!(to.starts_with("https://rp.test/cb?"));
    assert!(query_param(&to, "code").is_some(), "allow mints a code: {to}");
    assert_eq!(query_param(&to, "state").as_deref(), Some("rp-state"));

    let consents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM consents")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(consents, 1, "consent is recorded for the (user, RP)");
}

/// A returning user — one who already consented to this RP — skips the
/// consent screen: `/authorize/verify` returns a code redirect directly.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn a_returning_user_skips_the_consent_screen() {
    let state = test_state().await;
    seed_challenge(&state, "chal-1").await;
    seed_challenge(&state, "chal-2").await;
    let app = oidc::router(state.clone());

    // First login — through the consent screen.
    let ticket = json_body(submit_proof(app.clone(), "chal-1").await).await["ticket"]
        .as_str()
        .expect("a consent ticket")
        .to_string();
    let allow = post_consent(app.clone(), &ticket, "allow").await;
    assert_eq!(allow.status(), StatusCode::OK);

    // Second login — same human, same RP — goes straight to a code.
    let resp = submit_proof(app, "chal-2").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert!(
        body.get("consent_required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            == false,
        "a returning user is not shown the consent screen again"
    );
    let to = body["redirect_to"]
        .as_str()
        .expect("a redirect_to on the returning login")
        .to_string();
    assert!(
        query_param(&to, "code").is_some(),
        "the returning login mints a code directly: {to}"
    );
}

/// Denying consent redirects to the RP with `error=access_denied` and mints
/// no code.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn consent_deny_redirects_with_access_denied() {
    let state = test_state().await;
    seed_challenge(&state, "chal-1").await;
    let app = oidc::router(state.clone());

    let ticket = json_body(submit_proof(app.clone(), "chal-1").await).await["ticket"]
        .as_str()
        .expect("a consent ticket")
        .to_string();

    let deny = post_consent(app, &ticket, "deny").await;
    assert_eq!(deny.status(), StatusCode::OK);
    let to = json_body(deny).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    assert_eq!(query_param(&to, "error").as_deref(), Some("access_denied"));
    assert!(query_param(&to, "code").is_none(), "deny mints no code");

    let consents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM consents")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(consents, 0, "a denied decision records no consent");
}

/// A consent ticket is single-use — replaying it is rejected.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn a_replayed_consent_ticket_is_rejected() {
    let state = test_state().await;
    seed_challenge(&state, "chal-1").await;
    let app = oidc::router(state.clone());

    let ticket = json_body(submit_proof(app.clone(), "chal-1").await).await["ticket"]
        .as_str()
        .expect("a consent ticket")
        .to_string();

    assert_eq!(
        post_consent(app.clone(), &ticket, "allow").await.status(),
        StatusCode::OK
    );
    let replay = post_consent(app, &ticket, "allow").await;
    assert_eq!(
        replay.status(),
        StatusCode::BAD_REQUEST,
        "a consumed consent ticket must not be redeemable again"
    );
}

/// An expired consent ticket is rejected.
#[tokio::test]
async fn an_expired_consent_ticket_is_rejected() {
    let state = test_state().await;
    let app = oidc::router(state.clone());

    // The ticket carries the v2 persisted-state envelope:
    // `{"pairwise_sub":...}` (no rp_state).
    let persisted_state = serde_json::json!({ "pairwise_sub": "stale-sub" }).to_string();
    sqlx::query(
        "INSERT INTO consent_tickets
            (ticket, account_id, client_id, redirect_uri, state, nonce,
             code_challenge, expires_at, consumed)
         VALUES (?, ?, 'rp-1', 'https://rp.test/cb', ?, NULL, ?,
                 datetime('now', '-600 seconds'), 0)",
    )
    .bind("stale-ticket")
    .bind(&[0u8; 32][..])
    .bind(&persisted_state)
    .bind(PKCE_CHALLENGE)
    .execute(&state.app.db)
    .await
    .unwrap();

    let resp = post_consent(app, "stale-ticket", "allow").await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "an expired consent ticket must be rejected"
    );
}
