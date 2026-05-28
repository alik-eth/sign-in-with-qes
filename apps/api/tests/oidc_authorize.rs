//! Integration tests for the OIDC `/authorize` endpoint and the
//! relying-party registry, driven through the real `oidc::router`.
//!
//! The proof-submission test generates a fresh p7s proof from the committed
//! witness/public fixtures via the prover (a dev-only feature) so it always
//! matches the *current* circuit.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use tower::ServiceExt;

use siwq_api::committee::MockCommitteeClient;
use siwq_api::config::Config;
use siwq_api::oidc::jwt::OidcKeys;
use siwq_api::oidc::{self, codes, OidcState};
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

/// TestIssuerB QTSP root — a CA the default trusted list does NOT contain.
/// Builds a trusted list under which the TestAnchorA proof still verifies
/// cryptographically, but its issuer is untrusted.
const TESTISSUER_B_ROOT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/testissuer-b-root.der"
));

/// RFC 7636 Appendix B known-answer PKCE pair.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A fixed P-256 PKCS#8 signing key (`openssl genpkey`) — test-only.
const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

/// The verifier is expensive to build (circuit decode) — share one across
/// every test in the binary.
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
    test_state_with_trusted_list(TrustedList::embedded_default().expect("build trusted list")).await
}

/// Build test state with a caller-supplied trusted list — for exercising the
/// untrusted-issuer rejection path.
async fn test_state_with_trusted_list(trusted_list: TrustedList) -> OidcState {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    let app = AppState {
        verifier: test_verifier(),
        trusted_list: Arc::new(trusted_list),
        db,
        config: Arc::new(Config::for_test()),
    };
    let keys = Arc::new(
        OidcKeys::from_pem(TEST_SIGNING_KEY_PEM, "http://localhost:8787")
            .expect("load the test signing key"),
    );
    OidcState {
        app,
        keys,
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    }
}

async fn register_test_rp(state: &OidcState, client_id: &str, name: &str, redirect: &str) {
    clients::register_client(
        &state.app.db,
        client_id,
        name,
        &[redirect.to_string()],
        None,
    )
    .await
    .expect("register the test relying party");
}

/// Force a registered client's review `status` (`pending` / `rejected` /
/// `approved`).
async fn set_client_status(state: &OidcState, client_id: &str, status: &str) {
    sqlx::query("UPDATE relying_parties SET status = ? WHERE client_id = ?")
        .bind(status)
        .bind(client_id)
        .execute(&state.app.db)
        .await
        .expect("set the client status");
}

/// Percent-encode a query-parameter value.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Build a `/authorize` request URI from key/value query params.
fn authorize_uri(params: &[(&str, &str)]) -> String {
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect();
    format!("/authorize?{}", query.join("&"))
}

async fn send_get(app: Router, uri: &str) -> Response {
    app.oneshot(
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap()
}

fn location(resp: &Response) -> Option<String> {
    resp.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
}

async fn body_string(resp: Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    String::from_utf8(bytes.to_vec()).expect("body is utf-8")
}

async fn json_body(resp: Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

/// Read a single query parameter out of a URL.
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

/// An unknown `client_id` is a hard `400` error — never a redirect, because
/// the request's `redirect_uri` belongs to no verified client.
#[tokio::test]
async fn unknown_client_id_is_a_hard_error_with_no_redirect() {
    let state = test_state().await;
    let app = oidc::router(state);
    let uri = authorize_uri(&[
        ("client_id", "ghost-client"),
        ("redirect_uri", "https://rp.test/cb"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "s1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = send_get(app, &uri).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        location(&resp).is_none(),
        "an unknown client must not trigger a redirect"
    );
}

/// A `redirect_uri` that is not in the client's registered allowlist is a
/// hard `400` error — never a redirect (the open-redirect guard).
#[tokio::test]
async fn unregistered_redirect_uri_is_a_hard_error_with_no_redirect() {
    let state = test_state().await;
    register_test_rp(&state, "rp-1", "RP One", "https://rp.test/cb").await;
    let app = oidc::router(state);
    let uri = authorize_uri(&[
        ("client_id", "rp-1"),
        ("redirect_uri", "https://evil.test/steal"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "s1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = send_get(app, &uri).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        location(&resp).is_none(),
        "an unregistered redirect_uri must never be redirected to"
    );
}

/// A valid request missing `code_challenge` (PKCE is mandatory) redirects
/// to the registered `redirect_uri` with `error=invalid_request` and the
/// echoed `state`.
#[tokio::test]
async fn missing_code_challenge_redirects_with_invalid_request() {
    let state = test_state().await;
    register_test_rp(&state, "rp-1", "RP One", "https://rp.test/cb").await;
    let app = oidc::router(state);
    let uri = authorize_uri(&[
        ("client_id", "rp-1"),
        ("redirect_uri", "https://rp.test/cb"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "the-state-9"),
        ("code_challenge_method", "S256"),
    ]);
    let resp = send_get(app, &uri).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = location(&resp).expect("a redirect Location header");
    assert!(
        loc.starts_with("https://rp.test/cb?"),
        "the redirect must target the registered URI: {loc}"
    );
    assert_eq!(
        query_param(&loc, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(query_param(&loc, "state").as_deref(), Some("the-state-9"));
}

/// A fully valid request serves the QES login UI (`200`) with the resolved
/// relying-party name available to the page.
#[tokio::test]
async fn a_valid_request_serves_the_login_ui_with_the_client_name() {
    let state = test_state().await;
    register_test_rp(&state, "rp-1", "Acme Relying Party", "https://rp.test/cb").await;
    let app = oidc::router(state);
    let uri = authorize_uri(&[
        ("client_id", "rp-1"),
        ("redirect_uri", "https://rp.test/cb"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "s1"),
        ("nonce", "n1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = send_get(app, &uri).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(
        body.contains("Acme Relying Party"),
        "the login page must name the relying party"
    );
    assert!(
        body.contains("siwq-oidc-context"),
        "the page must carry the OIDC context island"
    );
}

/// Submitting a verified v16 proof for a valid `/authorize` session yields a
/// `200` whose `redirect_to` carries a fresh `code` and the echoed `state`;
/// the code resolves via `consume_code` and carries the OIDC `nonce`.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn submitting_a_verified_proof_redirects_with_an_authorization_code() {
    let state = test_state().await;
    register_test_rp(&state, "rp-1", "RP One", "https://rp.test/cb").await;

    // Seed the QES freshness challenge bound to the fixture proof.
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse the fixture public blob");
    challenges::insert_challenge(
        &state.app.db,
        "chal-authz-1",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");

    let app = oidc::router(state.clone());
    let resp = submit_proof(app.clone(), "chal-authz-1").await;
    assert_eq!(resp.status(), StatusCode::OK);

    // First login to this RP → the consent screen; allow it to obtain the
    // relying-party redirect target carrying the authorization code.
    let ticket = json_body(resp).await["ticket"]
        .as_str()
        .expect("a consent ticket on the first login")
        .to_string();
    let consent = post_consent(app, &ticket, "allow").await;
    assert_eq!(consent.status(), StatusCode::OK);
    let to = json_body(consent).await["redirect_to"]
        .as_str()
        .expect("a redirect_to field")
        .to_string();
    assert!(
        to.starts_with("https://rp.test/cb?"),
        "redirect_to must target the registered URI: {to}"
    );
    assert_eq!(query_param(&to, "state").as_deref(), Some("the-rp-state"));

    let code = query_param(&to, "code").expect("an authorization code in redirect_to");
    let consumed = codes::consume_code(&state.app.db, &code, "rp-1", PKCE_VERIFIER)
        .await
        .expect("the minted code must resolve via consume_code");
    assert_eq!(
        consumed.nonce.as_deref(),
        Some("the-oidc-nonce"),
        "the authorization code carries the OIDC nonce"
    );
}

// ---------------------------------------------------------------------------
// Negative proof-submission tests (#42) — POST /authorize/verify rejections.
// ---------------------------------------------------------------------------

/// POST a fixture-proof submission to `/authorize/verify` for the standard
/// test relying party, binding the QES `challenge_id`.
async fn submit_proof(app: Router, challenge_id: &str) -> Response {
    let body = serde_json::json!({
        "client_id": "rp-1",
        "redirect_uri": "https://rp.test/cb",
        "state": "the-rp-state",
        "nonce": "the-oidc-nonce",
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
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// POST a consent decision (`allow` / `deny`) to `/authorize/consent`.
async fn post_consent(app: Router, ticket: &str, decision: &str) -> Response {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/authorize/consent")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "ticket": ticket, "decision": decision }).to_string(),
            ))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// Assert a denied proof submission: `200` whose `redirect_to` carries
/// `error=access_denied` and no `code` — the verdict for any
/// post-validation authentication failure.
async fn assert_access_denied_redirect(resp: Response) {
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a denied submission responds 200 with a redirect target"
    );
    let to = json_body(resp).await["redirect_to"]
        .as_str()
        .expect("a redirect_to field")
        .to_string();
    assert!(
        to.starts_with("https://rp.test/cb?"),
        "redirect_to must target the registered URI: {to}"
    );
    assert_eq!(
        query_param(&to, "error").as_deref(),
        Some("access_denied"),
        "a denied submission carries error=access_denied"
    );
    assert!(
        query_param(&to, "code").is_none(),
        "a denied submission must never mint an authorization code"
    );
}

/// A cryptographically valid proof whose issuer is not in the trusted list is
/// denied — `302 error=access_denied`, never an authorization code. The
/// off-circuit anchor check is load-bearing: a self-signed cert yields a
/// perfectly valid ZK proof.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn an_untrusted_issuer_is_denied() {
    // A trusted list containing only TestIssuerB: the TestAnchorA proof
    // verifies cryptographically, but its issuer is untrusted.
    let list = TrustedList::from_ders(&[("TestIssuerB QTSP Root", TESTISSUER_B_ROOT)], &[])
        .expect("build the TestIssuerB-only trusted list");
    let state = test_state_with_trusted_list(list).await;
    register_test_rp(&state, "rp-1", "RP One", "https://rp.test/cb").await;

    let public = public_blob::parse(PUBLIC_BLOB).expect("parse the fixture public blob");
    challenges::insert_challenge(
        &state.app.db,
        "chal-untrusted",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");

    let resp = submit_proof(oidc::router(state), "chal-untrusted").await;
    assert_access_denied_redirect(resp).await;
}

/// A proof whose nonce does not match the bound QES challenge is denied — the
/// freshness binding is enforced before any account is touched.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn a_mismatched_nonce_is_denied() {
    let state = test_state().await;
    register_test_rp(&state, "rp-1", "RP One", "https://rp.test/cb").await;

    let public = public_blob::parse(PUBLIC_BLOB).expect("parse the fixture public blob");
    // Seed the challenge with a nonce that is NOT the fixture proof's.
    let wrong_nonce = [0x11u8; 32];
    assert_ne!(
        wrong_nonce.as_slice(),
        public.nonce.as_slice(),
        "the wrong nonce must genuinely differ from the fixture's"
    );
    challenges::insert_challenge(
        &state.app.db,
        "chal-bad-nonce",
        &wrong_nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");

    let resp = submit_proof(oidc::router(state), "chal-bad-nonce").await;
    assert_access_denied_redirect(resp).await;
}

/// A QES challenge is single-use: a second submission against an
/// already-consumed challenge is denied.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn a_replayed_challenge_is_denied() {
    let state = test_state().await;
    register_test_rp(&state, "rp-1", "RP One", "https://rp.test/cb").await;

    let public = public_blob::parse(PUBLIC_BLOB).expect("parse the fixture public blob");
    challenges::insert_challenge(
        &state.app.db,
        "chal-replay",
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");

    let app = oidc::router(state);

    // The first submission verifies the proof, consuming the challenge, and
    // reaches the (first-login) consent step.
    let first = submit_proof(app.clone(), "chal-replay").await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        json_body(first).await["consent_required"],
        true,
        "the first submission verifies the proof and consumes the challenge"
    );

    // The second submission reuses the now-consumed challenge — denied.
    let second = submit_proof(app, "chal-replay").await;
    assert_access_denied_redirect(second).await;
}

// ---------------------------------------------------------------------------
// Client-status gating (#52) — only an `approved` client may run the flow.
// ---------------------------------------------------------------------------

/// `GET /authorize` for a `pending` client is the hard error page — no
/// redirect, indistinguishable from an unknown client.
#[tokio::test]
async fn authorize_get_rejects_a_pending_client() {
    let state = test_state().await;
    register_test_rp(&state, "rp-pending", "Pending RP", "https://rp.test/cb").await;
    set_client_status(&state, "rp-pending", "pending").await;
    let uri = authorize_uri(&[
        ("client_id", "rp-pending"),
        ("redirect_uri", "https://rp.test/cb"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "s1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = send_get(oidc::router(state), &uri).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        location(&resp).is_none(),
        "a non-approved client must never trigger a redirect"
    );
}

/// `GET /authorize` for a `rejected` client is likewise the hard error page.
#[tokio::test]
async fn authorize_get_rejects_a_rejected_client() {
    let state = test_state().await;
    register_test_rp(&state, "rp-rejected", "Rejected RP", "https://rp.test/cb").await;
    set_client_status(&state, "rp-rejected", "rejected").await;
    let uri = authorize_uri(&[
        ("client_id", "rp-rejected"),
        ("redirect_uri", "https://rp.test/cb"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "s1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = send_get(oidc::router(state), &uri).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(location(&resp).is_none());
}

/// `POST /authorize/verify` for a non-approved client is a hard `400` —
/// rejected before any proof work, exactly like an unknown client.
#[tokio::test]
async fn authorize_verify_rejects_a_non_approved_client() {
    let state = test_state().await;
    register_test_rp(&state, "rp-pending", "Pending RP", "https://rp.test/cb").await;
    set_client_status(&state, "rp-pending", "pending").await;

    let body = serde_json::json!({
        "client_id": "rp-pending",
        "redirect_uri": "https://rp.test/cb",
        "state": "s1",
        "nonce": "n1",
        "code_challenge": PKCE_CHALLENGE,
        "challenge_id": "chal-x",
        "proof": "AA==",
        "public_blob": "AA==",
    })
    .to_string();
    let resp = oidc::router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authorize/verify")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a non-approved client is rejected before the proof is examined"
    );
}

/// `POST /token` for a non-approved client is `400 invalid_client`.
#[tokio::test]
async fn token_rejects_a_non_approved_client() {
    let state = test_state().await;
    register_test_rp(&state, "rp-pending", "Pending RP", "https://rp.test/cb").await;
    set_client_status(&state, "rp-pending", "pending").await;
    let code = codes::mint_code(&state.app.db, "rp-pending", "sub-1", None, PKCE_CHALLENGE)
        .await
        .expect("mint an authorization code");

    let form = format!(
        "grant_type=authorization_code&code={code}\
         &client_id=rp-pending&code_verifier={PKCE_VERIFIER}"
    );
    let resp = oidc::router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(resp).await["error"], "invalid_client");
}
