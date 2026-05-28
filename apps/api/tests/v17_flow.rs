//! v17 integration flow tests — Tasks 7-10 of the rust-core v2 plan.
//!
//! Exercises the wiring between the IdP and the FHE ciphernode committee:
//!
//! * **Task 7** — `/authorize/verify` rejects a blob whose schema isn't
//!   17 (`access_denied`, no DB writes).
//! * **Task 8** — the happy path: a valid v17 proof against
//!   [`MockCommitteeClient`] mints an `accounts` row keyed on the
//!   committee-emitted `account_id`, persists the per-RP `pairwise_sub`,
//!   and the resulting ID token carries `acr = eidas-qes` plus
//!   `amr = ["qes","zkp","fhe"]`.
//! * **Task 9** — a returning user yields the same `account_id` (no
//!   second `accounts` row) and the same `pairwise_sub`.
//! * **Task 10** — when the committee is unreachable the verifier
//!   surfaces `access_denied` and writes no `accounts` row.
//!
//! The committed p7s fixtures (`testanchor_a_*`) are reused: the circuit
//! and verifier do not change shape between 5a/v17 — only the trailing
//! 32-byte slot's semantic label moved from `enroll_nullifier` to
//! `tax_id_commitment`. The proof is generated in-test from the
//! prover-enabled longfellow dev-dependency so it always matches the
//! committed circuit.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use tower::ServiceExt;

use siwq_api::committee::{
    ClientContext, CommitteeClient, MockCommitteeClient, TaxIdCiphertext, TimeoutCommitteeClient,
};
use siwq_api::config::Config;
use siwq_api::oidc::jwt::OidcKeys;
use siwq_api::oidc::{self, OidcState};
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;
use siwq_api::{challenges, clients, db, public_blob};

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
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// A fixed P-256 PKCS#8 signing key (`openssl genpkey`) — test-only.
const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

const ISSUER: &str = "http://localhost:8787";
const CLIENT_ID: &str = "rp-v17";
const REDIRECT_URI: &str = "https://rp-v17.test/cb";

fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
}

fn fixture_proof() -> &'static [u8] {
    static PROOF: OnceLock<Vec<u8>> = OnceLock::new();
    PROOF
        .get_or_init(|| {
            longfellow::p7s_zk::prove_v12(WITNESS_BLOB, PUBLIC_BLOB)
                .expect("prove the fixture witness against the current circuit")
        })
        .as_slice()
}

/// Build a v17 OidcState backed by the given committee.
async fn test_state(committee: Arc<dyn CommitteeClient>) -> OidcState {
    let db = db::connect("sqlite::memory:")
        .await
        .expect("open in-memory db");
    let app = AppState {
        verifier: test_verifier(),
        trusted_list: Arc::new(TrustedList::embedded_default().expect("build trusted list")),
        db,
        config: Arc::new(Config::for_test()),
    };
    clients::register_client(&app.db, CLIENT_ID, "v17 Test RP", &[REDIRECT_URI.to_string()], None)
        .await
        .expect("register the test relying party");
    let keys = Arc::new(OidcKeys::from_pem(TEST_SIGNING_KEY_PEM, ISSUER).expect("load key"));
    OidcState {
        app,
        keys,
        committee,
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
                // Percent-decode just enough for our values (codes / errors are
                // unreserved characters, so this is a fast-path identity).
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

/// Submit a proof to `/authorize/verify`.
async fn submit_proof(app: Router, challenge_id: &str, blob: &[u8], proof: &[u8]) -> Response {
    let body = serde_json::json!({
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "state": "rp-state",
        "nonce": "id-token-nonce",
        "code_challenge": PKCE_CHALLENGE,
        "challenge_id": challenge_id,
        "proof": STANDARD.encode(proof),
        "public_blob": STANDARD.encode(blob),
    });
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/authorize/verify")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// Allow consent + redeem the `/token` ID token, returning the decoded claims.
async fn complete_flow(app: Router, ticket: &str) -> Value {
    // /authorize/consent — accept.
    let body = serde_json::json!({ "ticket": ticket, "decision": "allow" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authorize/consent")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = json_body(resp).await;
    let redirect_to = json["redirect_to"].as_str().expect("redirect_to");
    let code = query_param(redirect_to, "code").expect("code in redirect");

    // /token — exchange.
    let form = format!(
        "grant_type=authorization_code&code={}&client_id={}&code_verifier={}",
        code, CLIENT_ID, PKCE_VERIFIER
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header(
                    header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let id_token = body["id_token"].as_str().expect("id_token");
    let payload = id_token.split('.').nth(1).expect("jwt payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
        .expect("parse id token claims")
}

// ---------------------------------------------------------------------------
// Test 7 — unsupported blob schema is rejected.
// ---------------------------------------------------------------------------

/// A blob whose schema field is not 17 (e.g. the legacy v16 schema = 16,
/// or a future v20) is rejected by the longfellow parser; the IdP
/// surfaces this as `access_denied` and never writes an `accounts` row.
///
/// Does **not** depend on the committed fixture — the challenge is
/// seeded with arbitrary bytes, and the synthesized blob fails the
/// schema gate before any proof verification or freshness check runs.
#[tokio::test]
async fn v16_blob_is_rejected_with_access_denied() {
    let state = test_state(Arc::new(MockCommitteeClient::new())).await;

    // Seed a challenge with placeholder freshness inputs — never reached
    // because the blob fails the schema gate first.
    let placeholder_nonce = [0u8; 32];
    let placeholder_ctx_hash = [0u8; 32];
    challenges::insert_challenge(
        &state.app.db,
        "chal-v16-reject",
        &placeholder_nonce,
        "fixture-context",
        &placeholder_ctx_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");

    let db = state.app.db.clone();
    let app = oidc::router(state);

    // Synthesize a full-length v17 envelope (165 B header + 362_526 B
    // ciphertext tail) but with the schema field set to 16 — the v17
    // parser gates on `schema == 17` and rejects everything else.
    // Using the full length ensures the schema gate (not the length
    // gate) is what trips first, so the test exercises the intended
    // failure mode.
    let mut blob = vec![0u8; 165 + 362_526];
    blob[0..4].copy_from_slice(&16u32.to_le_bytes());
    let proof = vec![0u8; 16]; // proof bytes are irrelevant once parse fails.

    let resp = submit_proof(app, "chal-v16-reject", &blob, &proof).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let redirect_to = body["redirect_to"].as_str().expect("redirect_to on failure");
    assert_eq!(
        query_param(redirect_to, "error").as_deref(),
        Some("access_denied"),
        "non-v17 schema must redirect with error=access_denied"
    );
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(accounts, 0, "rejected blob must not create an account");
}

// ---------------------------------------------------------------------------
// Test 8 — happy path against a mock committee.
// ---------------------------------------------------------------------------

/// A valid v17 proof drives the full /authorize/verify → consent → /token
/// flow. The mock committee mints a fresh `account_id` from the fixture's
/// `tax_id_commitment`; the IdP stores it and the per-RP `pairwise_sub`,
/// the ID token reflects the committee-minted subject, and the claim set
/// settles on `acr = "eidas-qes"` and `amr = ["qes","zkp","fhe"]`.
///
/// Ignored until the `circuits` worker ships the v17-regenerated
/// `testanchor_a_public.bin` fixture — the committed bytes still carry
/// `schema = 16` and the v17 parser strict-gates on it. Run explicitly
/// with `cargo test -p siwq-api --test v17_flow -- --ignored` once the
/// fixture lands.
#[tokio::test]
#[ignore = "blocked on circuits Task 5: v17 fixture regeneration"]
async fn v17_happy_path_against_mock_committee() {
    let committee = Arc::new(MockCommitteeClient::new());
    let state = test_state(committee.clone()).await;
    seed_challenge(&state, "chal-v17-happy").await;
    let db = state.app.db.clone();
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse the fixture public blob");
    let expected_ct = TaxIdCiphertext(public.tax_id_ciphertext.clone());
    let expected_ctx = client_context_for(CLIENT_ID);
    let expected_account_id = MockCommitteeClient::derive_account_id(&expected_ct);
    let expected_pairwise =
        MockCommitteeClient::derive_pairwise_sub(&expected_account_id, &expected_ctx);
    let expected_oidc_sub = expected_pairwise.to_oidc_sub();
    let app = oidc::router(state);

    let resp = submit_proof(app.clone(), "chal-v17-happy", PUBLIC_BLOB, fixture_proof()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let ticket = body["ticket"]
        .as_str()
        .unwrap_or_else(|| panic!("expected consent_required ticket, got {body}"))
        .to_string();

    // Account row is created keyed on the committee-emitted account_id.
    let stored_id: Vec<u8> = sqlx::query_scalar("SELECT account_id FROM accounts")
        .fetch_one(&db)
        .await
        .expect("an accounts row exists");
    assert_eq!(stored_id.as_slice(), &expected_account_id.0);

    // Pairwise row mirrors the committee's per-RP re-blinding (stored
    // as the OIDC `sub` encoding — base64url-no-pad of the 32 raw bytes).
    let stored_sub: String =
        sqlx::query_scalar("SELECT pairwise_sub FROM pairwise WHERE account_id = ?")
            .bind(&expected_account_id.0[..])
            .fetch_one(&db)
            .await
            .expect("a pairwise row exists");
    assert_eq!(stored_sub, expected_oidc_sub);

    let claims = complete_flow(app, &ticket).await;
    assert_eq!(claims["acr"], "eidas-qes");
    assert_eq!(
        claims["amr"],
        serde_json::json!(["qes", "zkp", "fhe"]),
        "v2 advertises qes+zkp+fhe across the board",
    );
    assert_eq!(
        claims["sub"].as_str(),
        Some(expected_oidc_sub.as_str()),
        "the ID token subject is the committee-minted pairwise_sub",
    );
    assert_eq!(claims["aud"], CLIENT_ID);
    assert_eq!(claims["nonce"], "id-token-nonce");
}

/// Mirror of `apps/api/src/oidc/authorize.rs::compute_client_context`
/// so the test can assert against the committee's expected output. The
/// production code is private to the `oidc::authorize` module — keeping
/// the helper in sync is a tradeoff worth its weight in test clarity.
fn client_context_for(client_id: &str) -> ClientContext {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"siwq-client-v1");
    h.update(client_id.as_bytes());
    ClientContext(h.finalize().into())
}

// ---------------------------------------------------------------------------
// Test 9 — returning user yields the same account_id.
// ---------------------------------------------------------------------------

/// Two consecutive `/authorize/verify` submissions for the same human
/// (same `tax_id_commitment`) resolve to the same `account_id`; the
/// `accounts` table holds exactly one row. The committee's
/// `is_new_account` flag transitions from `true` to `false`, and the
/// IdP-side `accounts` upsert is idempotent on the second sight.
///
/// Ignored pending circuits Task 5 (v17 fixture regeneration).
#[tokio::test]
#[ignore = "blocked on circuits Task 5: v17 fixture regeneration"]
async fn v17_returning_user_reuses_account_id() {
    let committee = Arc::new(MockCommitteeClient::new());
    let state = test_state(committee.clone()).await;
    let db = state.app.db.clone();
    let app = oidc::router(state);

    // First login.
    let mut state_first = test_state(committee.clone()).await;
    // Use the shared db so both runs share state — but `test_state` made
    // a fresh in-memory db; instead drive both flows on a single app.
    // (The committee tracks "seen" account_ids internally; the per-call
    // OidcState above must share the same db too, so we drive everything
    // on the single `app` we already built.)
    let _ = &mut state_first;

    // The shared `db` was built once via `test_state` above; re-seed two
    // distinct challenges and submit the same proof twice.
    {
        let public = public_blob::parse(PUBLIC_BLOB).expect("parse fixture");
        for challenge_id in ["chal-v17-ret-1", "chal-v17-ret-2"] {
            challenges::insert_challenge(
                &db,
                challenge_id,
                &public.nonce,
                "fixture-context",
                &public.context_hash,
                300,
            )
            .await
            .expect("seed the QES challenge");
        }
    }

    let first = submit_proof(
        app.clone(),
        "chal-v17-ret-1",
        PUBLIC_BLOB,
        fixture_proof(),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let body = json_body(first).await;
    // First call: consent screen.
    let first_ticket = body["ticket"].as_str().expect("first consent ticket").to_string();
    // Allow consent — the ticket transitions the user to the "remembered"
    // path so the second call mints a code directly.
    let allow = serde_json::json!({ "ticket": first_ticket, "decision": "allow" });
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authorize/consent")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(allow.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    let second = submit_proof(
        app.clone(),
        "chal-v17-ret-2",
        PUBLIC_BLOB,
        fixture_proof(),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let body = json_body(second).await;
    assert!(
        body["redirect_to"].is_string(),
        "second login with remembered consent must redirect with a code, not a ticket"
    );
    let redirect_to = body["redirect_to"].as_str().unwrap();
    assert!(
        query_param(redirect_to, "code").is_some(),
        "second login must carry a code: {redirect_to}"
    );

    // Account row is unique.
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(n, 1, "two logins for the same human must keep exactly one accounts row");

    let pw_n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pairwise")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(pw_n, 1, "the per-RP pairwise row is also unique");
}

// ---------------------------------------------------------------------------
// Test 10 — committee unreachable → access_denied, no DB writes.
// ---------------------------------------------------------------------------

/// When the committee is unreachable, `/authorize/verify` surfaces
/// `access_denied` and no `accounts` row is written — every later piece
/// of the flow short-circuits.
///
/// Ignored pending circuits Task 5 (v17 fixture regeneration). Until
/// then, the proof verifier fails before the committee call is made;
/// the test still asserts the "no DB writes" invariant, just for the
/// wrong reason.
#[tokio::test]
#[ignore = "blocked on circuits Task 5: v17 fixture regeneration"]
async fn v17_committee_down_yields_access_denied() {
    let state = test_state(Arc::new(TimeoutCommitteeClient)).await;
    seed_challenge(&state, "chal-v17-down").await;
    let db = state.app.db.clone();
    let app = oidc::router(state);

    let resp = submit_proof(app, "chal-v17-down", PUBLIC_BLOB, fixture_proof()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    let redirect_to = body["redirect_to"].as_str().expect("redirect_to");
    assert_eq!(
        query_param(redirect_to, "error").as_deref(),
        Some("access_denied"),
        "a committee timeout must redirect with error=access_denied"
    );

    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(
        accounts, 0,
        "the failed committee call must not create an account row"
    );
    let pairwise: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pairwise")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(
        pairwise, 0,
        "the failed committee call must not create a pairwise row"
    );
}
