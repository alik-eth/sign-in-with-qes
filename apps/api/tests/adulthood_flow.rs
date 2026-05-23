//! Integration tests for 3b — adulthood-aware `/authorize`. Exercises the
//! 4-way `(mode, require_adulthood)` dispatch, the per-challenge
//! `reference_date` stash + verify-time pin-check, and the `age_over_18`
//! ID-token claim. Adult-mode preserves 3a's account/`sub` shape: regular+adult
//! keeps a peppered Sybil account + pairwise `sub`; privacy+adult keeps no
//! account + a per-login random `sub`.
//!
//! Adult proofs are generated in-test from the committed UA UNZR adult fixture
//! via the adult provers (mirror v16's `OnceLock` pattern) so they always
//! match the current adult circuits.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use tower::ServiceExt;

use siwq_api::config::Config;
use siwq_api::oidc::jwt::OidcKeys;
use siwq_api::oidc::{self, OidcState};
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;
use siwq_api::{challenges, clients, db, util};

/// 3b adult UA QES fixture (DOB 19900115 — well over 18).
const ADULT_P7S: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/p7s/fixtures/testanchor-unzr-adult.qkb.p7s"
));

/// A schema-17 (privacy) public blob — fed to a privacy+adult (schema 19)
/// client to exercise the schema-mode match check.
const PRIVACY_PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_public.bin"
));

/// The fixture-generator's pinned input context (matches `p7s_adult_blob_kat.rs`).
const FIXTURE_CONTEXT: &[u8] = b"0x";

/// Pinned reference date (`YYYYMMDD`). Matches the adult-KAT pin; the
/// committed adult circuit accepts it and the adult fixture (DOB 19900115)
/// passes `dob_int + 180000 <= reference_date`.
const REFERENCE_DATE: u32 = 20260523;
/// A *different* reference date used for the mismatched-`reference_date`
/// negative test: the proof is built with `REFERENCE_DATE`, the challenge is
/// stashed with this value, and verify must reject the mismatch.
const OTHER_REFERENCE_DATE: u32 = 20260524;

const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ISSUER: &str = "http://localhost:8787";

const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

/// The v16 verifier — shared; constructed once per binary.
fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
}

/// A v18 (regular+adult) `(public_blob, proof)` for the committed adult
/// fixture at `REFERENCE_DATE` — proven once per test binary.
fn adult_v18_proof() -> &'static (Vec<u8>, Vec<u8>) {
    static CACHE: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    CACHE.get_or_init(|| {
        let witness =
            p7s::build_witness(ADULT_P7S, FIXTURE_CONTEXT).expect("build_witness adult fixture");
        let (witness_blob, public_blob) =
            p7s::to_v18_adult_blobs(&witness, REFERENCE_DATE).expect("to_v18_adult_blobs");
        let proof = longfellow::p7s_zk::adult::prove_adult(&witness_blob, &public_blob)
            .expect("prove_adult against the current v18 circuit");
        (public_blob, proof)
    })
}

/// A v19 (privacy+adult) `(public_blob, proof)` for the committed adult
/// fixture at `REFERENCE_DATE` — proven once per test binary.
fn adult_v19_proof() -> &'static (Vec<u8>, Vec<u8>) {
    static CACHE: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    CACHE.get_or_init(|| {
        let witness =
            p7s::build_witness(ADULT_P7S, FIXTURE_CONTEXT).expect("build_witness adult fixture");
        let (witness_blob, public_blob) =
            p7s::to_v19_privacy_adult_blobs(&witness, REFERENCE_DATE)
                .expect("to_v19_privacy_adult_blobs");
        let proof = longfellow::p7s_zk::adult::prove_privacy_adult(&witness_blob, &public_blob)
            .expect("prove_privacy_adult against the current v19 circuit");
        (public_blob, proof)
    })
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
    // Four clients — every (mode, require_adulthood) corner.
    for (id, name, mode, adulthood, cb) in [
        ("reg-rp", "Regular RP", "regular", 0, "https://reg.test/cb"),
        (
            "reg-adult-rp",
            "Regular+Adult RP",
            "regular",
            1,
            "https://reg-adult.test/cb",
        ),
        (
            "priv-adult-rp",
            "Privacy+Adult RP",
            "privacy",
            1,
            "https://priv-adult.test/cb",
        ),
    ] {
        clients::register_client(&app.db, id, name, &[cb.to_string()], None)
            .await
            .expect("register a relying party");
        sqlx::query(
            "UPDATE relying_parties SET mode = ?, require_adulthood = ? WHERE client_id = ?",
        )
        .bind(mode)
        .bind(adulthood)
        .bind(id)
        .execute(&app.db)
        .await
        .expect("configure (mode, require_adulthood)");
    }

    let keys = Arc::new(OidcKeys::from_pem(TEST_SIGNING_KEY_PEM, ISSUER).expect("load key"));
    OidcState { app, keys }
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

/// Decode a JWT segment (base64url, unpadded) into JSON.
fn jwt_segment(token: &str, index: usize) -> Value {
    let seg = token.split('.').nth(index).expect("jwt segment");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).expect("base64url segment"))
        .expect("json segment")
}

/// Seed a QES freshness challenge bound to a v18/v19 public blob, with an
/// explicit `reference_date` stashed (the per-login pin the verify endpoint
/// asserts against `blob.reference_date`).
async fn seed_adult_challenge(
    state: &OidcState,
    challenge_id: &str,
    public_blob: &[u8],
    reference_date: u32,
) {
    // The v18/v19 blob layout shares the leading
    // `4 schema | 32 context_hash | 32 nonce ...` with v16/v17, so the
    // nonce + context_hash slice positions are byte-stable.
    let context_hash = &public_blob[4..36];
    let nonce = &public_blob[36..68];
    challenges::insert_challenge(
        &state.app.db,
        challenge_id,
        nonce,
        "fixture-context",
        context_hash,
        300,
        Some(reference_date),
    )
    .await
    .expect("seed the QES challenge");
}

/// `POST /authorize/verify` — submit a base64-encoded proof + blob.
async fn submit(
    app: Router,
    client_id: &str,
    redirect_uri: &str,
    challenge_id: &str,
    proof_b64: &str,
    public_blob_b64: &str,
) -> Response {
    let body = serde_json::json!({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": "rp-state",
        "nonce": "oidc-nonce",
        "code_challenge": PKCE_CHALLENGE,
        "challenge_id": challenge_id,
        "proof": proof_b64,
        "public_blob": public_blob_b64,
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

async fn post_json(app: Router, uri: &str, body: &Value) -> Response {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn post_form(app: Router, uri: &str, fields: &[(&str, &str)]) -> Response {
    let body = fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// Drive one full adulthood login — submit the proof, allow consent, exchange
/// the code — and return the decoded ID-token claims.
async fn adult_login(
    app: &Router,
    client_id: &str,
    redirect_uri: &str,
    challenge_id: &str,
    public_blob: &[u8],
    proof: &[u8],
) -> Value {
    let submit_resp = submit(
        app.clone(),
        client_id,
        redirect_uri,
        challenge_id,
        &util::b64_encode(proof),
        &util::b64_encode(public_blob),
    )
    .await;
    assert_eq!(submit_resp.status(), StatusCode::OK, "the proof verifies");
    let body = json_body(submit_resp).await;

    // First login to an adulthood RP routes through consent. For a privacy
    // client there is no remembered consent so this is also the steady-state.
    let redirect_to = if body.get("consent_required").and_then(Value::as_bool) == Some(true) {
        let ticket = body["ticket"].as_str().expect("a consent ticket");
        let consent = post_json(
            app.clone(),
            "/authorize/consent",
            &serde_json::json!({ "ticket": ticket, "decision": "allow" }),
        )
        .await;
        assert_eq!(consent.status(), StatusCode::OK);
        json_body(consent).await["redirect_to"]
            .as_str()
            .expect("a redirect_to")
            .to_string()
    } else {
        body["redirect_to"]
            .as_str()
            .expect("a redirect_to")
            .to_string()
    };
    let code = query_param(&redirect_to, "code").expect("an authorization code");

    let token_resp = post_form(
        app.clone(),
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", client_id),
            ("code_verifier", PKCE_VERIFIER),
        ],
    )
    .await;
    assert_eq!(token_resp.status(), StatusCode::OK, "code exchange succeeds");
    let id_token = json_body(token_resp).await["id_token"]
        .as_str()
        .expect("an id_token")
        .to_string();
    jwt_segment(&id_token, 1)
}

/// A regular+adult login: a v18 proof verifies, the ID token carries
/// `age_over_18: true` and `acr: eidas-qes`, the subject is a stable pairwise
/// pseudonym, and an account row is written (regular-mode Sybil anchor).
#[tokio::test]
async fn regular_adult_login_mints_a_code_with_age_over_18_claim() {
    let state = test_state().await;
    let (public_blob, proof) = adult_v18_proof();
    seed_adult_challenge(&state, "chal-ra", public_blob, REFERENCE_DATE).await;
    let app = oidc::router(state.clone());

    let claims = adult_login(
        &app,
        "reg-adult-rp",
        "https://reg-adult.test/cb",
        "chal-ra",
        public_blob,
        proof,
    )
    .await;
    assert_eq!(claims["age_over_18"], true, "regular+adult emits age_over_18");
    assert_eq!(claims["acr"], "eidas-qes", "regular+adult keeps the regular ACR");
    let sub = claims["sub"].as_str().expect("a sub claim");
    assert_eq!(sub.len(), 64, "regular+adult subject is the pairwise 256-bit hex sub");
    assert!(sub.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // The regular-mode account anchor exists — adulthood does not change it.
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(accounts, 1, "regular+adult writes the Sybil account row");
}

/// A privacy+adult login: a v19 proof verifies, the ID token carries
/// `age_over_18: true` and `acr: eidas-qes-personhood`, the subject is a fresh
/// 256-bit random `sub`, and **no** account / pairwise row is written.
#[tokio::test]
async fn privacy_adult_login_mints_a_random_sub_with_age_over_18_claim() {
    let state = test_state().await;
    let (public_blob, proof) = adult_v19_proof();
    seed_adult_challenge(&state, "chal-pa", public_blob, REFERENCE_DATE).await;
    let app = oidc::router(state.clone());

    let claims = adult_login(
        &app,
        "priv-adult-rp",
        "https://priv-adult.test/cb",
        "chal-pa",
        public_blob,
        proof,
    )
    .await;
    assert_eq!(claims["age_over_18"], true, "privacy+adult emits age_over_18");
    assert_eq!(
        claims["acr"], "eidas-qes-personhood",
        "privacy+adult keeps the privacy ACR"
    );
    let sub = claims["sub"].as_str().expect("a sub claim");
    assert_eq!(sub.len(), 64, "privacy+adult subject is a 256-bit hex pseudonym");

    // Privacy mode resolves no account and no pairwise pseudonym — adulthood
    // is orthogonal to that.
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(accounts, 0, "privacy+adult writes no account");
    let pairwise: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pairwise")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(pairwise, 0, "privacy+adult writes no pairwise pseudonym");
}

/// A `reference_date` mismatch — the proof's date does not equal the date the
/// IdP stashed at challenge-issue — is rejected with `access_denied`. The
/// in-circuit age check passes for either date (the adult fixture is well
/// over 18); the IdP's pin-check is the freshness defense.
#[tokio::test]
async fn a_mismatched_reference_date_is_denied() {
    let state = test_state().await;
    let (public_blob, proof) = adult_v18_proof();
    // Stash a *different* reference date than the one baked into the blob.
    seed_adult_challenge(&state, "chal-rd", public_blob, OTHER_REFERENCE_DATE).await;
    let app = oidc::router(state);

    let resp = submit(
        app,
        "reg-adult-rp",
        "https://reg-adult.test/cb",
        "chal-rd",
        &util::b64_encode(proof),
        &util::b64_encode(public_blob),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let redirect = json_body(resp).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied"),
        "a mismatched reference_date is rejected",
    );
}

/// The schema-mode match check: a v17 (privacy, non-adulthood) blob submitted
/// to a privacy+adult (schema 19) client is rejected at the parser. No proof
/// verification runs — the schema gate is the pre-flight check, so a dummy
/// proof body suffices.
#[tokio::test]
async fn a_schema_mismatched_blob_to_an_adulthood_client_is_denied() {
    let state = test_state().await;
    let app = oidc::router(state);

    let resp = submit(
        app,
        "priv-adult-rp",
        "https://priv-adult.test/cb",
        "chal-sx",
        "AA==",
        &util::b64_encode(PRIVACY_PUBLIC_BLOB),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let redirect = json_body(resp).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied"),
        "a v17 blob at a v19 client is denied at the schema gate",
    );
}
