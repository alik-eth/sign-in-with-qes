//! Integration tests for 3a privacy mode — the mode-aware `/authorize`
//! flow. Privacy mode: no account, a per-login random `sub`, consent on
//! every login, and `acr=eidas-qes-personhood`. Also pins the schema-mode
//! match check (a v16 proof to a privacy client, or vice versa, is denied).
//!
//! The privacy proof is generated in-test from the committed schema-17
//! fixtures via the privacy prover so it always matches the current
//! privacy circuit.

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
use siwq_api::{challenges, clients, db, public_blob, util};

/// Committed schema-17 privacy fixtures (TestAnchorA) — witness + public.
const PRIVACY_WITNESS_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_witness.bin"
));
const PRIVACY_PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_public.bin"
));
/// A v16 (schema-16) public blob — used only to prove the schema-mode gate
/// rejects it at a privacy client.
const V16_PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_public.bin"
));

const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ISSUER: &str = "http://localhost:8787";

/// A fixed P-256 PKCS#8 signing key (`openssl genpkey`) — test-only.
const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

/// The v16 verifier — shared; built once (circuit decode).
fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
}

/// A valid privacy proof for the current privacy circuit — proven once.
fn privacy_proof() -> &'static [u8] {
    static PROOF: OnceLock<Vec<u8>> = OnceLock::new();
    PROOF
        .get_or_init(|| {
            longfellow::p7s_zk::privacy::prove_privacy(PRIVACY_WITNESS_BLOB, PRIVACY_PUBLIC_BLOB)
                .expect("prove the privacy fixture against the current privacy circuit")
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
    // A regular (v16) client and a privacy (schema-17) client.
    clients::register_client(
        &app.db,
        "reg-rp",
        "Regular RP",
        &["https://reg.test/cb".to_string()],
        None,
    )
    .await
    .expect("register the regular RP");
    clients::register_client(
        &app.db,
        "priv-rp",
        "Privacy RP",
        &["https://priv.test/cb".to_string()],
        None,
    )
    .await
    .expect("register the privacy RP");
    sqlx::query("UPDATE relying_parties SET mode = 'privacy' WHERE client_id = ?")
        .bind("priv-rp")
        .execute(&app.db)
        .await
        .expect("flip priv-rp to privacy mode");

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

/// Seed a QES freshness challenge bound to the privacy fixture proof.
async fn seed_privacy_challenge(state: &OidcState, challenge_id: &str) {
    let p = public_blob::parse_privacy(PRIVACY_PUBLIC_BLOB).expect("parse the privacy public blob");
    challenges::insert_challenge(
        &state.app.db,
        challenge_id,
        &p.nonce,
        "fixture-context",
        &p.context_hash,
        300,
        None,
    )
    .await
    .expect("seed the QES challenge");
}

/// `POST /authorize/verify` with explicit base64 blobs.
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

/// Drive one full privacy login — submit the privacy proof, clear the
/// (always-shown) consent screen, exchange the code — and return the
/// decoded ID-token claims.
async fn privacy_login(app: &Router, challenge_id: &str) -> Value {
    let submit_resp = submit(
        app.clone(),
        "priv-rp",
        "https://priv.test/cb",
        challenge_id,
        &util::b64_encode(privacy_proof()),
        &util::b64_encode(PRIVACY_PUBLIC_BLOB),
    )
    .await;
    assert_eq!(submit_resp.status(), StatusCode::OK);
    let submit_body = json_body(submit_resp).await;
    assert_eq!(
        submit_body["consent_required"], true,
        "privacy mode shows the consent screen on every login"
    );
    let ticket = submit_body["ticket"].as_str().expect("a consent ticket");

    let consent = post_json(
        app.clone(),
        "/authorize/consent",
        &serde_json::json!({ "ticket": ticket, "decision": "allow" }),
    )
    .await;
    assert_eq!(consent.status(), StatusCode::OK);
    let redirect_to = json_body(consent).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    let code = query_param(&redirect_to, "code").expect("an authorization code");

    let token_resp = post_form(
        app.clone(),
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "priv-rp"),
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

/// A privacy login mints a code with a fresh random `sub` and
/// `acr=eidas-qes-personhood`; two privacy logins for the same human get
/// **different** subjects; and **no** account / pairwise row is written.
#[tokio::test]
async fn privacy_logins_mint_random_personhood_subjects_and_write_no_account() {
    let state = test_state().await;
    seed_privacy_challenge(&state, "chal-p1").await;
    seed_privacy_challenge(&state, "chal-p2").await;
    let app = oidc::router(state.clone());

    let claims_a = privacy_login(&app, "chal-p1").await;
    let claims_b = privacy_login(&app, "chal-p2").await;

    for claims in [&claims_a, &claims_b] {
        assert_eq!(
            claims["acr"], "eidas-qes-personhood",
            "a privacy login asserts personhood, not uniqueness"
        );
        let sub = claims["sub"].as_str().expect("a sub claim");
        assert_eq!(sub.len(), 64, "the sub is a 256-bit hex pseudonym");
        assert!(sub.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }
    assert_ne!(
        claims_a["sub"], claims_b["sub"],
        "each privacy login gets a fresh random sub — no cross-login linkage"
    );

    // Privacy mode writes neither an account nor a pairwise pseudonym.
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(accounts, 0, "privacy mode creates no account");
    let pairwise: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pairwise")
        .fetch_one(&state.app.db)
        .await
        .unwrap();
    assert_eq!(pairwise, 0, "privacy mode creates no pairwise pseudonym");
}

/// The schema-mode match check: a v16 (schema-16) blob submitted to a
/// privacy client — and a privacy (schema-17) blob to a regular client —
/// are both denied.
#[tokio::test]
async fn a_schema_mismatched_proof_is_denied() {
    let state = test_state().await;
    let app = oidc::router(state);

    // v16 blob → privacy client.
    let to_privacy = submit(
        app.clone(),
        "priv-rp",
        "https://priv.test/cb",
        "chal-x",
        "AA==",
        &util::b64_encode(V16_PUBLIC_BLOB),
    )
    .await;
    assert_eq!(to_privacy.status(), StatusCode::OK);
    let redirect = json_body(to_privacy).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied"),
        "a v16 blob at a privacy client is denied"
    );

    // privacy blob → regular client.
    let to_regular = submit(
        app.clone(),
        "reg-rp",
        "https://reg.test/cb",
        "chal-y",
        "AA==",
        &util::b64_encode(PRIVACY_PUBLIC_BLOB),
    )
    .await;
    assert_eq!(to_regular.status(), StatusCode::OK);
    let redirect = json_body(to_regular).await["redirect_to"]
        .as_str()
        .expect("a redirect_to")
        .to_string();
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied"),
        "a privacy blob at a regular client is denied"
    );
}

/// `GET /.well-known/openid-configuration` advertises both authentication
/// context classes.
#[tokio::test]
async fn discovery_advertises_both_acr_values() {
    let state = test_state().await;
    let app = oidc::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let acrs = json_body(resp).await["acr_values_supported"]
        .as_array()
        .expect("an acr_values_supported array")
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect::<Vec<_>>();
    assert!(acrs.iter().any(|a| a == "eidas-qes"));
    assert!(acrs.iter().any(|a| a == "eidas-qes-personhood"));
}
