//! Integration tests for the OIDC `/token` and `/userinfo` endpoints,
//! driven through the real `oidc::router`.
//!
//! Authorization codes are minted directly via `codes::mint_code` — these
//! tests exercise the back-channel exchange, not the proving flow, so no
//! verifier work is needed beyond constructing `AppState`.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use serde_json::Value;
use tower::ServiceExt;

use siwq_api::clients;
use siwq_api::committee::MockCommitteeClient;
use siwq_api::config::Config;
use siwq_api::db;
use siwq_api::oidc::jwt::OidcKeys;
use siwq_api::oidc::{self, codes, OidcState};
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;

/// RFC 7636 Appendix B known-answer PKCE pair.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The issuer — matches `Config::for_test().oidc_issuer`.
const ISSUER: &str = "http://localhost:8787";

/// A fixed P-256 PKCS#8 signing key (`openssl genpkey`) — test-only.
const TEST_SIGNING_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

/// The verifier is expensive to build (circuit decode) — share one across
/// every test in the binary. `/token` + `/userinfo` never call it, but
/// `AppState` requires it.
fn test_verifier() -> Arc<ProofVerifier> {
    static VERIFIER: OnceLock<Arc<ProofVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| Arc::new(ProofVerifier::from_embedded_circuit().expect("build verifier")))
        .clone()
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
    // `/token` now requires an approved relying party; register the `rp-1`
    // every code in this file is minted for.
    clients::register_client(
        &app.db,
        "rp-1",
        "Token Test RP",
        &["https://rp-1.test/cb".to_string()],
        None,
    )
    .await
    .expect("register the test relying party");
    let keys =
        Arc::new(OidcKeys::from_pem(TEST_SIGNING_KEY_PEM, ISSUER).expect("load signing key"));
    OidcState {
        app,
        keys,
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    }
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

async fn send_get(app: Router, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn json_body(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

/// Decode a JWT segment (base64url, unpadded) into JSON.
fn jwt_segment(token: &str, index: usize) -> Value {
    let seg = token.split('.').nth(index).expect("jwt segment");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).expect("base64url segment"))
        .expect("json segment")
}

/// Mint an authorization code straight into the database.
async fn seed_code(state: &OidcState, client_id: &str, sub: &str, nonce: Option<&str>) -> String {
    codes::mint_code(&state.app.db, client_id, sub, nonce, PKCE_CHALLENGE)
        .await
        .expect("mint an authorization code")
}

/// A valid code exchange returns the token set, and the `id_token` verifies
/// against the key published at `/.well-known/jwks.json` with the expected
/// claims.
#[tokio::test]
async fn token_exchange_returns_an_id_token_verifiable_against_jwks() {
    let state = test_state().await;
    let code = seed_code(&state, "rp-1", "pairwise-sub-1", Some("oidc-nonce-1")).await;
    let app = oidc::router(state);

    let resp = post_form(
        app.clone(),
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "rp-1"),
            ("code_verifier", PKCE_VERIFIER),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 3600);
    assert!(body["access_token"].as_str().is_some_and(|t| !t.is_empty()));
    let id_token = body["id_token"].as_str().expect("an id_token").to_string();

    // Rebuild the verifying key from the JWKS coordinates.
    let jwks = json_body(send_get(app, "/.well-known/jwks.json", None).await).await;
    let jwk = &jwks["keys"][0];
    let mut sec1 = vec![0x04u8];
    sec1.extend_from_slice(&URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap());
    sec1.extend_from_slice(&URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap());
    let verifying_key =
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("rebuild key from JWKS");

    // The token header names the JWKS key, and the signature verifies under
    // it.
    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header = jwt_segment(&id_token, 0);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], jwk["kid"]);

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig = p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
        .expect("es256 signature");
    verifying_key
        .verify(signing_input.as_bytes(), &sig)
        .expect("the id_token must verify against the JWKS key");

    // The claims are the expected set.
    let claims = jwt_segment(&id_token, 1);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["sub"], "pairwise-sub-1");
    assert_eq!(claims["aud"], "rp-1");
    assert_eq!(claims["nonce"], "oidc-nonce-1");
    assert_eq!(claims["acr"], "eidas-qes");
}

/// Replaying an already-redeemed code is `400 invalid_grant`.
#[tokio::test]
async fn a_replayed_code_is_invalid_grant() {
    let state = test_state().await;
    let code = seed_code(&state, "rp-1", "pairwise-sub-1", None).await;
    let app = oidc::router(state);

    let fields = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", "rp-1"),
        ("code_verifier", PKCE_VERIFIER),
    ];
    assert_eq!(
        post_form(app.clone(), "/token", &fields).await.status(),
        StatusCode::OK
    );

    let replay = post_form(app, "/token", &fields).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");
}

/// A wrong PKCE `code_verifier` is `400 invalid_grant`.
#[tokio::test]
async fn a_wrong_code_verifier_is_invalid_grant() {
    let state = test_state().await;
    let code = seed_code(&state, "rp-1", "pairwise-sub-1", None).await;
    let app = oidc::router(state);

    let resp = post_form(
        app,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "rp-1"),
            (
                "code_verifier",
                "not-the-right-verifier-000000000000000000000",
            ),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(resp).await["error"], "invalid_grant");
}

/// `/userinfo` returns the pairwise subject for a valid access token, and
/// rejects a bad token with `401`.
#[tokio::test]
async fn userinfo_resolves_a_valid_token_and_rejects_a_bad_one() {
    let state = test_state().await;
    let code = seed_code(&state, "rp-1", "pairwise-sub-77", None).await;
    let app = oidc::router(state);

    let token_body = json_body(
        post_form(
            app.clone(),
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", "rp-1"),
                ("code_verifier", PKCE_VERIFIER),
            ],
        )
        .await,
    )
    .await;
    let access_token = token_body["access_token"].as_str().unwrap().to_string();

    // A valid access token resolves to the pairwise subject — nothing else.
    let ok = send_get(app.clone(), "/userinfo", Some(&access_token)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let ui = json_body(ok).await;
    assert_eq!(ui["sub"], "pairwise-sub-77");
    assert!(
        ui.get("name").is_none(),
        "userinfo must never leak identity"
    );

    // A bogus token is rejected.
    let bad = send_get(app.clone(), "/userinfo", Some("not-a-real-token")).await;
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // A missing token is rejected.
    let missing = send_get(app, "/userinfo", None).await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
}
