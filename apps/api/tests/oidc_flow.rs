//! End-to-end OIDC authorization-code flow test.
//!
//! Drives the full flow against the merged application router
//! ([`siwq_api::build_app`]): `GET /authorize` → submit a verified v16
//! fixture proof to `/authorize/verify` → follow the `code` redirect →
//! `POST /token` → validate the `id_token` against the published JWKS. It
//! also pins the pseudonymity invariants: the same human is one account but
//! a different `sub` at every relying party.
//!
//! The proof is generated in-test from the committed fixtures via the prover
//! (a dev-only feature) so it always matches the current circuit.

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

use siwq_api::committee::MockCommitteeClient;
use siwq_api::config::Config;
use siwq_api::oidc::jwt::OidcKeys;
use siwq_api::oidc::OidcState;
use siwq_api::state::AppState;
use siwq_api::trust::TrustedList;
use siwq_api::verifier::ProofVerifier;
use siwq_api::{build_app, challenges, clients, db, public_blob, util};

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
    let keys =
        Arc::new(OidcKeys::from_pem(TEST_SIGNING_KEY_PEM, ISSUER).expect("load signing key"));
    OidcState {
        app,
        keys,
        committee: Arc::new(MockCommitteeClient::new()),
        committee_pubkey_hex: None,
    }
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

async fn send_get(app: Router, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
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

/// Run one full OIDC login for `(client_id, redirect_uri)` and return the
/// pairwise `sub` the relying party sees.
async fn run_login(app: &Router, state: &OidcState, client_id: &str, redirect_uri: &str) -> String {
    // 1. GET /authorize — the front door serves the QES login UI.
    let authz_uri = format!(
        "/authorize?client_id={client_id}&redirect_uri={}&response_type=code\
         &scope=openid&state=rp-state&nonce=oidc-nonce\
         &code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        enc(redirect_uri),
    );
    let authz = send_get(app.clone(), &authz_uri, None).await;
    assert_eq!(
        authz.status(),
        StatusCode::OK,
        "GET /authorize must serve the login UI"
    );

    // 2. Seed the QES freshness challenge bound to the fixture proof.
    let public = public_blob::parse(PUBLIC_BLOB).expect("parse fixture public blob");
    let challenge_id = format!("chal-{}", util::random_hex(8));
    challenges::insert_challenge(
        &state.app.db,
        &challenge_id,
        &public.nonce,
        "fixture-context",
        &public.context_hash,
        300,
    )
    .await
    .expect("seed the QES challenge");

    // 3. POST /authorize/verify — submit the proof, receive the code redirect.
    let submit = post_json(
        app.clone(),
        "/authorize/verify",
        &serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "rp-state",
            "nonce": "oidc-nonce",
            "code_challenge": PKCE_CHALLENGE,
            "challenge_id": challenge_id,
            "proof": util::b64_encode(fixture_proof()),
            "public_blob": util::b64_encode(PUBLIC_BLOB),
        }),
    )
    .await;
    assert_eq!(
        submit.status(),
        StatusCode::OK,
        "a verified proof yields a 200 with the relying-party redirect target"
    );
    let submit_body = json_body(submit).await;
    let redirect_to = if submit_body.get("consent_required").and_then(Value::as_bool)
        == Some(true)
    {
        // First login to this RP — clear the consent screen with `allow`.
        let ticket = submit_body["ticket"]
            .as_str()
            .expect("a consent ticket on the first login");
        let consent = post_json(
            app.clone(),
            "/authorize/consent",
            &serde_json::json!({ "ticket": ticket, "decision": "allow" }),
        )
        .await;
        assert_eq!(consent.status(), StatusCode::OK, "consent allow succeeds");
        json_body(consent).await["redirect_to"]
            .as_str()
            .expect("a redirect_to field")
            .to_string()
    } else {
        // A returning user — straight to the code, no consent screen.
        submit_body["redirect_to"]
            .as_str()
            .expect("a redirect_to field")
            .to_string()
    };
    assert!(redirect_to.starts_with(&format!("{redirect_uri}?")));
    assert_eq!(
        query_param(&redirect_to, "state").as_deref(),
        Some("rp-state")
    );
    let code = query_param(&redirect_to, "code").expect("an authorization code");

    // 4. POST /token — exchange the code for tokens.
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
    assert_eq!(
        token_resp.status(),
        StatusCode::OK,
        "code exchange succeeds"
    );
    let tokens = json_body(token_resp).await;
    let id_token = tokens["id_token"]
        .as_str()
        .expect("an id_token")
        .to_string();
    let access_token = tokens["access_token"]
        .as_str()
        .expect("an access_token")
        .to_string();

    // 5. Validate the id_token against the published JWKS.
    let jwks = json_body(send_get(app.clone(), "/.well-known/jwks.json", None).await).await;
    let jwk = &jwks["keys"][0];
    let mut sec1 = vec![0x04u8];
    sec1.extend_from_slice(&URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap());
    sec1.extend_from_slice(&URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap());
    let verifying_key =
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("rebuild key from JWKS");

    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let sig = p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
        .expect("es256 signature");
    verifying_key
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("the id_token must verify against the JWKS key");

    let claims = jwt_segment(&id_token, 1);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["acr"], "eidas-qes");
    assert_eq!(claims["nonce"], "oidc-nonce");
    let sub = claims["sub"].as_str().expect("a sub claim").to_string();

    // 6. /userinfo resolves the access token to the same subject.
    let userinfo = json_body(send_get(app.clone(), "/userinfo", Some(&access_token)).await).await;
    assert_eq!(
        userinfo["sub"], sub,
        "the /userinfo subject must match the id_token subject"
    );

    sub
}

/// The full authorization-code flow end to end, plus the pseudonymity
/// invariants: one human is one account, with a stable per-RP `sub` and a
/// distinct `sub` at each relying party.
#[tokio::test]
#[ignore = "v2: blocked on circuits Task 5 (v17 fixture regeneration)"]
async fn end_to_end_oidc_authorization_code_flow() {
    let state = test_state().await;
    clients::register_client(
        &state.app.db,
        "rp-one",
        "Relying Party One",
        &["https://rp-one.test/cb".to_string()],
        None,
    )
    .await
    .expect("register rp-one");
    clients::register_client(
        &state.app.db,
        "rp-two",
        "Relying Party Two",
        &["https://rp-two.test/cb".to_string()],
        None,
    )
    .await
    .expect("register rp-two");

    let app = build_app(state.clone());

    // Two logins for the SAME human (the same fixture proof) at rp-one, and
    // one at rp-two.
    let sub_one_a = run_login(&app, &state, "rp-one", "https://rp-one.test/cb").await;
    let sub_one_b = run_login(&app, &state, "rp-one", "https://rp-one.test/cb").await;
    let sub_two = run_login(&app, &state, "rp-two", "https://rp-two.test/cb").await;

    assert_eq!(
        sub_one_a, sub_one_b,
        "the same human at the same relying party gets a stable pairwise sub"
    );
    assert_ne!(
        sub_one_a, sub_two,
        "the same human at a different relying party gets a different sub"
    );

    // The sub is a 256-bit lowercase-hex pseudonym — never identity.
    assert_eq!(sub_one_a.len(), 64);
    assert!(sub_one_a
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // 1 human = 1 account across every login and every relying party.
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&state.app.db)
        .await
        .expect("count accounts");
    assert_eq!(accounts, 1, "all logins resolve to exactly one account");
}
