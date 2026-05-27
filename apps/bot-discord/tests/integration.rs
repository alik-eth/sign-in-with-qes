//! End-to-end bot-discord tests against mock IdP + stub Discord REST.
//!
//! The test rig stitches together:
//!   * a mock OIDC IdP (axum) that signs id_tokens with a baked-in ES256 key,
//!   * a stub Discord REST API (axum) that captures every outbound call and
//!     can be configured to 403 selected endpoints (role grant / DM open),
//!   * a real `BotCore` over an in-memory SQLite,
//!   * the real `callback` + `interactions` handlers driven via `tower::oneshot`.
//!
//! Test matrix:
//!   1. Happy path: callback → role grant + DM.
//!   2. Adulthood required but absent: no role grant.
//!   3. DM blocked by user (403): handler still 200; role still granted.
//!   4. Signature verify rejects a tampered interaction body.

use axum::body::Body;
use axum::http::Request;
use axum::response::Json;
use axum::routing::{get, post, put};
use axum::Router;
use bot_discord::dispatch::AppDeps;
use bot_discord::handlers::callback::{callback, CallbackState};
use bot_discord::handlers::interactions::{interactions, InteractionState};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig, StartVerifyOutcome};
use siwq_rp::platform::Platform;
use siwq_rp::storage::{sqlite::SqliteStorage, InstallSpec, Storage};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;
use twilight_http::Client;

// ---------------------------------------------------------------------------
// Test fixture ES256 keypair.
//
// Generated once with:
//   openssl ecparam -name prime256v1 -genkey -noout -out priv_sec1.pem
//   openssl pkcs8 -topk8 -nocrypt -in priv_sec1.pem -out priv_pkcs8.pem
//   openssl ec -in priv_sec1.pem -pubout -text -noout
// Public X || Y bytes (after dropping the 0x04 prefix) base64url-no-pad
// encoded into the JWKS below.
// ---------------------------------------------------------------------------

const ES256_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtGac2/+YpSf5C2cy\n\
gO9WTv3C/HGgRfA7BUiuebShT8ShRANCAAQKGJBtoPUWYpu/ukKW6QsrxbpntOu7\n\
Sdq2O9VjHm00nTcomHzEmRSl19KQJvupuGWWr2ulLEo3FCx+Df7D1toi\n\
-----END PRIVATE KEY-----\n";

const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"ChiQbaD1FmKbv7pClukLK8W6Z7Tru0natjvVYx5tNJ0","y":"NyiYfMSZFKXX0pAm-6m4ZZava6UsSjcULH4N_sPW2iI","alg":"ES256","use":"sig"}]}"#;

// ---------------------------------------------------------------------------
// Stub captures.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Captures {
    calls: Vec<(String, String, Value)>, // (method, path, body)
    #[allow(dead_code)]
    grant_role_should_403: bool,
    dm_should_403: bool,
}

// ---------------------------------------------------------------------------
// Mock IdP. Mirrors 4b's shape, with the only routes BotCore::handle_callback
// reaches at runtime: discovery, JWKS, token.
// ---------------------------------------------------------------------------

async fn spawn_mock_idp(include_age_over_18: bool) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct TokenForm {
        #[allow(dead_code)]
        grant_type: String,
        code: String,
        #[allow(dead_code)]
        redirect_uri: String,
        client_id: String,
        #[allow(dead_code)]
        client_secret: String,
        #[allow(dead_code)]
        code_verifier: String,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let issuer = base.clone();

    let app = Router::new()
        .route("/.well-known/openid-configuration", {
            let b = base.clone();
            get(move || {
                let b = b.clone();
                async move {
                    Json(json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "jwks_uri": format!("{b}/jwks"),
                        "id_token_signing_alg_values_supported": ["ES256"]
                    }))
                }
            })
        })
        .route(
            "/jwks",
            get(|| async { Json(serde_json::from_str::<Value>(JWKS_JSON).unwrap()) }),
        )
        .route(
            "/token",
            post({
                let issuer = issuer.clone();
                move |axum::extract::Form(f): axum::extract::Form<TokenForm>| {
                    let issuer = issuer.clone();
                    async move {
                        // Integration test convention: the "code" carries the
                        // nonce so we can echo it back into the id_token without
                        // running a real /authorize endpoint.
                        let nonce = f.code.strip_prefix("code-").unwrap_or("").to_string();
                        let mut claims = json!({
                            "iss": issuer,
                            "aud": f.client_id,
                            "sub": "user-sub-1",
                            "exp": 9_999_999_999i64,
                            "iat": 1_700_000_000i64,
                            "nonce": nonce,
                            "acr": "eidas-qes",
                        });
                        if include_age_over_18 {
                            claims["age_over_18"] = json!(true);
                        }
                        let mut header = Header::new(Algorithm::ES256);
                        header.kid = Some("k1".into());
                        let id_token = encode(
                            &header,
                            &claims,
                            &EncodingKey::from_ec_pem(ES256_PRIV_PEM.as_bytes()).unwrap(),
                        )
                        .unwrap();
                        Json(json!({
                            "id_token": id_token,
                            "access_token": "at",
                            "expires_in": 600,
                            "token_type": "Bearer"
                        }))
                    }
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

// ---------------------------------------------------------------------------
// Stub Discord REST. twilight-http's `proxy(host, true)` makes the client
// emit `http://{host}/api/v10/...` requests against this listener.
// ---------------------------------------------------------------------------

async fn spawn_stub_discord(captures: Arc<Mutex<Captures>>) -> Arc<Client> {
    let cap_role = captures.clone();
    let cap_dm_open = captures.clone();
    let cap_dm_send = captures.clone();
    let app = Router::new()
        .route(
            "/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}",
            put(
                move |axum::extract::Path((g, u, r)): axum::extract::Path<(
                    String,
                    String,
                    String,
                )>| {
                    let cap = cap_role.clone();
                    async move {
                        let should_403 = cap.lock().unwrap().grant_role_should_403;
                        cap.lock().unwrap().calls.push((
                            "PUT".into(),
                            format!("/guilds/{g}/members/{u}/roles/{r}"),
                            json!({}),
                        ));
                        if should_403 {
                            (
                                axum::http::StatusCode::FORBIDDEN,
                                axum::Json(json!({"code": 50013, "message": "Missing Permissions"})),
                            )
                        } else {
                            (axum::http::StatusCode::NO_CONTENT, axum::Json(json!(null)))
                        }
                    }
                },
            ),
        )
        .route(
            "/api/v10/users/@me/channels",
            post(move |_: axum::Json<Value>| {
                let cap = cap_dm_open.clone();
                async move {
                    let should_403 = cap.lock().unwrap().dm_should_403;
                    cap.lock().unwrap().calls.push((
                        "POST".into(),
                        "/users/@me/channels".into(),
                        json!({}),
                    ));
                    if should_403 {
                        (
                            axum::http::StatusCode::FORBIDDEN,
                            axum::Json(json!({
                                "code": 50007,
                                "message": "Cannot send messages to this user"
                            })),
                        )
                    } else {
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(json!({"id": "5555", "type": 1})),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/v10/channels/{channel_id}/messages",
            post(
                move |_path: axum::extract::Path<String>, _body: axum::Json<Value>| {
                    let cap = cap_dm_send.clone();
                    async move {
                        cap.lock().unwrap().calls.push((
                            "POST".into(),
                            "/channels/messages".into(),
                            json!({}),
                        ));
                        Json(json!({"id": "1", "channel_id": "5555", "content": "ok"}))
                    }
                },
            ),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    Arc::new(
        Client::builder()
            .token("Bot test-token".into())
            .proxy(format!("127.0.0.1:{}", addr.port()), true)
            .build(),
    )
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

async fn build_core(rt: BotsRuntime) -> Arc<BotCore> {
    let storage: Arc<dyn Storage> = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let core = BotCore::new(BotCoreConfig { runtime: rt }, storage)
        .await
        .unwrap();
    Arc::new(core)
}

fn fixture_runtime(idp_base: &str) -> BotsRuntime {
    BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/never.db".into(),
        secret_key: [0xAB; 32],
    }
}

async fn drive_callback(
    install_id: i64,
    state: &str,
    code: &str,
    cb_state: CallbackState,
) -> (u16, String) {
    let app = Router::new()
        .route("/callback/{install_id}", get(callback))
        .with_state(cb_state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/callback/{install_id}?state={state}&code={code}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, body)
}

async fn start_and_extract_state(
    core: &BotCore,
    chat_user_id: &str,
    server_group_id: &str,
) -> (String, String) {
    let outcome = core
        .start_verify(Platform::Discord, server_group_id, chat_user_id)
        .await
        .unwrap();
    let url = match outcome {
        StartVerifyOutcome::DeepLink { url, .. } => url,
        other => panic!("expected DeepLink, got {other:?}"),
    };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    let state = qs.get("state").cloned().expect("state param");
    let nonce = qs.get("nonce").cloned().expect("nonce param");
    let code = format!("code-{nonce}");
    (state, code)
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_happy_path_grants_role() {
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let http = spawn_stub_discord(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(rt.clone()).await;
    let install_id = core
        .upsert_install(InstallSpec {
            platform: Platform::Discord,
            server_group_id: "1111".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://placeholder/callback".into(),
            action_config_json:
                r#"{"action":"grant_role","role_id":"300","require_age_over_18":false}"#.into(),
            created_by_email: "discord:1".into(),
        })
        .await
        .unwrap();

    let (state, code) = start_and_extract_state(&core, "42", "1111").await;

    let cb_state = CallbackState {
        core: core.clone(),
        http: http.clone(),
    };
    let (status, body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200, "callback should succeed; body: {body}");
    assert!(
        body.to_lowercase().contains("verified"),
        "success page should mention 'verified'; body: {body}"
    );

    let calls = captures.lock().unwrap().calls.clone();
    assert!(
        calls
            .iter()
            .any(|(m, p, _)| m == "PUT" && p == "/guilds/1111/members/42/roles/300"),
        "role grant PUT should have been issued; calls={calls:?}"
    );
}

#[tokio::test]
async fn callback_age_required_but_absent_does_not_grant_role() {
    let idp_base = spawn_mock_idp(false).await; // age_over_18 absent
    let captures = Arc::new(Mutex::new(Captures::default()));
    let http = spawn_stub_discord(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(rt.clone()).await;
    let install_id = core
        .upsert_install(InstallSpec {
            platform: Platform::Discord,
            server_group_id: "1111".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://placeholder/callback".into(),
            action_config_json:
                r#"{"action":"grant_role","role_id":"300","require_age_over_18":true}"#.into(),
            created_by_email: "discord:1".into(),
        })
        .await
        .unwrap();

    let (state, code) = start_and_extract_state(&core, "42", "1111").await;

    let cb_state = CallbackState {
        core: core.clone(),
        http: http.clone(),
    };
    let (status, _body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);

    let calls = captures.lock().unwrap().calls.clone();
    let grant_calls: Vec<_> = calls
        .iter()
        .filter(|(m, p, _)| m == "PUT" && p.starts_with("/guilds/"))
        .collect();
    assert!(
        grant_calls.is_empty(),
        "no role grant should be made when claims unsatisfied; calls={calls:?}"
    );
}

#[tokio::test]
async fn dm_blocked_still_returns_200_and_grants_role() {
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    captures.lock().unwrap().dm_should_403 = true;
    let http = spawn_stub_discord(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(rt.clone()).await;
    let install_id = core
        .upsert_install(InstallSpec {
            platform: Platform::Discord,
            server_group_id: "1111".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://placeholder/callback".into(),
            action_config_json: r#"{"action":"grant_role","role_id":"300"}"#.into(),
            created_by_email: "discord:1".into(),
        })
        .await
        .unwrap();

    let (state, code) = start_and_extract_state(&core, "42", "1111").await;

    let cb_state = CallbackState {
        core: core.clone(),
        http: http.clone(),
    };
    let (status, body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);
    assert!(
        body.to_lowercase().contains("verified"),
        "success page should still render; body: {body}"
    );

    let calls = captures.lock().unwrap().calls.clone();
    assert!(
        calls
            .iter()
            .any(|(m, p, _)| m == "PUT" && p == "/guilds/1111/members/42/roles/300"),
        "role grant must still happen even if DM 403s; calls={calls:?}"
    );
}

#[tokio::test]
async fn signature_verify_rejects_tampered_body() {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();

    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let http = spawn_stub_discord(captures.clone()).await;
    let rt = fixture_runtime(&idp_base);
    let core = build_core(rt.clone()).await;

    let deps = AppDeps {
        core,
        runtime: rt,
        http: http.clone(),
        public_base_url: "http://example".into(),
    };
    let int_state = InteractionState {
        deps,
        public_key: vk,
    };

    let app = Router::new()
        .route("/discord/interactions", post(interactions))
        .with_state(int_state);

    let ts = "1700000000";
    let body = b"{\"type\":1}";
    // Sign a DIFFERENT body than what we send → signature must not verify.
    let mut msg = ts.as_bytes().to_vec();
    msg.extend_from_slice(b"{\"type\":2}");
    let sig = hex::encode(sk.sign(&msg).to_bytes());

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/discord/interactions")
                .header("x-signature-ed25519", sig)
                .header("x-signature-timestamp", ts)
                .header("content-type", "application/json")
                .body(Body::from(&body[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}
