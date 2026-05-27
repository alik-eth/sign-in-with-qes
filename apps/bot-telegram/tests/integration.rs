//! End-to-end bot-telegram tests against mock IdP + stub Telegram.
//!
//! These tests drive the OIDC callback handler directly via axum's
//! `oneshot`, bypassing the live HTTP server and the dispatcher loop.
//! The mock IdP signs `id_token` JWTs (ES256) with a baked-in test key;
//! the stub Telegram captures every outbound API call so we can assert
//! "invite link was created" / "DM was attempted".
//!
//! Test matrix:
//! 1. Happy path: callback issues a one-time invite link and DMs the user.
//! 2. Adulthood required but `age_over_18` absent in the token: no invite
//!    link created; HTTP 200 with a "claims unsatisfied" body.
//! 3. DM blocked by user (403): handler still returns 200 with the invite
//!    link visible in the rendered HTML body.

use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::Request;
use axum::response::Json;
use axum::routing::{get, post};
use axum::Router;
use bot_telegram::handlers::callback::{callback, CallbackState};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Deserialize;
use serde_json::{json, Value};
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig, StartVerifyOutcome};
use siwq_rp::platform::Platform;
use siwq_rp::storage::{sqlite::SqliteStorage, InstallSpec, Storage};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use teloxide::Bot;
use tokio::net::TcpListener;
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// Test fixture keypair.
//
// Generated once with:
//   openssl ecparam -name prime256v1 -genkey -noout -out priv_sec1.pem
//   openssl pkcs8 -topk8 -nocrypt -in priv_sec1.pem -out priv_pkcs8.pem
//   openssl ec -in priv_sec1.pem -pubout -text -noout
// Public key X || Y bytes (after dropping the leading 0x04) base64url-no-pad
// encoded into the JWKS below.
// ---------------------------------------------------------------------------

const ES256_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHuyUA2koQ5S2nOO/\n\
0efbg6VyVPe5fdOCqAfmJZxup7ahRANCAAQe4tIMrVUD/GnEdS8/IDwEYsRDYitI\n\
coCtl5bv/hnIbVwGp6EBYCQ5fk/pvFkIDB6KR62qoh1eA6EMhCJjuDIu\n\
-----END PRIVATE KEY-----\n";

const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"HuLSDK1VA_xpxHUvPyA8BGLEQ2IrSHKArZeW7_4ZyG0","y":"XAanoQFgJDl-T-m8WQgMHopHraqiHV4DoQyEImO4Mi4","kid":"k1","alg":"ES256","use":"sig"}]}"#;

// ---------------------------------------------------------------------------
// Telegram stub captures.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Captures {
    calls: Vec<(String, Value)>,
    /// If set, any `SendMessage` whose `chat_id` matches is rejected with 403.
    send_message_should_403_for_user: Option<i64>,
}

// ---------------------------------------------------------------------------
// Mock IdP. Mirrors the shape of 4a Task 8's mock — minus the consent screen,
// since `handle_callback` only hits `/token` and `/jwks` directly.
// ---------------------------------------------------------------------------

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

async fn spawn_mock_idp(include_age_over_18: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let issuer = base.clone();

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            {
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
            },
        )
        .route(
            "/jwks",
            get(|| async { Json(serde_json::from_str::<Value>(JWKS_JSON).unwrap()) }),
        )
        .route(
            "/token",
            post({
                let issuer = issuer.clone();
                move |Form(f): Form<TokenForm>| {
                    let issuer = issuer.clone();
                    async move {
                        // The integration test's "code" carries the nonce so the
                        // token endpoint can echo it back into the id_token.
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
// Stub Telegram. teloxide's `Bot::set_api_url(base)` produces requests of the
// shape `POST {base}/bot{token}/{Method}` with Method in PascalCase.
// ---------------------------------------------------------------------------

async fn spawn_stub_telegram(captures: Arc<Mutex<Captures>>) -> String {
    let cap_invite = captures.clone();
    let cap_send = captures.clone();
    let app = Router::new()
        .route(
            "/bottest-token/CreateChatInviteLink",
            post(move |Json(body): Json<Value>| {
                let cap = cap_invite.clone();
                async move {
                    cap.lock()
                        .unwrap()
                        .calls
                        .push(("CreateChatInviteLink".into(), body));
                    Json(json!({
                        "ok": true,
                        "result": {
                            "invite_link": "https://t.me/+abcdef",
                            "creator": { "id": 1, "is_bot": true, "first_name": "Bot" },
                            "creates_join_request": false,
                            "is_primary": false,
                            "is_revoked": false,
                            "member_limit": 1
                        }
                    }))
                }
            }),
        )
        .route(
            "/bottest-token/SendMessage",
            post(move |State(_): State<()>, Json(body): Json<Value>| {
                let cap = cap_send.clone();
                async move {
                    let force_403 = {
                        let c = cap.lock().unwrap();
                        c.send_message_should_403_for_user
                            .is_some_and(|u| body["chat_id"].as_i64() == Some(u))
                    };
                    if force_403 {
                        cap.lock()
                            .unwrap()
                            .calls
                            .push(("SendMessage:403".into(), body));
                        return Json(json!({
                            "ok": false,
                            "error_code": 403,
                            "description": "Forbidden: bot was blocked by the user"
                        }));
                    }
                    cap.lock().unwrap().calls.push(("SendMessage".into(), body));
                    Json(json!({
                        "ok": true,
                        "result": {
                            "message_id": 1,
                            "chat": { "id": 1, "type": "private", "first_name": "U" },
                            "date": 0
                        }
                    }))
                }
            }),
        )
        .with_state(());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

async fn build_core(rt: &BotsRuntime) -> Arc<BotCore> {
    let storage: Arc<dyn Storage> = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let core = BotCore::new(
        BotCoreConfig {
            runtime: rt.clone(),
        },
        storage,
    )
    .await
    .unwrap();
    Arc::new(core)
}

fn fixture_runtime(idp_base: &str) -> BotsRuntime {
    BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/siwq-it-never.db".into(),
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
                .uri(format!("/callback/{install_id}?state={state}&code={code}"))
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

/// Run start_verify on `core`, then crack open the resulting deep-link URL to
/// extract the `state` and `nonce` query params. Returns `(state, code)` ready
/// to feed back into `handle_callback` via the OIDC callback handler.
async fn start_and_extract_state(
    core: &BotCore,
    chat_user_id: &str,
    server_group_id: &str,
) -> (String, String) {
    let outcome = core
        .start_verify(Platform::Telegram, server_group_id, chat_user_id)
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
async fn callback_happy_path_issues_invite_link_and_dms_user() {
    let idp_base = spawn_mock_idp(false).await; // age_over_18 absent
    let captures = Arc::new(Mutex::new(Captures::default()));
    let tg_base = spawn_stub_telegram(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(&rt).await;
    let install_id = core
        .upsert_install(InstallSpec {
            platform: Platform::Telegram,
            server_group_id: "-1001234".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://placeholder/callback".into(),
            action_config_json:
                r#"{"action":"invite_link","target_chat_id":"-1001234","require_age_over_18":false}"#
                    .into(),
            created_by_email: "tg:1".into(),
        })
        .await
        .unwrap();

    let (state, code) = start_and_extract_state(&core, "42", "-1001234").await;

    let bot = Bot::new("test-token").set_api_url(tg_base.parse().unwrap());
    let cb_state = CallbackState {
        core: core.clone(),
        bot,
    };

    let (status, body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200, "callback should succeed; body: {body}");
    assert!(
        body.contains("https://t.me/+abcdef"),
        "invite link should appear in the rendered HTML; body: {body}"
    );

    let calls = captures.lock().unwrap().calls.clone();
    assert!(
        calls.iter().any(|(m, _)| m == "CreateChatInviteLink"),
        "CreateChatInviteLink should have been called; calls={calls:?}"
    );
    assert!(
        calls.iter().any(|(m, _)| m == "SendMessage"),
        "SendMessage (DM) should have been attempted; calls={calls:?}"
    );
}

#[tokio::test]
async fn callback_age_required_but_absent_does_not_issue_invite() {
    // age_over_18 absent in the issued token, but the install requires it.
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let tg_base = spawn_stub_telegram(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(&rt).await;
    let install_id = core
        .upsert_install(InstallSpec {
            platform: Platform::Telegram,
            server_group_id: "-1001234".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://placeholder/callback".into(),
            action_config_json:
                r#"{"action":"invite_link","target_chat_id":"-1001234","require_age_over_18":true}"#
                    .into(),
            created_by_email: "tg:1".into(),
        })
        .await
        .unwrap();

    let (state, code) = start_and_extract_state(&core, "42", "-1001234").await;

    let bot = Bot::new("test-token").set_api_url(tg_base.parse().unwrap());
    let cb_state = CallbackState {
        core: core.clone(),
        bot,
    };

    let (status, _body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);

    let calls = captures.lock().unwrap().calls.clone();
    let create_calls: Vec<_> = calls
        .iter()
        .filter(|(m, _)| m == "CreateChatInviteLink")
        .collect();
    assert!(
        create_calls.is_empty(),
        "should not issue invite link when claims unsatisfied; calls={calls:?}"
    );
}

#[tokio::test]
async fn dm_blocked_still_returns_200_and_invite_link_in_body() {
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    captures.lock().unwrap().send_message_should_403_for_user = Some(42);
    let tg_base = spawn_stub_telegram(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(&rt).await;
    let install_id = core
        .upsert_install(InstallSpec {
            platform: Platform::Telegram,
            server_group_id: "-1001234".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://placeholder/callback".into(),
            action_config_json: r#"{"action":"invite_link","target_chat_id":"-1001234"}"#.into(),
            created_by_email: "tg:1".into(),
        })
        .await
        .unwrap();

    let (state, code) = start_and_extract_state(&core, "42", "-1001234").await;

    let bot = Bot::new("test-token").set_api_url(tg_base.parse().unwrap());
    let cb_state = CallbackState {
        core: core.clone(),
        bot,
    };

    let (status, body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);
    assert!(
        body.contains("https://t.me/+abcdef"),
        "invite link must still be in the rendered HTML even if DM was 403'd; body: {body}"
    );

    let calls = captures.lock().unwrap().calls.clone();
    assert!(
        calls.iter().any(|(m, _)| m == "CreateChatInviteLink"),
        "invite link was created; calls={calls:?}"
    );
    assert!(
        calls.iter().any(|(m, _)| m == "SendMessage:403"),
        "DM 403 path should have been exercised; calls={calls:?}"
    );
}
