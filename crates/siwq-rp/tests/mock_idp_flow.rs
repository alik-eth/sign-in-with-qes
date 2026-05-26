//! End-to-end mock IdP flow.
//!
//! Spins up an axum-served mock IdP on a random local port that implements
//! the three endpoints `OidcRpClient` consumes — discovery, JWKS, token —
//! then drives `BotCore::start_verify -> handle_callback` through it.

use siwq_rp::{
    config::BotsRuntime,
    core::{BotCore, BotCoreConfig, StartVerifyOutcome},
    platform::Platform,
    storage::{sqlite::SqliteStorage, InstallSpec, Storage},
};
use std::sync::Arc;

mod fixtures;
use fixtures::{ES256_PRIV_PEM, JWKS_JSON};

/// Form body the bot's `/token` POST carries — must match
/// `oidc::flow::exchange_code`'s six form fields exactly so axum's `Form`
/// extractor doesn't 400 on us.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct TokenForm {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    client_secret: String,
    code_verifier: String,
}

/// Spawn a mock IdP. `include_age_over_18` controls whether the issued
/// id_token includes the `age_over_18: true` claim. The nonce is recovered
/// from the `code` parameter the bot POSTs back: `start_verify` issues a
/// random OIDC nonce, the test sets `code = "code-{nonce}"` (positive) or
/// `code = "code-noaov-{nonce}"` (negative, but `include_age_over_18`
/// already controls the IdP-side behavior, so the prefix here is just a
/// label).
async fn start_mock_idp(include_age_over_18: bool) -> (String, tokio::task::JoinHandle<()>) {
    use axum::{
        extract::Form,
        response::Json,
        routing::{get, post},
        Router,
    };
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde_json::json;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let issuer = base.clone();

    // Snapshot the issuer string into each route's closure.
    let disco_issuer = issuer.clone();
    let token_issuer = issuer.clone();

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let issuer = disco_issuer.clone();
                async move {
                    Json(json!({
                        "issuer": issuer,
                        "authorization_endpoint": format!("{issuer}/authorize"),
                        "token_endpoint": format!("{issuer}/token"),
                        "jwks_uri": format!("{issuer}/jwks"),
                        "id_token_signing_alg_values_supported": ["ES256"],
                    }))
                }
            }),
        )
        .route(
            "/jwks",
            get(|| async {
                Json(serde_json::from_str::<serde_json::Value>(JWKS_JSON).unwrap())
            }),
        )
        .route(
            "/token",
            post(move |Form(form): Form<TokenForm>| {
                let issuer = token_issuer.clone();
                let aud = form.client_id.clone();
                async move {
                    // Recover the bot-issued OIDC nonce from the code.
                    // Positive test:  code = "code-{nonce}"
                    // Negative test:  code = "code-noaov-{nonce}"
                    let nonce = form
                        .code
                        .strip_prefix("code-")
                        .and_then(|rest| {
                            rest.strip_prefix("noaov-").or(Some(rest))
                        })
                        .unwrap_or("")
                        .to_string();

                    let mut claims = serde_json::Map::new();
                    claims.insert("iss".into(), json!(issuer));
                    claims.insert("aud".into(), json!(aud));
                    claims.insert("sub".into(), json!("user-sub-1"));
                    claims.insert("exp".into(), json!(9_999_999_999i64));
                    claims.insert("iat".into(), json!(1_700_000_000i64));
                    claims.insert("nonce".into(), json!(nonce));
                    claims.insert("acr".into(), json!("eidas-qes"));
                    if include_age_over_18 {
                        claims.insert("age_over_18".into(), json!(true));
                    }

                    let mut header = Header::new(Algorithm::ES256);
                    header.kid = Some("k1".into());
                    let id_token = encode(
                        &header,
                        &serde_json::Value::Object(claims),
                        &EncodingKey::from_ec_pem(ES256_PRIV_PEM.as_bytes()).unwrap(),
                    )
                    .unwrap();

                    Json(json!({
                        "id_token": id_token,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }))
                }
            }),
        );

    let handle =
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (base, handle)
}

fn install_spec(
    rt: &BotsRuntime,
    group: &str,
    action_config_json: &str,
) -> InstallSpec {
    InstallSpec {
        platform: Platform::Telegram,
        server_group_id: group.into(),
        oidc_client_id: "client-1".into(),
        oidc_client_secret: rt.wrap_secret("the-secret"),
        redirect_uri: "https://bots.example/telegram/1/callback".into(),
        action_config_json: action_config_json.into(),
        created_by_email: "ops@example".into(),
    }
}

#[tokio::test]
async fn full_round_trip_telegram_install() {
    let (idp_base, _h) = start_mock_idp(false).await;

    let rt = BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/never-touched.db".into(),
        secret_key: [0xAB; 32],
    };
    let storage = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let storage_dyn: Arc<dyn Storage> = storage.clone();
    let core = BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage_dyn)
        .await
        .unwrap();

    let install_id = core
        .upsert_install(install_spec(&rt, "-1001234", r#"{"action":"unrestrict"}"#))
        .await
        .unwrap();

    let StartVerifyOutcome::DeepLink { url, .. } = core
        .start_verify(Platform::Telegram, "-1001234", "user-1")
        .await
        .unwrap()
    else {
        panic!("expected DeepLink");
    };

    let parsed = url::Url::parse(&url).unwrap();
    let qs: std::collections::HashMap<_, _> = parsed.query_pairs().collect();
    let state_token = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();

    let code = format!("code-{nonce}");

    let out = core
        .handle_callback(Platform::Telegram, install_id, &state_token, &code)
        .await
        .unwrap();
    assert_eq!(out.chat_user_id, "user-1");
    assert_eq!(out.claims.oidc_sub, "user-sub-1");
    assert_eq!(out.claims.acr, "eidas-qes");
    assert!(
        out.install_satisfies_claims,
        "install has no age requirement -> should be satisfied"
    );

    // Replay the same state_token+code -> the pending row was consumed,
    // so the second callback must error with the "expired or already used"
    // kind.
    let err = core
        .handle_callback(Platform::Telegram, install_id, &state_token, &code)
        .await
        .unwrap_err();
    let s = err.to_string();
    assert!(
        s.contains("state expired or already used"),
        "unexpected replay error: {s}"
    );

    // A second start_verify for the same (install, chat_user) must short
    // circuit with AlreadyVerified because the verifications row was written.
    let already = core
        .start_verify(Platform::Telegram, "-1001234", "user-1")
        .await
        .unwrap();
    assert!(matches!(already, StartVerifyOutcome::AlreadyVerified { .. }));
}

#[tokio::test]
async fn age_over_18_required_but_absent_records_unsatisfied() {
    // Mock IdP does NOT include `age_over_18` in the issued id_token...
    let (idp_base, _h) = start_mock_idp(false).await;

    let rt = BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/never-touched.db".into(),
        secret_key: [0xCD; 32],
    };
    let storage = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let storage_dyn: Arc<dyn Storage> = storage.clone();
    let core = BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage_dyn)
        .await
        .unwrap();

    // ...but the install DOES require it.
    let install_id = core
        .upsert_install(install_spec(
            &rt,
            "-1009999",
            r#"{"action":"unrestrict","require_age_over_18":true}"#,
        ))
        .await
        .unwrap();

    let StartVerifyOutcome::DeepLink { url, .. } = core
        .start_verify(Platform::Telegram, "-1009999", "user-1")
        .await
        .unwrap()
    else {
        panic!("expected DeepLink");
    };

    let parsed = url::Url::parse(&url).unwrap();
    let qs: std::collections::HashMap<_, _> = parsed.query_pairs().collect();
    let state_token = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();

    // Use the "noaov-" label prefix purely as a documentation hint; the
    // mock IdP's behavior here is controlled by `include_age_over_18=false`
    // baked into the route at spawn time.
    let code = format!("code-noaov-{nonce}");

    let out = core
        .handle_callback(Platform::Telegram, install_id, &state_token, &code)
        .await
        .unwrap();

    assert_eq!(out.chat_user_id, "user-1");
    assert_eq!(out.claims.acr, "eidas-qes");
    assert_eq!(
        out.claims.age_over_18, None,
        "IdP did not issue age_over_18; claim should be None"
    );
    assert!(
        !out.install_satisfies_claims,
        "install requires age_over_18 but token has no age_over_18 -> unsatisfied"
    );

    // Per the plan's recommended semantic: the verifications row IS written
    // regardless of satisfaction so the bot can DM the user about it; only
    // `install_satisfies_claims=false` gates the native action.
    let row = storage
        .get_verification(install_id, "user-1")
        .await
        .unwrap();
    assert!(
        row.is_some(),
        "verifications row should still be written even when claim is unsatisfied"
    );
}
