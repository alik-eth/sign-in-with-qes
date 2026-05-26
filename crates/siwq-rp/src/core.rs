//! BotCore — the facade bot binaries depend on.

use crate::config::BotsRuntime;
use crate::oidc::OidcRpClient;
use crate::platform::{InstallId, Platform};
use crate::state::{self, StateBody};
use crate::storage::{Install, InstallSpec, PendingVerification, Storage, Verification};
use crate::BotCoreError;
use rand::RngCore;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const PENDING_TTL_SECS: i64 = 600; // 10 min

#[derive(Debug, Clone)]
pub struct BotCoreConfig {
    pub runtime: BotsRuntime,
}

#[derive(Debug, Clone)]
pub struct VerifiedClaims {
    pub oidc_sub: String,
    pub acr: String,
    pub age_over_18: Option<bool>,
    pub verified_at: i64,
}

#[derive(Debug, Clone)]
pub enum StartVerifyOutcome {
    DeepLink { url: String, expires_at: i64 },
    NotConfigured,
    AlreadyVerified { verified_at: i64 },
}

#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    pub install: Install,
    pub chat_user_id: String,
    pub claims: VerifiedClaims,
    pub install_satisfies_claims: bool,
}

pub struct BotCore {
    cfg: BotCoreConfig,
    storage: Arc<dyn Storage>,
    oidc: OidcRpClient,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn new_state_nonce() -> String {
    use base64::Engine;
    let mut buf = [0u8; 8];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn new_oidc_nonce() -> String {
    use base64::Engine;
    let mut buf = [0u8; 16];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Whether the install's `action_config_json` opts into requiring an
/// `age_over_18 == true` claim. Per the 4a design spec the action config is
/// opaque JSON; bot binaries (4b/4c) interpret the rest. We only look for
/// a top-level boolean `require_age_over_18`.
fn install_requires_adulthood(install: &Install) -> bool {
    serde_json::from_str::<serde_json::Value>(&install.action_config_json)
        .ok()
        .and_then(|v| {
            v.get("require_age_over_18")
                .and_then(|b| b.as_bool())
        })
        .unwrap_or(false)
}

impl BotCore {
    pub async fn new(
        cfg: BotCoreConfig,
        storage: Arc<dyn Storage>,
    ) -> Result<Self, BotCoreError> {
        let oidc = OidcRpClient::from_base_url(&cfg.runtime.idp_base_url).await?;
        Ok(Self { cfg, storage, oidc })
    }

    pub async fn upsert_install(
        &self,
        spec: InstallSpec,
    ) -> Result<InstallId, BotCoreError> {
        self.storage
            .upsert_install(spec)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))
    }

    pub async fn get_install(
        &self,
        platform: Platform,
        server_group_id: &str,
    ) -> Result<Option<Install>, BotCoreError> {
        self.storage
            .get_install(platform, server_group_id)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))
    }

    pub async fn start_verify(
        &self,
        platform: Platform,
        server_group_id: &str,
        chat_user_id: &str,
    ) -> Result<StartVerifyOutcome, BotCoreError> {
        let install = match self
            .storage
            .get_install(platform, server_group_id)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))?
        {
            Some(i) => i,
            None => return Ok(StartVerifyOutcome::NotConfigured),
        };
        if let Some(v) = self
            .storage
            .get_verification(install.install_id, chat_user_id)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))?
        {
            return Ok(StartVerifyOutcome::AlreadyVerified {
                verified_at: v.verified_at,
            });
        }
        let issued_at = now();
        let pkce = self.oidc.new_pkce();
        let oidc_nonce = new_oidc_nonce();
        let state_body = StateBody {
            install_id: install.install_id.0,
            chat_user_id: chat_user_id.into(),
            nonce_b64: new_state_nonce(),
            issued_at,
        };
        let state_token = state::mint(&self.cfg.runtime.secret_key, &state_body);
        let expires_at = issued_at + PENDING_TTL_SECS;
        self.storage
            .insert_pending(PendingVerification {
                state_token: state_token.clone(),
                install_id: install.install_id,
                chat_user_id: chat_user_id.into(),
                pkce_verifier: pkce.verifier,
                oidc_nonce: oidc_nonce.clone(),
                expires_at,
                consumed: false,
            })
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))?;
        let url = self.oidc.auth_url(&crate::oidc::AuthUrlRequest {
            client_id: &install.oidc_client_id,
            redirect_uri: &install.redirect_uri,
            state: &state_token,
            nonce: &oidc_nonce,
            code_challenge: &pkce.challenge,
        })?;
        Ok(StartVerifyOutcome::DeepLink { url, expires_at })
    }

    pub async fn handle_callback(
        &self,
        platform: Platform,
        install_id: InstallId,
        state_token: &str,
        code: &str,
    ) -> Result<VerifyOutcome, BotCoreError> {
        // HMAC check is necessary but not sufficient; the storage row is canonical.
        let body = state::verify(&self.cfg.runtime.secret_key, state_token)?;
        // Defense-in-depth: reject cross-install state tokens BEFORE consuming
        // the pending row, so a leaked state token for install A cannot be used
        // to burn its pending row by replaying it against install B's callback.
        if InstallId(body.install_id) != install_id {
            return Err(BotCoreError::IdpRejected {
                kind: "state install mismatch".into(),
            });
        }
        let pending = self
            .storage
            .consume_pending(state_token)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))?
            .ok_or_else(|| BotCoreError::IdpRejected {
                kind: "state expired or already used".into(),
            })?;
        if pending.install_id != install_id {
            return Err(BotCoreError::IdpRejected {
                kind: "state install mismatch".into(),
            });
        }
        let install = self
            .storage
            .get_install_by_id(install_id)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))?
            .ok_or_else(|| BotCoreError::MisconfiguredInstall {
                reason: "install missing".into(),
            })?;
        if install.platform != platform {
            return Err(BotCoreError::IdpRejected {
                kind: "state platform mismatch".into(),
            });
        }
        let secret = self
            .cfg
            .runtime
            .unwrap_secret(&install.oidc_client_secret)
            .map_err(|e| BotCoreError::MisconfiguredInstall {
                reason: e.to_string(),
            })?;
        let tokens = self
            .oidc
            .exchange_code(
                &install.oidc_client_id,
                &secret,
                &install.redirect_uri,
                code,
                &pending.pkce_verifier,
            )
            .await?;
        let jwks = self.oidc.jwks().await?;
        let claims = crate::oidc::id_token::validate(
            &tokens.id_token,
            &jwks,
            &self.oidc.discovery.issuer,
            &install.oidc_client_id,
            &pending.oidc_nonce,
            now(),
        )?;
        let verified_at = now();
        self.storage
            .upsert_verification(Verification {
                install_id,
                chat_user_id: pending.chat_user_id.clone(),
                oidc_sub: claims.sub.clone(),
                acr: claims.acr.clone().unwrap_or_default(),
                age_over_18: claims.age_over_18,
                verified_at,
            })
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))?;

        // Correction vs plan snippet (deviation, see Task 7 notes):
        // "install_satisfies_claims" is true iff the install's requirements
        // are met by the user's proven claims, i.e. the install either does
        // not require adulthood OR the user proved age_over_18.
        let install_satisfies_claims =
            !install_requires_adulthood(&install) || claims.age_over_18.unwrap_or(false);

        Ok(VerifyOutcome {
            install,
            chat_user_id: pending.chat_user_id,
            claims: VerifiedClaims {
                oidc_sub: claims.sub,
                acr: claims.acr.unwrap_or_default(),
                age_over_18: claims.age_over_18,
                verified_at,
            },
            install_satisfies_claims,
        })
    }

    pub async fn revoke_verification(
        &self,
        install_id: InstallId,
        chat_user_id: &str,
    ) -> Result<(), BotCoreError> {
        self.storage
            .delete_verification(install_id, chat_user_id)
            .await
            .map_err(|e| BotCoreError::Storage(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OidcClientSecret;
    use crate::storage::sqlite::SqliteStorage;
    use axum::{routing::get, Json, Router};
    use serde_json::json;

    /// Spin up an inline axum mock IdP that serves a minimal discovery doc.
    /// Tests 1, 2, 4, 5 never reach `/token` or `/jwks`; test 3 only reads
    /// the discovery doc's `authorization_endpoint` to build the auth URL.
    async fn spawn_mock_idp() -> url::Url {
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(|| async {
                Json(json!({
                    "issuer": "https://mock-idp.example",
                    "authorization_endpoint": "https://mock-idp.example/authorize",
                    "token_endpoint": "https://mock-idp.example/token",
                    "jwks_uri": "https://mock-idp.example/jwks",
                    "id_token_signing_alg_values_supported": ["ES256"]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/").parse().unwrap()
    }

    fn fixture_secret() -> OidcClientSecret {
        // Opaque placeholder; tests that don't decrypt the secret are fine
        // with any well-formed JSON-serialisable wrapper. Tests 1, 2, 4, 5
        // never call `unwrap_secret`, so its contents don't matter.
        OidcClientSecret {
            nonce_b64: "AAAAAAAAAAAAAAAA".into(),
            ciphertext_b64: "BBBB".into(),
        }
    }

    fn fixture_install_spec(group: &str) -> InstallSpec {
        InstallSpec {
            platform: Platform::Telegram,
            server_group_id: group.into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: fixture_secret(),
            redirect_uri: "https://bots.example/telegram/1/callback".into(),
            action_config_json: r#"{"action":"unrestrict"}"#.into(),
            created_by_email: "ops@example".into(),
        }
    }

    async fn fixture_core() -> (BotCore, Arc<SqliteStorage>) {
        let idp_base_url = spawn_mock_idp().await;
        let storage = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
        let runtime = BotsRuntime {
            idp_base_url,
            db_path: std::path::PathBuf::from(":memory:"),
            secret_key: [7u8; 32],
        };
        let cfg = BotCoreConfig { runtime };
        let storage_dyn: Arc<dyn Storage> = storage.clone();
        let core = BotCore::new(cfg, storage_dyn).await.unwrap();
        (core, storage)
    }

    #[tokio::test]
    async fn start_verify_returns_not_configured_for_unknown_install() {
        let (core, _storage) = fixture_core().await;
        let out = core
            .start_verify(Platform::Telegram, "-1", "user-1")
            .await
            .unwrap();
        assert!(matches!(out, StartVerifyOutcome::NotConfigured));
    }

    #[tokio::test]
    async fn start_verify_returns_already_verified_when_record_exists() {
        let (core, storage) = fixture_core().await;
        let install_id = storage
            .upsert_install(fixture_install_spec("-1001234"))
            .await
            .unwrap();
        storage
            .upsert_verification(Verification {
                install_id,
                chat_user_id: "user-1".into(),
                oidc_sub: "sub-1".into(),
                acr: "eidas-qes".into(),
                age_over_18: Some(true),
                verified_at: 1_700_000_000,
            })
            .await
            .unwrap();
        let out = core
            .start_verify(Platform::Telegram, "-1001234", "user-1")
            .await
            .unwrap();
        match out {
            StartVerifyOutcome::AlreadyVerified { verified_at } => {
                assert_eq!(verified_at, 1_700_000_000);
            }
            other => panic!("expected AlreadyVerified, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn start_verify_mints_a_deep_link_url_with_state() {
        let (core, storage) = fixture_core().await;
        let install_id = storage
            .upsert_install(fixture_install_spec("-1001234"))
            .await
            .unwrap();
        let out = core
            .start_verify(Platform::Telegram, "-1001234", "user-1")
            .await
            .unwrap();
        let url = match out {
            StartVerifyOutcome::DeepLink { url, expires_at } => {
                // expires_at must be roughly now + 600s; just sanity-check
                // it's in the future.
                assert!(expires_at > now());
                url
            }
            other => panic!("expected DeepLink, got {other:?}"),
        };
        assert!(
            url.starts_with("https://mock-idp.example/authorize?"),
            "url should hit the mock IdP's authorize endpoint: {url}"
        );
        assert!(url.contains("state="), "missing state= in {url}");
        assert!(url.contains("nonce="), "missing nonce= in {url}");
        assert!(
            url.contains("code_challenge="),
            "missing code_challenge= in {url}"
        );
        // Confirm a pending row was actually inserted under the state token.
        let parsed = url::Url::parse(&url).unwrap();
        let state_token = parsed
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state param");
        // consume_pending returns the row only if it exists and isn't consumed.
        let pending = storage.consume_pending(&state_token).await.unwrap();
        let pending = pending.expect("pending row should exist");
        assert_eq!(pending.install_id, install_id);
        assert_eq!(pending.chat_user_id, "user-1");
    }

    #[tokio::test]
    async fn handle_callback_rejects_unknown_state() {
        let (core, storage) = fixture_core().await;
        let install_id = storage
            .upsert_install(fixture_install_spec("-1001234"))
            .await
            .unwrap();
        // Mint a syntactically valid state token (passes HMAC) but never
        // insert a pending row for it.
        let body = StateBody {
            install_id: install_id.0,
            chat_user_id: "user-1".into(),
            nonce_b64: "AAAAAAAA".into(),
            issued_at: now(),
        };
        let state_token = state::mint(&[7u8; 32], &body);
        let err = core
            .handle_callback(Platform::Telegram, install_id, &state_token, "any-code")
            .await
            .unwrap_err();
        match err {
            BotCoreError::IdpRejected { kind } => {
                assert!(
                    kind.starts_with("state "),
                    "unexpected reject kind: {kind}"
                );
            }
            other => panic!("expected IdpRejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn handle_callback_rejects_state_for_wrong_install() {
        let (core, storage) = fixture_core().await;
        let install_a = storage
            .upsert_install(fixture_install_spec("group-A"))
            .await
            .unwrap();
        let mut spec_b = fixture_install_spec("group-B");
        spec_b.oidc_client_id = "client-B".into();
        let install_b = storage.upsert_install(spec_b).await.unwrap();
        assert_ne!(install_a, install_b);

        // Mint a state token bound to install_a and stash a pending row for it,
        // then call handle_callback with install_b.
        let body = StateBody {
            install_id: install_a.0,
            chat_user_id: "user-1".into(),
            nonce_b64: "AAAAAAAA".into(),
            issued_at: now(),
        };
        let state_token = state::mint(&[7u8; 32], &body);
        storage
            .insert_pending(PendingVerification {
                state_token: state_token.clone(),
                install_id: install_a,
                chat_user_id: "user-1".into(),
                pkce_verifier: "v".into(),
                oidc_nonce: "n".into(),
                expires_at: now() + 600,
                consumed: false,
            })
            .await
            .unwrap();

        let err = core
            .handle_callback(Platform::Telegram, install_b, &state_token, "any-code")
            .await
            .unwrap_err();
        match err {
            BotCoreError::IdpRejected { kind } => {
                assert_eq!(kind, "state install mismatch");
            }
            other => panic!("expected IdpRejected, got {other:?}"),
        }

        // Defense-in-depth: the pending row for install_a MUST NOT have been
        // burned by the cross-install callback. We verify by consuming it
        // directly via storage — should return Some(row) on first call.
        let surviving = storage
            .consume_pending(&state_token)
            .await
            .unwrap();
        assert!(
            surviving.is_some(),
            "pending row was burned by cross-install callback (DoS amplification)"
        );
    }
}
