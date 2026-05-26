//! Bot runtime config + AEAD wrapper for OIDC client secrets at rest.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// AEAD-wrapped OIDC client secret. Opaque outside `config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClientSecret {
    pub(crate) nonce_b64: String,
    pub(crate) ciphertext_b64: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("env var {0} missing or empty")]
    MissingEnv(&'static str),
    #[error("env var {0} is not a valid 32-byte hex key")]
    BadKey(&'static str),
    #[error("env var {0} is not a valid URL")]
    BadUrl(&'static str),
    #[error("secret decrypt failed")]
    DecryptFailed,
}

#[derive(Debug, Clone)]
pub struct BotsRuntime {
    pub idp_base_url: url::Url,
    pub db_path: std::path::PathBuf,
    pub secret_key: [u8; 32],
}

impl BotsRuntime {
    pub fn from_env() -> Result<Self, ConfigError> {
        fn need(name: &'static str) -> Result<String, ConfigError> {
            std::env::var(name)
                .map_err(|_| ConfigError::MissingEnv(name))
                .and_then(|s| if s.is_empty() { Err(ConfigError::MissingEnv(name)) } else { Ok(s) })
        }
        let idp_base_url = need("SIWQ_IDP_BASE_URL")?
            .parse()
            .map_err(|_| ConfigError::BadUrl("SIWQ_IDP_BASE_URL"))?;
        let db_path = std::path::PathBuf::from(need("SIWQ_BOTS_DB_PATH")?);
        let key_hex = need("SIWQ_BOTS_SECRET_KEY")?;
        let key_bytes =
            hex::decode(&key_hex).map_err(|_| ConfigError::BadKey("SIWQ_BOTS_SECRET_KEY"))?;
        let secret_key: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| ConfigError::BadKey("SIWQ_BOTS_SECRET_KEY"))?;
        Ok(Self { idp_base_url, db_path, secret_key })
    }

    pub fn wrap_secret(&self, plaintext: &str) -> OidcClientSecret {
        use base64::Engine;
        let cipher = Aes256Gcm::new(&self.secret_key.into());
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher.encrypt(nonce, plaintext.as_bytes()).expect("aead encrypt");
        OidcClientSecret {
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ct),
        }
    }

    pub fn unwrap_secret(&self, wrapped: &OidcClientSecret) -> Result<String, ConfigError> {
        use base64::Engine;
        let nonce_bytes = base64::engine::general_purpose::STANDARD
            .decode(&wrapped.nonce_b64)
            .map_err(|_| ConfigError::DecryptFailed)?;
        let ct = base64::engine::general_purpose::STANDARD
            .decode(&wrapped.ciphertext_b64)
            .map_err(|_| ConfigError::DecryptFailed)?;
        if nonce_bytes.len() != 12 {
            return Err(ConfigError::DecryptFailed);
        }
        let cipher = Aes256Gcm::new(&self.secret_key.into());
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_slice())
            .map_err(|_| ConfigError::DecryptFailed)?;
        String::from_utf8(pt).map_err(|_| ConfigError::DecryptFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // The `from_env_*` tests mutate process-global env vars, so they must not
    // run concurrently. Serialise them with an in-file mutex rather than
    // pulling in `serial_test` as a dev-dep.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn rt() -> BotsRuntime {
        BotsRuntime {
            idp_base_url: "https://example.invalid/".parse().unwrap(),
            db_path: "/tmp/x.db".into(),
            secret_key: [7u8; 32],
        }
    }

    #[test]
    fn wrap_unwrap_round_trips() {
        let rt = rt();
        let wrapped = rt.wrap_secret("topsecret");
        let plain = rt.unwrap_secret(&wrapped).unwrap();
        assert_eq!(plain, "topsecret");
    }

    #[test]
    fn wrap_uses_a_fresh_nonce_each_call() {
        let rt = rt();
        let a = rt.wrap_secret("topsecret");
        let b = rt.wrap_secret("topsecret");
        assert_ne!(a.nonce_b64, b.nonce_b64);
        assert_ne!(a.ciphertext_b64, b.ciphertext_b64);
    }

    #[test]
    fn unwrap_rejects_tampering() {
        let rt = rt();
        let mut wrapped = rt.wrap_secret("topsecret");
        wrapped.ciphertext_b64.replace_range(0..1, "X");
        assert!(matches!(rt.unwrap_secret(&wrapped), Err(ConfigError::DecryptFailed)));
    }

    #[test]
    fn from_env_parses_a_well_formed_environment() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SIWQ_IDP_BASE_URL", "https://idp.example/");
        std::env::set_var("SIWQ_BOTS_DB_PATH", "/tmp/siwq.db");
        std::env::set_var("SIWQ_BOTS_SECRET_KEY", "00".repeat(32));
        let rt = BotsRuntime::from_env().unwrap();
        assert_eq!(rt.idp_base_url.as_str(), "https://idp.example/");
        assert_eq!(rt.secret_key, [0u8; 32]);
    }

    #[test]
    fn from_env_rejects_a_short_key() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SIWQ_IDP_BASE_URL", "https://idp.example/");
        std::env::set_var("SIWQ_BOTS_DB_PATH", "/tmp/siwq.db");
        std::env::set_var("SIWQ_BOTS_SECRET_KEY", "00".repeat(16));
        assert!(matches!(BotsRuntime::from_env(), Err(ConfigError::BadKey(_))));
    }

    #[test]
    fn from_env_rejects_a_malformed_url() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SIWQ_IDP_BASE_URL", "not a url");
        std::env::set_var("SIWQ_BOTS_DB_PATH", "/tmp/siwq.db");
        std::env::set_var("SIWQ_BOTS_SECRET_KEY", "00".repeat(32));
        assert!(matches!(BotsRuntime::from_env(), Err(ConfigError::BadUrl(_))));
    }
}
