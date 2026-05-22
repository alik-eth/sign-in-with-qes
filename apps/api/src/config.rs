//! Runtime configuration, sourced from environment variables.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// Server configuration.
pub struct Config {
    /// `host:port` to bind the HTTP listener.
    pub bind_addr: String,
    /// SQLx SQLite connection URL (e.g. `sqlite://siwq.db`).
    pub database_url: String,
    /// How long an issued challenge stays valid, in seconds.
    pub challenge_ttl_secs: i64,
    /// How long an issued session stays valid, in seconds.
    pub session_ttl_secs: i64,
    /// Origin of the `@siwq/web` frontend, allowed by CORS.
    pub web_origin: String,
    /// Filesystem path to the built `@siwq/web` bundle (`SIWQ_WEB_DIST`).
    /// `GET /authorize` serves `<web_dist>/index.html` and `/assets/*` is
    /// served from `<web_dist>/assets`. Default `apps/web/dist`.
    pub web_dist: String,
    /// Dev mode — `/auth/challenge` issues a fixed, fixture-bound challenge
    /// so a pre-signed test `.p7s` passes the freshness check. NEVER enable
    /// in production: anti-replay freshness is effectively disabled, and the
    /// server refuses to bind to a non-loopback address while it is on.
    pub dev_mode: bool,
    /// Fixed nonce used in dev mode (raw bytes, decoded from the base64
    /// `SIWQ_DEV_NONCE` env var — must equal the test fixture's nonce).
    pub dev_nonce: Option<Vec<u8>>,
    /// Fixed context string used in dev mode (`SIWQ_DEV_CONTEXT`).
    pub dev_context: Option<String>,
    /// OIDC issuer URL — the `iss` claim and discovery-document base
    /// (`SIWQ_OIDC_ISSUER`).
    pub oidc_issuer: String,
    /// HMAC pepper for `account_key` derivation: 32 raw bytes, base64-decoded
    /// from `SIWQ_OIDC_PEPPER`. `None` if unset — required before the OIDC
    /// router is served (enforced at startup).
    pub oidc_pepper: Option<Vec<u8>>,
    /// Filesystem path to the PEM-encoded EC P-256 private key that signs
    /// ES256 ID tokens (`SIWQ_OIDC_SIGNING_KEY`). `None` if unset.
    pub oidc_signing_key: Option<String>,
}

impl Config {
    /// Load configuration from the environment, applying defaults.
    pub fn from_env() -> Self {
        let dev_mode = matches!(env_or("SIWQ_DEV", "0").as_str(), "1" | "true" | "TRUE");
        let dev_nonce = if dev_mode {
            std::env::var("SIWQ_DEV_NONCE")
                .ok()
                .and_then(|s| match STANDARD.decode(s.trim()) {
                    Ok(bytes) => Some(bytes),
                    Err(e) => {
                        tracing::warn!("SIWQ_DEV_NONCE is not valid base64 ({e}) — ignored");
                        None
                    }
                })
        } else {
            None
        };
        let dev_context = if dev_mode {
            std::env::var("SIWQ_DEV_CONTEXT").ok()
        } else {
            None
        };

        let oidc_pepper =
            std::env::var("SIWQ_OIDC_PEPPER")
                .ok()
                .and_then(|s| match STANDARD.decode(s.trim()) {
                    Ok(bytes) => Some(bytes),
                    Err(e) => {
                        tracing::warn!("SIWQ_OIDC_PEPPER is not valid base64 ({e}) — ignored");
                        None
                    }
                });

        Self {
            bind_addr: env_or("SIWQ_BIND", "127.0.0.1:8787"),
            database_url: env_or("SIWQ_DATABASE_URL", "sqlite://siwq.db"),
            challenge_ttl_secs: env_parse("SIWQ_CHALLENGE_TTL_SECS", 300),
            session_ttl_secs: env_parse("SIWQ_SESSION_TTL_SECS", 86_400),
            web_origin: env_or("SIWQ_WEB_ORIGIN", "http://localhost:5173"),
            web_dist: env_or("SIWQ_WEB_DIST", "apps/web/dist"),
            dev_mode,
            dev_nonce,
            dev_context,
            oidc_issuer: env_or("SIWQ_OIDC_ISSUER", "http://localhost:8787"),
            oidc_pepper,
            oidc_signing_key: std::env::var("SIWQ_OIDC_SIGNING_KEY").ok(),
        }
    }

    /// Defaults suitable for tests / in-process embedding (in-memory DB).
    pub fn for_test() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".into(),
            database_url: "sqlite::memory:".into(),
            challenge_ttl_secs: 300,
            session_ttl_secs: 86_400,
            web_origin: "http://localhost:5173".into(),
            web_dist: "apps/web/dist".into(),
            dev_mode: false,
            dev_nonce: None,
            dev_context: None,
            oidc_issuer: "http://localhost:8787".into(),
            oidc_pepper: Some(vec![0x2a; 32]),
            oidc_signing_key: None,
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_parse(key: &str, default: i64) -> i64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
