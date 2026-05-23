//! Runtime configuration, sourced from environment variables.

use std::collections::HashSet;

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
    /// Origin of the `@siwq/web` frontend, allowed by CORS.
    pub web_origin: String,
    /// Filesystem path to the built `@siwq/web` bundle (`SIWQ_WEB_DIST`).
    /// `GET /authorize` serves `<web_dist>/index.html` and `/assets/*` is
    /// served from `<web_dist>/assets`. Default `apps/web/dist`.
    pub web_dist: String,
    /// Filesystem path to the built `@siwq/dashboard` bundle
    /// (`SIWQ_DASHBOARD_DIST`) — the RP operator console, served at
    /// `/dashboard`. Default `apps/dashboard/dist`.
    pub dashboard_dist: String,
    /// Admin operator emails (`SIWQ_ADMIN_EMAILS`, comma-separated). An
    /// operator whose email is in this list may approve/reject relying
    /// parties; empty if unset.
    pub admin_emails: Vec<String>,
    /// Issuer-country codes (uppercase ISO-3166 alpha-2) for which this
    /// deployment has a Proof-of-Adulthood DOB extraction implementation,
    /// parsed from `SIWQ_ADULTHOOD_COUNTRIES` (comma-separated). Default
    /// `{"UA"}` — only Ukraine's UNZR-based DOB extraction is implemented
    /// in 3b. A privacy- or regular-mode client with `require_adulthood`
    /// only accepts certificates whose issuer country is in this set.
    pub adulthood_countries: HashSet<String>,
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
            web_origin: env_or("SIWQ_WEB_ORIGIN", "http://localhost:5173"),
            web_dist: env_or("SIWQ_WEB_DIST", "apps/web/dist"),
            dashboard_dist: env_or("SIWQ_DASHBOARD_DIST", "apps/dashboard/dist"),
            admin_emails: parse_admin_emails(&env_or("SIWQ_ADMIN_EMAILS", "")),
            adulthood_countries: parse_adulthood_countries(&env_or(
                "SIWQ_ADULTHOOD_COUNTRIES",
                "UA",
            )),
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
            web_origin: "http://localhost:5173".into(),
            web_dist: "apps/web/dist".into(),
            dashboard_dist: "apps/dashboard/dist".into(),
            admin_emails: vec!["admin@test".into()],
            adulthood_countries: HashSet::from(["UA".to_string()]),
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

/// Parse a comma-separated `SIWQ_ADMIN_EMAILS` value into admin emails —
/// each entry trimmed, blank entries (stray/trailing commas) dropped.
fn parse_admin_emails(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Parse a comma-separated `SIWQ_ADULTHOOD_COUNTRIES` value into a set of
/// uppercase ISO-3166 alpha-2 country codes — each entry trimmed and
/// upper-cased, blank entries (stray/trailing commas) dropped.
fn parse_adulthood_countries(raw: &str) -> HashSet<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{parse_admin_emails, parse_adulthood_countries};
    use std::collections::HashSet;

    #[test]
    fn admin_emails_split_on_commas_and_trim_each() {
        assert_eq!(
            parse_admin_emails("alice@idp.test, bob@idp.test ,  carol@idp.test"),
            vec![
                "alice@idp.test".to_string(),
                "bob@idp.test".to_string(),
                "carol@idp.test".to_string(),
            ],
        );
    }

    #[test]
    fn admin_emails_is_empty_for_blank_or_whitespace_input() {
        assert!(parse_admin_emails("").is_empty());
        assert!(parse_admin_emails("   ").is_empty());
        // Stray / trailing commas must not yield empty-string entries.
        assert!(parse_admin_emails(" , ,  ").is_empty());
    }

    #[test]
    fn admin_emails_drops_empty_entries_between_commas() {
        assert_eq!(
            parse_admin_emails("admin@idp.test,,ops@idp.test,"),
            vec!["admin@idp.test".to_string(), "ops@idp.test".to_string()],
        );
    }

    #[test]
    fn adulthood_countries_uppercase_each_entry() {
        assert_eq!(
            parse_adulthood_countries("ua, pl,  de"),
            HashSet::from(["UA".to_string(), "PL".to_string(), "DE".to_string()]),
        );
    }

    #[test]
    fn adulthood_countries_is_empty_for_blank_or_whitespace_input() {
        assert!(parse_adulthood_countries("").is_empty());
        assert!(parse_adulthood_countries("   ").is_empty());
        // Stray / trailing commas must not yield empty-string entries.
        assert!(parse_adulthood_countries(" , ,  ").is_empty());
    }

    #[test]
    fn adulthood_countries_drops_empty_entries_between_commas() {
        assert_eq!(
            parse_adulthood_countries("UA,,PL,"),
            HashSet::from(["UA".to_string(), "PL".to_string()]),
        );
    }

    #[test]
    fn adulthood_countries_deduplicates_repeated_codes() {
        // A set drops the duplicate even when one entry is lower-case.
        assert_eq!(
            parse_adulthood_countries("UA, ua,UA"),
            HashSet::from(["UA".to_string()]),
        );
    }
}
