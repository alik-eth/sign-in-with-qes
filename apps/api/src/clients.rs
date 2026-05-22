//! Relying-party registry.
//!
//! Every OIDC relying party is registered ahead of time with a `client_id`,
//! a display name, and an exact-match allowlist of `redirect_uri`s. The
//! `/authorize` endpoint trusts a request only when its `client_id` resolves
//! here and its `redirect_uri` is a verbatim member of the allowlist — that
//! pairing is the open-redirect guard for the entire authorization flow.

use sqlx::SqlitePool;

use crate::error::ApiError;

/// A registered OIDC relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// The relying party's `client_id`.
    pub client_id: String,
    /// Human-readable name, shown on the login page.
    pub client_name: String,
    /// Exact-match allowlist of permitted `redirect_uri`s.
    pub redirect_uris: Vec<String>,
    /// Confidential-client secret; `None` for a public (PKCE-only) client.
    pub client_secret: Option<String>,
}

impl RelyingParty {
    /// Whether `redirect_uri` is a registered redirect for this client.
    ///
    /// Exact string match — no normalization, no prefix logic — so a stray
    /// trailing slash or an attacker-chosen suffix can never widen the
    /// allowlist.
    pub fn allows_redirect(&self, redirect_uri: &str) -> bool {
        self.redirect_uris.iter().any(|u| u == redirect_uri)
    }
}

/// Look up a relying party by `client_id`.
pub async fn get_client(
    db: &SqlitePool,
    client_id: &str,
) -> Result<Option<RelyingParty>, ApiError> {
    let row: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT client_id, client_name, redirect_uris, client_secret
         FROM relying_parties WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(db)
    .await?;

    let Some((client_id, client_name, redirect_uris_json, client_secret)) = row else {
        return Ok(None);
    };
    let redirect_uris: Vec<String> = serde_json::from_str(&redirect_uris_json).map_err(|e| {
        ApiError::Internal(format!(
            "relying party '{client_id}' has a malformed redirect_uris column: {e}"
        ))
    })?;
    Ok(Some(RelyingParty {
        client_id,
        client_name,
        redirect_uris,
        client_secret,
    }))
}

/// Register a relying party. `redirect_uris` is stored as a JSON array.
pub async fn register_client(
    db: &SqlitePool,
    client_id: &str,
    client_name: &str,
    redirect_uris: &[String],
    client_secret: Option<&str>,
) -> Result<(), ApiError> {
    let redirect_uris_json = serde_json::to_string(redirect_uris)
        .map_err(|e| ApiError::Internal(format!("cannot serialize redirect_uris: {e}")))?;
    sqlx::query(
        "INSERT INTO relying_parties
            (client_id, client_name, redirect_uris, client_secret, created_at)
         VALUES (?, ?, ?, ?, datetime('now'))",
    )
    .bind(client_id)
    .bind(client_name)
    .bind(&redirect_uris_json)
    .bind(client_secret)
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, util};

    /// A fresh on-disk SQLite database in a temp file, returned with its
    /// path so the test can delete it afterwards.
    async fn temp_db() -> (SqlitePool, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("siwq-clients-{}.db", util::random_hex(8)));
        let url = format!("sqlite://{}", path.display());
        let db = db::connect(&url).await.expect("open temp db");
        (db, path)
    }

    /// A registered relying party round-trips through `get_client`, and the
    /// `redirect_uri` allowlist is an exact, non-normalizing match.
    #[tokio::test]
    async fn register_then_get_round_trips_the_relying_party() {
        let (db, path) = temp_db().await;
        let uris = vec![
            "https://rp.example/callback".to_string(),
            "https://rp.example/alt".to_string(),
        ];
        register_client(&db, "rp-1", "Example RP", &uris, None)
            .await
            .expect("register the relying party");

        let rp = get_client(&db, "rp-1")
            .await
            .unwrap()
            .expect("the client exists");
        assert_eq!(rp.client_id, "rp-1");
        assert_eq!(rp.client_name, "Example RP");
        assert_eq!(rp.redirect_uris, uris);
        assert_eq!(rp.client_secret, None);

        assert!(rp.allows_redirect("https://rp.example/alt"));
        assert!(
            !rp.allows_redirect("https://rp.example/callback/"),
            "a stray trailing slash must not match"
        );
        assert!(
            !rp.allows_redirect("https://evil.example/callback"),
            "an unregistered redirect must not match"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// An unknown `client_id` resolves to `None`.
    #[tokio::test]
    async fn get_client_is_none_for_an_unknown_client() {
        let (db, path) = temp_db().await;
        assert!(get_client(&db, "no-such-client").await.unwrap().is_none());
        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
