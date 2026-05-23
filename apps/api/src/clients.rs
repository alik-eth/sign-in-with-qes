//! Relying-party registry.
//!
//! Every OIDC relying party is registered ahead of time with a `client_id`,
//! a display name, and an exact-match allowlist of `redirect_uri`s. The
//! `/authorize` endpoint trusts a request only when its `client_id` resolves
//! here and its `redirect_uri` is a verbatim member of the allowlist — that
//! pairing is the open-redirect guard for the entire authorization flow.

use sqlx::SqlitePool;

use crate::error::ApiError;

/// Review status of a relying party. A new client self-registered through
/// the operator dashboard is `Pending`; only an `Approved` client may run
/// the OIDC `/authorize` flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientStatus {
    /// Awaiting admin review — cannot run logins.
    Pending,
    /// Admin-approved — may run logins.
    Approved,
    /// Admin-rejected — cannot run logins.
    Rejected,
}

impl ClientStatus {
    /// The `relying_parties.status` text representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ClientStatus::Pending => "pending",
            ClientStatus::Approved => "approved",
            ClientStatus::Rejected => "rejected",
        }
    }

    /// Parse the `relying_parties.status` column text.
    pub fn parse(s: &str) -> Result<Self, ApiError> {
        match s {
            "pending" => Ok(ClientStatus::Pending),
            "approved" => Ok(ClientStatus::Approved),
            "rejected" => Ok(ClientStatus::Rejected),
            other => Err(ApiError::Internal(format!(
                "relying party has an unknown status '{other}'"
            ))),
        }
    }
}

/// Per-client verification mode (3a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMode {
    /// `enroll_nullifier` / uniqueness / a persistent account — the 2a/2b
    /// behaviour.
    Regular,
    /// Personhood-only — no `enroll_nullifier`, no account, a per-login
    /// random `sub`.
    Privacy,
}

impl ClientMode {
    /// The `relying_parties.mode` text representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ClientMode::Regular => "regular",
            ClientMode::Privacy => "privacy",
        }
    }

    /// Parse the `relying_parties.mode` column text.
    pub fn parse(s: &str) -> Result<Self, ApiError> {
        match s {
            "regular" => Ok(ClientMode::Regular),
            "privacy" => Ok(ClientMode::Privacy),
            other => Err(ApiError::Internal(format!(
                "relying party has an unknown mode '{other}'"
            ))),
        }
    }
}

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
    /// Review status — gates whether the client may run the OIDC flow.
    pub status: ClientStatus,
    /// Email of the dashboard operator who owns this client; `None` for an
    /// admin-seeded client (e.g. the `SIWQ_DEV` dev RP).
    pub operator_email: Option<String>,
    /// Optional logo URI the RP hosts, shown on the user consent screen.
    pub logo_uri: Option<String>,
    /// Why the client was rejected, when `status` is `Rejected`.
    pub rejection_reason: Option<String>,
    /// Verification mode — `Regular` or `Privacy`. Set at creation and
    /// immutable thereafter.
    pub mode: ClientMode,
    /// Proof-of-Adulthood toggle (3b) — when `true`, this client only
    /// accepts proofs that additionally attest `age_over_18`. Orthogonal
    /// to `mode` (a privacy-mode client can also require adulthood). Set
    /// at creation and immutable thereafter.
    pub require_adulthood: bool,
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

    /// Whether this client is admin-approved and may run the OIDC flow.
    pub fn is_approved(&self) -> bool {
        self.status == ClientStatus::Approved
    }

    /// Whether this client uses privacy mode (personhood-only).
    pub fn is_privacy(&self) -> bool {
        self.mode == ClientMode::Privacy
    }

    /// Whether this client requires the Proof-of-Adulthood attestation —
    /// proofs without an `age_over_18` claim must be refused.
    pub fn requires_adulthood(&self) -> bool {
        self.require_adulthood
    }
}

/// Look up a relying party by `client_id`.
pub async fn get_client(
    db: &SqlitePool,
    client_id: &str,
) -> Result<Option<RelyingParty>, ApiError> {
    let row: Option<(
        String,
        String,
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        bool,
    )> = sqlx::query_as(
        "SELECT client_id, client_name, redirect_uris, client_secret,
                status, operator_email, logo_uri, rejection_reason, mode,
                require_adulthood
         FROM relying_parties WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(db)
    .await?;

    let Some((
        client_id,
        client_name,
        redirect_uris_json,
        client_secret,
        status,
        operator_email,
        logo_uri,
        rejection_reason,
        mode,
        require_adulthood,
    )) = row
    else {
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
        status: ClientStatus::parse(&status)?,
        operator_email,
        logo_uri,
        rejection_reason,
        mode: ClientMode::parse(&mode)?,
        require_adulthood,
    }))
}

/// Register an **approved** relying party. `redirect_uris` is stored as a
/// JSON array.
///
/// This is the trusted programmatic registration path — Rust-only, no HTTP
/// surface — so a client registered here is `approved` and usable
/// immediately. The 2b *gated* path is dashboard self-service, which
/// creates `pending` clients (see `dashboard::clients`).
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
            (client_id, client_name, redirect_uris, client_secret, created_at, status)
         VALUES (?, ?, ?, ?, datetime('now'), 'approved')",
    )
    .bind(client_id)
    .bind(client_name)
    .bind(&redirect_uris_json)
    .bind(client_secret)
    .execute(db)
    .await?;
    Ok(())
}

/// `client_id` of the deterministic relying party auto-seeded in `SIWQ_DEV`
/// mode. `register_client` is Rust-only and there is no admin endpoint, so
/// without this seed a browser e2e harness has no way to register an RP.
pub const DEV_RP_CLIENT_ID: &str = "siwq-dev-rp";

/// The dev RP's human-readable name, shown on the login page.
pub const DEV_RP_CLIENT_NAME: &str = "SIWQ Dev RP";

/// The dev RP's single registered `redirect_uri` — on the IdP's own origin,
/// so the post-proof `window.location.assign` navigation resolves cleanly
/// (a dev-mode-only `GET /dev-rp/callback` stub answers it). Both dev RPs
/// (regular and privacy) register this same callback.
pub const DEV_RP_REDIRECT_URI: &str = "http://localhost:8787/dev-rp/callback";

/// `client_id` of the **privacy-mode** dev RP — the 3a counterpart of
/// [`DEV_RP_CLIENT_ID`], seeded alongside it so a browser e2e can drive a
/// privacy-mode `/authorize` login.
pub const DEV_RP_PRIVACY_CLIENT_ID: &str = "siwq-dev-rp-privacy";

/// The privacy-mode dev RP's human-readable name.
pub const DEV_RP_PRIVACY_CLIENT_NAME: &str = "SIWQ Dev RP (Privacy)";

/// `client_id` of the **privacy + adulthood** dev RP — the 3b counterpart,
/// seeded alongside the regular and privacy dev RPs so a browser e2e can
/// drive a Proof-of-Adulthood `/authorize` login. Privacy + adult is the
/// cleanest test surface: privacy mode never persists a `consents` row, so
/// the new RP doesn't cross-talk with the existing returning-user state,
/// and the ID token carries both `acr = eidas-qes-personhood` and
/// `age_over_18 = true` — the joint 3a+3b assertion.
pub const DEV_RP_ADULT_CLIENT_ID: &str = "siwq-dev-rp-adult";

/// The privacy + adulthood dev RP's human-readable name.
pub const DEV_RP_ADULT_CLIENT_NAME: &str = "SIWQ Dev RP (Privacy + Adult)";

/// Idempotently seed the `SIWQ_DEV` test relying parties.
///
/// Registers three public (PKCE-only) clients — `client_secret` is `NULL` —
/// all `approved`: the regular-mode [`DEV_RP_CLIENT_ID`] (so the 2a/2b
/// browser e2e keeps working once 2b's client-status gating is in place),
/// the privacy-mode [`DEV_RP_PRIVACY_CLIENT_ID`] (3a), and the
/// privacy+adulthood [`DEV_RP_ADULT_CLIENT_ID`] (3b). `ON CONFLICT DO
/// NOTHING` makes it safe to run on every dev-mode startup. Strictly
/// dev-mode only: the caller ([`crate::run`]) gates it on
/// [`crate::config::Config::dev_mode`], and the server already refuses a
/// non-loopback bind while dev mode is on.
pub async fn seed_dev_relying_party(db: &SqlitePool) -> Result<(), ApiError> {
    let redirect_uris_json = serde_json::to_string(&[DEV_RP_REDIRECT_URI])
        .map_err(|e| ApiError::Internal(format!("cannot serialize redirect_uris: {e}")))?;

    // All three dev RPs are public, `approved`, and share the
    // `/dev-rp/callback` stub; they differ only in verification mode and
    // (3b) the Proof-of-Adulthood toggle.
    for (client_id, client_name, mode, require_adulthood) in [
        (
            DEV_RP_CLIENT_ID,
            DEV_RP_CLIENT_NAME,
            ClientMode::Regular,
            false,
        ),
        (
            DEV_RP_PRIVACY_CLIENT_ID,
            DEV_RP_PRIVACY_CLIENT_NAME,
            ClientMode::Privacy,
            false,
        ),
        (
            DEV_RP_ADULT_CLIENT_ID,
            DEV_RP_ADULT_CLIENT_NAME,
            ClientMode::Privacy,
            true,
        ),
    ] {
        sqlx::query(
            "INSERT INTO relying_parties
                (client_id, client_name, redirect_uris, client_secret, created_at,
                 status, operator_email, mode, require_adulthood)
             VALUES (?, ?, ?, NULL, datetime('now'), 'approved', 'dev@siwq.local', ?, ?)
             ON CONFLICT(client_id) DO NOTHING",
        )
        .bind(client_id)
        .bind(client_name)
        .bind(&redirect_uris_json)
        .bind(mode.as_str())
        .bind(require_adulthood)
        .execute(db)
        .await?;
    }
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
        assert_eq!(
            rp.status,
            ClientStatus::Approved,
            "register_client registers an approved (trusted, programmatic) client"
        );
        assert_eq!(
            rp.mode,
            ClientMode::Regular,
            "register_client registers a regular-mode client by default"
        );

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

    /// `seed_dev_relying_party` registers the deterministic dev RPs — a
    /// regular-mode and a privacy-mode public (PKCE-only) client — and is
    /// idempotent: running it again on a startup where the RPs already exist
    /// is a silent no-op, not an error.
    #[tokio::test]
    async fn seed_dev_relying_party_is_idempotent_and_public() {
        let (db, path) = temp_db().await;

        seed_dev_relying_party(&db).await.expect("first seed");
        seed_dev_relying_party(&db)
            .await
            .expect("a second seed is a no-op, not a conflict error");

        let rp = get_client(&db, DEV_RP_CLIENT_ID)
            .await
            .unwrap()
            .expect("the dev RP is registered");
        assert_eq!(rp.client_id, DEV_RP_CLIENT_ID);
        assert_eq!(rp.client_name, DEV_RP_CLIENT_NAME);
        assert_eq!(
            rp.client_secret, None,
            "the dev RP is a public PKCE client — no secret"
        );
        assert!(
            rp.is_approved(),
            "the dev RP is seeded approved so the 2a browser e2e survives 2b gating"
        );
        assert_eq!(
            rp.mode,
            ClientMode::Regular,
            "the regular dev RP is regular-mode"
        );
        assert!(
            rp.allows_redirect(DEV_RP_REDIRECT_URI),
            "the seeded redirect_uri must be on the allowlist"
        );
        assert!(
            !rp.allows_redirect("https://evil.example/callback"),
            "the allowlist must stay exact-match"
        );

        // 3a: the privacy-mode dev RP is seeded alongside the regular one.
        let privacy = get_client(&db, DEV_RP_PRIVACY_CLIENT_ID)
            .await
            .unwrap()
            .expect("the privacy dev RP is registered");
        assert_eq!(privacy.client_name, DEV_RP_PRIVACY_CLIENT_NAME);
        assert_eq!(
            privacy.mode,
            ClientMode::Privacy,
            "the privacy dev RP is privacy-mode"
        );
        assert!(
            privacy.is_approved(),
            "the privacy dev RP is seeded approved"
        );
        assert_eq!(
            privacy.client_secret, None,
            "the privacy dev RP is a public PKCE client — no secret"
        );
        assert!(privacy.allows_redirect(DEV_RP_REDIRECT_URI));
        assert!(
            !privacy.requires_adulthood(),
            "the privacy dev RP does not require adulthood"
        );

        // 3b: the privacy + adulthood dev RP is seeded alongside the others.
        let adult = get_client(&db, DEV_RP_ADULT_CLIENT_ID)
            .await
            .unwrap()
            .expect("the adulthood dev RP is registered");
        assert_eq!(adult.client_name, DEV_RP_ADULT_CLIENT_NAME);
        assert_eq!(
            adult.mode,
            ClientMode::Privacy,
            "the adulthood dev RP is privacy-mode"
        );
        assert!(
            adult.requires_adulthood(),
            "the adulthood dev RP requires Proof of Adulthood"
        );
        assert!(
            adult.is_approved(),
            "the adulthood dev RP is seeded approved"
        );
        assert_eq!(
            adult.client_secret, None,
            "the adulthood dev RP is a public PKCE client — no secret"
        );
        assert!(adult.allows_redirect(DEV_RP_REDIRECT_URI));

        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
