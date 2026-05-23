//! Operator client-CRUD API (`/dashboard/api/clients`).
//!
//! Every route is operator-scoped: the [`Operator`] extractor authenticates
//! the caller, and each query is constrained to `operator_email` so one
//! operator can neither see nor edit another's clients. A newly created
//! client is `pending`; editing a security- or consent-relevant field of an
//! already-`approved` client reverts it to `pending` for re-review.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;

use super::DashboardState;
use crate::clients::{ClientMode, ClientStatus};
use crate::error::ApiError;
use crate::operators::Operator;
use crate::util;

/// Columns selected for a client view: `client_id`, `client_name`,
/// `redirect_uris` (JSON text), `status`, `logo_uri`, `rejection_reason`,
/// whether a `client_secret` is set, `mode`, and `require_adulthood`.
type ClientRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    bool,
    String,
    bool,
);

/// One relying party owned by an operator, as fetched for the dashboard.
struct OwnedClient {
    client_id: String,
    client_name: String,
    redirect_uris_json: String,
    status: ClientStatus,
    logo_uri: Option<String>,
    rejection_reason: Option<String>,
    confidential: bool,
    mode: ClientMode,
    require_adulthood: bool,
}

impl OwnedClient {
    fn from_row(row: ClientRow) -> Result<Self, ApiError> {
        let (
            client_id,
            client_name,
            redirect_uris_json,
            status,
            logo_uri,
            rejection_reason,
            confidential,
            mode,
            require_adulthood,
        ) = row;
        Ok(OwnedClient {
            client_id,
            client_name,
            redirect_uris_json,
            status: ClientStatus::parse(&status)?,
            logo_uri,
            rejection_reason,
            confidential,
            mode: ClientMode::parse(&mode)?,
            require_adulthood,
        })
    }

    /// JSON view of the client — never includes the `client_secret`.
    fn view(&self) -> Result<Value, ApiError> {
        let redirect_uris: Vec<String> =
            serde_json::from_str(&self.redirect_uris_json).map_err(|e| {
                ApiError::Internal(format!("client '{}' has malformed redirect_uris: {e}", self.client_id))
            })?;
        Ok(json!({
            "client_id": self.client_id,
            "client_name": self.client_name,
            "redirect_uris": redirect_uris,
            "status": self.status.as_str(),
            "logo_uri": self.logo_uri,
            "rejection_reason": self.rejection_reason,
            "confidential": self.confidential,
            "mode": self.mode.as_str(),
            "require_adulthood": self.require_adulthood,
        }))
    }
}

/// The nine view columns, in `OwnedClient::from_row` order.
const CLIENT_COLUMNS: &str = "client_id, client_name, redirect_uris, status,
     logo_uri, rejection_reason, client_secret IS NOT NULL, mode,
     require_adulthood";

/// Fetch one client the operator owns, or `404` if it does not exist or
/// belongs to someone else — the per-operator ownership boundary.
async fn fetch_owned(
    db: &SqlitePool,
    client_id: &str,
    operator_email: &str,
) -> Result<OwnedClient, ApiError> {
    let row: Option<ClientRow> = sqlx::query_as(&format!(
        "SELECT {CLIENT_COLUMNS} FROM relying_parties
         WHERE client_id = ? AND operator_email = ?"
    ))
    .bind(client_id)
    .bind(operator_email)
    .fetch_optional(db)
    .await?;
    OwnedClient::from_row(row.ok_or_else(|| ApiError::NotFound("no such client".into()))?)
}

// ---------------------------------------------------------------------------
// POST /dashboard/api/clients
// ---------------------------------------------------------------------------

/// `POST /dashboard/api/clients` body.
#[derive(Deserialize)]
pub struct CreateBody {
    /// Human-readable client name, shown to users on the consent screen.
    client_name: String,
    /// Exact-match redirect-URI allowlist.
    redirect_uris: Vec<String>,
    /// `true` ⇒ a confidential client — issued a `client_secret`.
    confidential: bool,
    /// Verification mode — `"regular"` (default) or `"privacy"`. Set once
    /// at creation; the edit handler does not accept it (immutable).
    mode: Option<String>,
    /// Proof-of-Adulthood toggle (3b) — `true` ⇒ the client only accepts
    /// proofs with an `age_over_18` attestation. Default `false`. Set
    /// once at creation; the edit handler does not accept it (immutable).
    #[serde(default)]
    require_adulthood: bool,
}

/// `POST /dashboard/api/clients` — register a new client, owned by the
/// calling operator and `pending` admin review.
pub async fn create(
    State(state): State<DashboardState>,
    operator: Operator,
    Json(body): Json<CreateBody>,
) -> Result<Response, ApiError> {
    // Verification mode — default `regular`, immutable after creation.
    let mode = match body.mode.as_deref() {
        None | Some("regular") => ClientMode::Regular,
        Some("privacy") => ClientMode::Privacy,
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "mode must be 'regular' or 'privacy', got '{other}'"
            )))
        }
    };
    let client_id = format!("rp_{}", util::random_hex(16));
    let client_secret = body
        .confidential
        .then(|| URL_SAFE_NO_PAD.encode(util::random_bytes(32)));
    let redirect_uris_json = serde_json::to_string(&body.redirect_uris)
        .map_err(|e| ApiError::Internal(format!("cannot serialize redirect_uris: {e}")))?;

    sqlx::query(
        "INSERT INTO relying_parties
            (client_id, client_name, redirect_uris, client_secret, created_at,
             status, operator_email, logo_uri, rejection_reason, mode,
             require_adulthood)
         VALUES (?, ?, ?, ?, datetime('now'), 'pending', ?, NULL, NULL, ?, ?)",
    )
    .bind(&client_id)
    .bind(&body.client_name)
    .bind(&redirect_uris_json)
    .bind(&client_secret)
    .bind(&operator.0)
    .bind(mode.as_str())
    .bind(body.require_adulthood)
    .execute(&state.db)
    .await?;

    let mut out = json!({ "client_id": client_id });
    if let Some(secret) = client_secret {
        // The secret is shown exactly once, at creation.
        out["client_secret"] = json!(secret);
    }
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

// ---------------------------------------------------------------------------
// GET /dashboard/api/clients
// ---------------------------------------------------------------------------

/// `GET /dashboard/api/clients` — the calling operator's clients, only.
pub async fn list(
    State(state): State<DashboardState>,
    operator: Operator,
) -> Result<Json<Value>, ApiError> {
    let rows: Vec<ClientRow> = sqlx::query_as(&format!(
        "SELECT {CLIENT_COLUMNS} FROM relying_parties
         WHERE operator_email = ? ORDER BY created_at"
    ))
    .bind(&operator.0)
    .fetch_all(&state.db)
    .await?;

    let clients = rows
        .into_iter()
        .map(|row| OwnedClient::from_row(row)?.view())
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!(clients)))
}

// ---------------------------------------------------------------------------
// PATCH /dashboard/api/clients/{id}
// ---------------------------------------------------------------------------

/// `PATCH /dashboard/api/clients/{id}` body — every field optional.
#[derive(Deserialize)]
pub struct PatchBody {
    client_name: Option<String>,
    logo_uri: Option<String>,
    redirect_uris: Option<Vec<String>>,
}

/// `PATCH /dashboard/api/clients/{id}` — edit a client the operator owns.
///
/// `client_name`, `logo_uri`, and `redirect_uris` are all either
/// security-relevant or shown to users on the consent screen, so editing
/// any of them on an `approved` client reverts it to `pending` for
/// re-review.
pub async fn patch(
    State(state): State<DashboardState>,
    operator: Operator,
    Path(client_id): Path<String>,
    Json(body): Json<PatchBody>,
) -> Result<Response, ApiError> {
    let current = fetch_owned(&state.db, &client_id, &operator.0).await?;

    let edits_a_sensitive_field =
        body.client_name.is_some() || body.logo_uri.is_some() || body.redirect_uris.is_some();
    let new_status = if current.status == ClientStatus::Approved && edits_a_sensitive_field {
        ClientStatus::Pending
    } else {
        current.status
    };

    let redirect_uris_json = body
        .redirect_uris
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ApiError::Internal(format!("cannot serialize redirect_uris: {e}")))?;

    sqlx::query(
        "UPDATE relying_parties SET
            client_name   = COALESCE(?, client_name),
            logo_uri      = COALESCE(?, logo_uri),
            redirect_uris = COALESCE(?, redirect_uris),
            status        = ?
         WHERE client_id = ? AND operator_email = ?",
    )
    .bind(&body.client_name)
    .bind(&body.logo_uri)
    .bind(&redirect_uris_json)
    .bind(new_status.as_str())
    .bind(&client_id)
    .bind(&operator.0)
    .execute(&state.db)
    .await?;

    let updated = fetch_owned(&state.db, &client_id, &operator.0).await?;
    Ok((StatusCode::OK, Json(updated.view()?)).into_response())
}

// ---------------------------------------------------------------------------
// POST /dashboard/api/clients/{id}/rotate-secret
// ---------------------------------------------------------------------------

/// `POST /dashboard/api/clients/{id}/rotate-secret` — issue a fresh
/// `client_secret`. The secret is neither user-visible nor a redirect
/// target, so rotation does **not** trigger re-review.
pub async fn rotate_secret(
    State(state): State<DashboardState>,
    operator: Operator,
    Path(client_id): Path<String>,
) -> Result<Response, ApiError> {
    // Ownership boundary — 404 if not the operator's client.
    fetch_owned(&state.db, &client_id, &operator.0).await?;

    let secret = URL_SAFE_NO_PAD.encode(util::random_bytes(32));
    sqlx::query(
        "UPDATE relying_parties SET client_secret = ?
         WHERE client_id = ? AND operator_email = ?",
    )
    .bind(&secret)
    .bind(&client_id)
    .bind(&operator.0)
    .execute(&state.db)
    .await?;

    Ok((StatusCode::OK, Json(json!({ "client_secret": secret }))).into_response())
}
