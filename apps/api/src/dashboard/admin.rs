//! Admin approval API (`/dashboard/api/admin/*`).
//!
//! An admin is simply an [`Operator`] whose email is listed in
//! `SIWQ_ADMIN_EMAILS` — there is no separate admin app or login. An admin
//! reviews the cross-operator pending queue and approves or rejects each
//! client; only an `approved` client may run the OIDC `/authorize` flow.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;

use super::DashboardState;
use crate::committee::CommitteeHealth;
use crate::config::Config;
use crate::error::ApiError;
use crate::operators::Operator;

/// Axum extractor for an admin operator — an authenticated [`Operator`]
/// whose email is in `SIWQ_ADMIN_EMAILS`. A non-admin operator is rejected
/// with `403`; an unauthenticated request is `401` (via `Operator`).
pub struct AdminOperator(pub String);

impl<S> FromRequestParts<S> for AdminOperator
where
    S: Send + Sync,
    SqlitePool: FromRef<S>,
    Arc<Config>: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let Operator(email) = Operator::from_request_parts(parts, state).await?;
        let config = Arc::<Config>::from_ref(state);
        if config.admin_emails.iter().any(|admin| admin == &email) {
            Ok(AdminOperator(email))
        } else {
            Err(ApiError::Forbidden("admin privileges required".into()))
        }
    }
}

/// `GET /dashboard/api/admin/pending` — every `pending` client across all
/// operators, each tagged with its `operator_email`.
pub async fn pending(
    State(state): State<DashboardState>,
    _admin: AdminOperator,
) -> Result<Json<Value>, ApiError> {
    let rows: Vec<(
        String,
        String,
        String,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT client_id, client_name, redirect_uris, logo_uri, operator_email
         FROM relying_parties WHERE status = 'pending' ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await?;

    let clients = rows
        .into_iter()
        .map(
            |(client_id, client_name, redirect_uris_json, logo_uri, operator_email)| {
                let redirect_uris: Vec<String> = serde_json::from_str(&redirect_uris_json)
                    .map_err(|e| ApiError::Internal(format!("malformed redirect_uris: {e}")))?;
                Ok::<Value, ApiError>(json!({
                    "client_id": client_id,
                    "client_name": client_name,
                    "redirect_uris": redirect_uris,
                    "logo_uri": logo_uri,
                    "operator_email": operator_email,
                    "status": "pending",
                }))
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!(clients)))
}

/// `POST /dashboard/api/admin/clients/{id}/approve` — approve a client.
pub async fn approve(
    State(state): State<DashboardState>,
    admin: AdminOperator,
    Path(client_id): Path<String>,
) -> Result<Response, ApiError> {
    let res = sqlx::query(
        "UPDATE relying_parties SET status = 'approved', rejection_reason = NULL
         WHERE client_id = ?",
    )
    .bind(&client_id)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("no such client".into()));
    }
    tracing::info!("admin {} approved client {client_id}", admin.0);
    Ok((StatusCode::OK, Json(json!({ "status": "approved" }))).into_response())
}

/// `POST /dashboard/api/admin/clients/{id}/reject` body.
#[derive(Deserialize)]
pub struct RejectBody {
    /// Why the client was rejected — surfaced to the operator.
    reason: String,
}

/// `GET /dashboard/api/admin/accounts/lookup-by-pairwise` query.
#[derive(Deserialize)]
pub struct LookupByPairwiseQuery {
    /// The relying party's `client_id` whose pairwise row to resolve.
    pub client_id: String,
    /// The committee-minted `pairwise_sub` as stored on the `pairwise`
    /// row (OIDC `sub` encoding — base64url-no-pad of 32 raw bytes).
    pub pairwise_sub: String,
}

/// `GET /dashboard/api/admin/accounts/lookup-by-pairwise` — v2 e2e
/// introspection hook.
///
/// Resolves a `(client_id, pairwise_sub)` pair back to the underlying
/// committee-emitted `account_id`. Used by `apps/web`'s two-RPs e2e to
/// assert that two distinct `pairwise_sub` values at two distinct RPs
/// resolve to the **same** `account_id` (matrix rows 1.4 and 1.13).
///
/// Admin-only — surfaces a join key the IdP otherwise keeps internal.
/// Returns `{ account_id: <hex> }` on success, `404` if the pairwise
/// row does not exist.
pub async fn lookup_by_pairwise(
    State(state): State<DashboardState>,
    _admin: AdminOperator,
    Query(q): Query<LookupByPairwiseQuery>,
) -> Result<Response, ApiError> {
    let row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT account_id FROM pairwise
         WHERE client_id = ? AND pairwise_sub = ?",
    )
    .bind(&q.client_id)
    .bind(&q.pairwise_sub)
    .fetch_optional(&state.db)
    .await?;

    match row {
        Some(account_id) => Ok((
            StatusCode::OK,
            Json(json!({ "account_id": hex::encode(account_id) })),
        )
            .into_response()),
        None => Err(ApiError::NotFound(
            "no pairwise row for the given (client_id, pairwise_sub)".into(),
        )),
    }
}

/// `GET /dashboard/api/admin/committee/status` — committee-status
/// panel feed.
///
/// Surfaces the FHE ciphernode committee's live shape: threshold
/// `(T+1, N)`, per-node liveness, public-key fingerprint, and the
/// timestamp of the last successful round. Admin-only — the panel is
/// part of the dashboard's operational surface, not the public OIDC
/// surface.
///
/// The payload shape is wire-stable; `apps/dashboard`'s committee
/// panel discriminates on `ciphernodes[].status` for the per-node
/// indicator. The `committee_pubkey_fingerprint` is derived
/// **handler-side** from `DashboardState::committee_pubkey_hex` so the
/// trait method stays free of IdP-state coupling: the committee
/// client owns the per-node liveness; the IdP owns the pubkey.
///
/// Failure modes are encoded into the payload (offline-everywhere is a
/// valid response) rather than as HTTP errors — the panel always has
/// something to render. The single error path is `500` if the
/// configured `committee_pubkey_hex` is non-hex.
pub async fn committee_status(
    State(state): State<DashboardState>,
    _admin: AdminOperator,
) -> Result<Json<CommitteeHealth>, ApiError> {
    let mut health = state.committee.health_status().await;
    if let Some(hex) = state.committee_pubkey_hex.as_deref() {
        let bytes = hex::decode(hex).map_err(|e| {
            ApiError::Internal(format!("committee_pubkey_hex is not valid hex: {e}"))
        })?;
        health.committee_pubkey_fingerprint = CommitteeHealth::fingerprint_from_pubkey(Some(&bytes));
    }
    Ok(Json(health))
}

/// `POST /dashboard/api/admin/clients/{id}/reject` — reject a client and
/// record the reason.
pub async fn reject(
    State(state): State<DashboardState>,
    admin: AdminOperator,
    Path(client_id): Path<String>,
    Json(body): Json<RejectBody>,
) -> Result<Response, ApiError> {
    let res = sqlx::query(
        "UPDATE relying_parties SET status = 'rejected', rejection_reason = ?
         WHERE client_id = ?",
    )
    .bind(&body.reason)
    .bind(&client_id)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("no such client".into()));
    }
    tracing::info!("admin {} rejected client {client_id}", admin.0);
    Ok((StatusCode::OK, Json(json!({ "status": "rejected" }))).into_response())
}
