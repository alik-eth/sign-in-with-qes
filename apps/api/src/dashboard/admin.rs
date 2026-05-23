//! Admin approval API (`/dashboard/api/admin/*`).
//!
//! An admin is simply an [`Operator`] whose email is listed in
//! `SIWQ_ADMIN_EMAILS` — there is no separate admin app or login. An admin
//! reviews the cross-operator pending queue and approves or rejects each
//! client; only an `approved` client may run the OIDC `/authorize` flow.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;

use super::DashboardState;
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
        String,
        bool,
    )> = sqlx::query_as(
        "SELECT client_id, client_name, redirect_uris, logo_uri, operator_email,
                mode, require_adulthood
         FROM relying_parties WHERE status = 'pending' ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await?;

    let clients = rows
        .into_iter()
        .map(
            |(
                client_id,
                client_name,
                redirect_uris_json,
                logo_uri,
                operator_email,
                mode,
                require_adulthood,
            )| {
                let redirect_uris: Vec<String> = serde_json::from_str(&redirect_uris_json)
                    .map_err(|e| ApiError::Internal(format!("malformed redirect_uris: {e}")))?;
                Ok::<Value, ApiError>(json!({
                    "client_id": client_id,
                    "client_name": client_name,
                    "redirect_uris": redirect_uris,
                    "logo_uri": logo_uri,
                    "operator_email": operator_email,
                    "status": "pending",
                    "mode": mode,
                    "require_adulthood": require_adulthood,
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
