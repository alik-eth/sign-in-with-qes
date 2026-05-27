//! POST /discord/interactions
//!
//! Discord posts every interaction here, signed with the application's Ed25519
//! key. We:
//!   1. extract the X-Signature-Ed25519 + X-Signature-Timestamp headers,
//!   2. verify the signature over `timestamp || raw_body`,
//!   3. parse the body as JSON,
//!   4. hand off to `dispatch::dispatch`, and
//!   5. return the resulting JSON as the HTTP response body.
//!
//! Discord rejects the application's webhook URL during setup unless every
//! invalid signature returns HTTP 401; we honour that contract carefully.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

use crate::dispatch::{self, AppDeps};
use crate::signature;

#[derive(Clone)]
pub struct InteractionState {
    pub deps: AppDeps,
    pub public_key: VerifyingKey,
}

pub async fn interactions(
    State(state): State<InteractionState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sig = match headers
        .get("x-signature-ed25519")
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => s,
        None => {
            tracing::debug!("missing X-Signature-Ed25519 header");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };
    let ts = match headers
        .get("x-signature-timestamp")
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => s,
        None => {
            tracing::debug!("missing X-Signature-Timestamp header");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    if let Err(e) = signature::verify(&state.public_key, sig, ts, &body) {
        tracing::debug!(error = %e, "signature verify failed");
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let interaction: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "malformed interaction body");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    let resp = dispatch::dispatch(state.deps, interaction).await;
    (StatusCode::OK, Json(resp)).into_response()
}
