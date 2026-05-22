//! API error type and its HTTP representation.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Errors surfaced by handlers, each mapped to an HTTP status.
#[derive(Debug)]
pub enum ApiError {
    /// 400 — malformed input or a failed freshness/binding check.
    BadRequest(String),
    /// 401 — proof rejected or session invalid.
    Unauthorized(String),
    /// 403 — proof valid, but the issuer is not in the trusted list.
    Forbidden(String),
    /// 404 — referenced resource (e.g. challenge) does not exist.
    NotFound(String),
    /// 409 — challenge already consumed.
    Conflict(String),
    /// 410 — challenge expired.
    Gone(String),
    /// 500 — unexpected server-side failure.
    Internal(String),
}

impl ApiError {
    fn parts(&self) -> (StatusCode, &str) {
        match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::Gone(m) => (StatusCode::GONE, m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.parts().1)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = self.parts();
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!("internal error: {msg}");
        } else {
            tracing::debug!("request rejected ({}): {msg}", status.as_u16());
        }
        (status, Json(json!({ "error": msg }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::Internal(format!("database error: {e}"))
    }
}

/// Convenience alias for handler results.
pub type ApiResult<T> = Result<T, ApiError>;
