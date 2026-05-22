//! Operator magic-link authentication endpoints (`/dashboard/auth/*`) plus
//! the `whoami` session probe.

use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;
use serde_json::{json, Value};

use super::DashboardState;
use crate::error::ApiError;
use crate::operators::{self, Operator, OPERATOR_SESSION_COOKIE};

/// `POST /dashboard/auth/request` body.
#[derive(Deserialize)]
pub struct RequestBody {
    /// The operator's email address.
    email: String,
}

/// `POST /dashboard/auth/request` — mint and send an operator sign-in link.
/// Always `200`: it never reveals whether the email was already known.
pub async fn request(
    State(state): State<DashboardState>,
    Json(body): Json<RequestBody>,
) -> Result<Json<Value>, ApiError> {
    operators::request_magic_link(
        &state.db,
        &body.email,
        state.email.as_ref(),
        &state.config.oidc_issuer,
    )
    .await?;
    Ok(Json(json!({})))
}

/// `GET /dashboard/auth/callback` query.
#[derive(Deserialize)]
pub struct CallbackQuery {
    /// The magic-link token.
    token: String,
}

/// `GET /dashboard/auth/callback?token=…` — consume a magic link, start an
/// operator session, set the session cookie, and redirect into the
/// dashboard. An invalid / expired / consumed token yields a plain error
/// page and no session.
pub async fn callback(
    State(state): State<DashboardState>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let email = match operators::consume_magic_link(&state.db, &q.token).await {
        Ok(email) => email,
        Err(_) => return error_page(),
    };
    let session_id = match operators::create_operator_session(&state.db, &email).await {
        Ok(id) => id,
        Err(_) => return error_page(),
    };
    (jar.add(session_cookie(session_id)), found("/dashboard")).into_response()
}

/// `POST /dashboard/auth/logout` — end the operator session and clear the
/// cookie. Idempotent: succeeds even with no active session.
pub async fn logout(State(state): State<DashboardState>, jar: CookieJar) -> Response {
    if let Some(cookie) = jar.get(OPERATOR_SESSION_COOKIE) {
        let _ = operators::delete_operator_session(&state.db, cookie.value()).await;
    }
    let cleared = Cookie::build((OPERATOR_SESSION_COOKIE, ""))
        .path("/dashboard")
        .build();
    (jar.remove(cleared), StatusCode::OK).into_response()
}

/// `GET /dashboard/api/whoami` — the authenticated operator's email. The
/// [`Operator`] extractor rejects an unauthenticated request with `401`.
pub async fn whoami(operator: Operator) -> Json<Value> {
    Json(json!({ "email": operator.0 }))
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Build the operator-session cookie — `HttpOnly`, `SameSite=Lax`, scoped to
/// `/dashboard`, with a 30-day `Max-Age`.
fn session_cookie(session_id: String) -> Cookie<'static> {
    Cookie::build((OPERATOR_SESSION_COOKIE, session_id))
        .path("/dashboard")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::days(30))
        .build()
}

/// A `302 Found` redirect to `location`.
fn found(location: &'static str) -> Response {
    (
        StatusCode::FOUND,
        [(header::LOCATION, HeaderValue::from_static(location))],
    )
        .into_response()
}

/// The plain error page shown for an invalid / expired magic link.
fn error_page() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Html(
            "<!doctype html><meta charset=\"utf-8\">\
             <title>Sign-in link problem</title>\
             <h1>This sign-in link is invalid or has expired.</h1>\
             <p>Please return to the dashboard and request a new link.</p>",
        ),
    )
        .into_response()
}
