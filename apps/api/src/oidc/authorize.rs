//! The OIDC `/authorize` endpoint and its proof-submission handler.
//!
//! `GET /authorize` is the authorization-code flow's front door: it validates
//! the relying party's request and serves the QES login UI. The browser
//! proves a QES in a worker and `POST`s the proof to `/authorize/verify`,
//! which runs the same verifier + trusted-list checks as the legacy flow,
//! resolves the human to a pairwise pseudonym, mints a single-use
//! authorization code, and `302`-redirects back to the relying party.
//!
//! Error handling splits two ways. Until `client_id` **and** `redirect_uri`
//! are validated, a failure is a **hard error page** — redirecting to an
//! unverified URI would be an open redirect. Once both are validated, every
//! later failure is a `302` back to the (now trusted) `redirect_uri` with an
//! OAuth `error` parameter.

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use super::OidcState;
use crate::oidc::codes;
use crate::{accounts, challenges, clients, pairwise, public_blob, util};

// ---------------------------------------------------------------------------
// GET /authorize
// ---------------------------------------------------------------------------

/// `GET /authorize` — validate the authorization request and serve the QES
/// login UI.
pub async fn authorize(
    State(state): State<OidcState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let db = &state.app.db;

    // `client_id` — without it the relying party cannot be identified.
    let Some(client_id) = params.get("client_id").filter(|s| !s.is_empty()) else {
        return hard_error("missing client_id");
    };
    let client = match clients::get_client(db, client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return hard_error("unknown client_id"),
        Err(e) => return e.into_response(),
    };

    // `redirect_uri` — must be a registered, exact-match redirect.
    let Some(redirect_uri) = params.get("redirect_uri").filter(|s| !s.is_empty()) else {
        return hard_error("missing redirect_uri");
    };
    if !client.allows_redirect(redirect_uri) {
        return hard_error("redirect_uri is not registered for this client");
    }

    // `client_id` + `redirect_uri` are validated — from here a failure may
    // safely redirect to the (now trusted) `redirect_uri`.
    let state_param = params.get("state").map(String::as_str);

    if params.get("response_type").map(String::as_str) != Some("code") {
        return error_redirect(redirect_uri, "unsupported_response_type", state_param);
    }
    let scope_has_openid = params
        .get("scope")
        .map(|s| s.split(' ').any(|p| p == "openid"))
        .unwrap_or(false);
    if !scope_has_openid {
        return error_redirect(redirect_uri, "invalid_scope", state_param);
    }
    let Some(code_challenge) = params.get("code_challenge").filter(|s| !s.is_empty()) else {
        return error_redirect(redirect_uri, "invalid_request", state_param);
    };
    if params.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return error_redirect(redirect_uri, "invalid_request", state_param);
    }

    // Valid request — serve the QES login UI, carrying the request context.
    let nonce = params.get("nonce").map(String::as_str);
    Html(login_page(
        &client,
        redirect_uri,
        state_param,
        nonce,
        code_challenge,
    ))
    .into_response()
}

// ---------------------------------------------------------------------------
// POST /authorize/verify  — the proof-submission handler
// ---------------------------------------------------------------------------

/// The proof-submission body: the QES proof plus the authorization context
/// the login page carried through from `GET /authorize`.
#[derive(Deserialize)]
pub struct VerifyRequest {
    /// The relying party's `client_id`.
    client_id: String,
    /// The redirect target — re-validated against the registry.
    redirect_uri: String,
    /// Opaque relying-party `state`, echoed back on the redirect.
    #[serde(default)]
    state: Option<String>,
    /// OIDC `nonce`, bound into the eventual ID token.
    #[serde(default)]
    nonce: Option<String>,
    /// PKCE `S256` challenge from the `/authorize` request.
    code_challenge: String,
    /// The QES freshness challenge the proof binds.
    challenge_id: String,
    /// Serialized p7s proof, base64.
    proof: String,
    /// Serialized p7s public blob, base64.
    public_blob: String,
}

/// `POST /authorize/verify` — verify a submitted QES proof and, on success,
/// redirect to the relying party with a fresh authorization code.
pub async fn verify(State(state): State<OidcState>, Json(req): Json<VerifyRequest>) -> Response {
    let db = &state.app.db;

    // Re-validate the client + redirect_uri — the POST body is untrusted.
    let client = match clients::get_client(db, &req.client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return hard_error("unknown client_id"),
        Err(e) => return e.into_response(),
    };
    if !client.allows_redirect(&req.redirect_uri) {
        return hard_error("redirect_uri is not registered for this client");
    }
    let redirect_uri = req.redirect_uri.as_str();
    let state_param = req.state.as_deref();

    match run_authentication(&state, &req, &client).await {
        Ok(code) => code_redirect(redirect_uri, &code, state_param),
        Err(reason) => {
            tracing::info!("/authorize proof submission denied: {reason}");
            error_redirect(redirect_uri, "access_denied", state_param)
        }
    }
}

/// The authentication core: validate the proof and mint an authorization
/// code. Every failure is collapsed into a human-readable reason string —
/// the caller turns that into an `access_denied` redirect.
async fn run_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
) -> Result<String, String> {
    let db = &state.app.db;

    let proof = util::b64_decode(&req.proof).map_err(|e| format!("proof is not base64: {e}"))?;
    let public_blob_bytes = util::b64_decode(&req.public_blob)
        .map_err(|e| format!("public_blob is not base64: {e}"))?;
    let public = public_blob::parse(&public_blob_bytes)
        .map_err(|e| format!("public_blob does not parse: {e}"))?;

    // Single-use QES freshness challenge — the proof must bind it.
    let challenge = challenges::consume_challenge(db, &req.challenge_id)
        .await
        .map_err(|e| format!("challenge rejected: {e}"))?;
    if challenge.nonce.as_slice() != public.nonce {
        return Err("nonce in proof does not match the challenge".into());
    }
    if challenge.context_hash.as_slice() != public.context_hash {
        return Err("context_hash in proof does not match the challenge".into());
    }

    // Cryptographic verification — CPU-heavy, kept off the async runtime.
    let verifier = state.app.verifier.clone();
    let outputs = tokio::task::spawn_blocking(move || verifier.verify(&public_blob_bytes, &proof))
        .await
        .map_err(|e| format!("verification task failed: {e}"))?
        .map_err(|e| format!("proof rejected: {e:#}"))?;

    // Off-circuit anchor check: the issuer must be a trusted EU QTSP.
    state
        .app
        .trusted_list
        .validate_issuer(&outputs.issuer_pk, util::now_unix())
        .map_err(|e| format!("issuer not trusted: {e}"))?;

    // Resolve the human → account → this relying party's pairwise subject.
    let pepper = state
        .app
        .config
        .oidc_pepper
        .as_deref()
        .ok_or_else(|| "OIDC pepper is not configured".to_string())?;
    let (account_key, _is_new) = accounts::resolve_account(db, pepper, &outputs.enroll_nullifier)
        .await
        .map_err(|e| format!("account resolution failed: {e}"))?;
    let pairwise_sub = pairwise::pairwise_sub(db, &account_key, &client.client_id)
        .await
        .map_err(|e| format!("pairwise subject lookup failed: {e}"))?;

    // Mint the single-use authorization code, bound to the PKCE challenge.
    codes::mint_code(
        db,
        &client.client_id,
        &pairwise_sub,
        req.nonce.as_deref(),
        &req.code_challenge,
    )
    .await
    .map_err(|e| format!("authorization-code minting failed: {e}"))
}

// ---------------------------------------------------------------------------
// responses
// ---------------------------------------------------------------------------

/// A `400` hard-error HTML page — never a redirect. Used only before
/// `redirect_uri` is validated: an unverified URI must never be a redirect
/// target (open-redirect guard).
fn hard_error(message: &str) -> Response {
    let body = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Sign in with QES — error</title>\n</head>\n<body>\n\
         <h1>Authorization request rejected</h1>\n<p>{}</p>\n</body>\n</html>\n",
        html_escape(message)
    );
    (StatusCode::BAD_REQUEST, Html(body)).into_response()
}

/// A `302` redirect to `location`.
fn redirect(location: &str) -> Response {
    match Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .body(Body::empty())
    {
        Ok(resp) => resp,
        Err(_) => hard_error("could not build the redirect response"),
    }
}

/// A `302` redirect carrying an OAuth `error` (and `state`, if present).
fn error_redirect(redirect_uri: &str, error: &str, state: Option<&str>) -> Response {
    redirect(&append_query(redirect_uri, "error", error, state))
}

/// A `302` redirect carrying the authorization `code` (and `state`, if
/// present).
fn code_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> Response {
    redirect(&append_query(redirect_uri, "code", code, state))
}

/// Append `key=value` (and an optional `state`) to `uri`, percent-encoding
/// every value and choosing `?` or `&` correctly.
fn append_query(uri: &str, key: &str, value: &str, state: Option<&str>) -> String {
    let mut out = String::from(uri);
    out.push(if uri.contains('?') { '&' } else { '?' });
    out.push_str(key);
    out.push('=');
    out.push_str(&pct_encode(value));
    if let Some(s) = state {
        out.push_str("&state=");
        out.push_str(&pct_encode(s));
    }
    out
}

/// Percent-encode a query-parameter value: the RFC 3986 unreserved set
/// passes through, every other byte becomes `%XX`.
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// HTML-escape text interpolated into an element body.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render the QES login page for a validated `/authorize` request.
///
/// `apps/web` (2a Task 8) is the production UI; this page carries the
/// resolved client name and the authorization context as a JSON island
/// (`#siwq-oidc-context`) the page script reads to drive prove → submit.
fn login_page(
    client: &clients::RelyingParty,
    redirect_uri: &str,
    state: Option<&str>,
    nonce: Option<&str>,
    code_challenge: &str,
) -> String {
    let context = json!({
        "client_id": client.client_id,
        "client_name": client.client_name,
        "redirect_uri": redirect_uri,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "challenge_url": "/auth/challenge",
        "submit_url": "/authorize/verify",
    });
    // Neutralize `</script>` breakout: `<` becomes the JSON escape `<`.
    let context_json = context.to_string().replace('<', "\\u003c");
    let name = html_escape(&client.client_name);
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Sign in with QES</title>\n</head>\n<body>\n<main>\n\
         <h1>Sign in to {name} with QES</h1>\n\
         <p>Authenticate with your Qualified Electronic Signature. No identity \
         is shared with {name} — only a zero-knowledge proof.</p>\n</main>\n\
         <script id=\"siwq-oidc-context\" type=\"application/json\">{context_json}</script>\n\
         </body>\n</html>\n"
    )
}
