//! The OIDC `/authorize` endpoint and its proof-submission handler.
//!
//! `GET /authorize` is the authorization-code flow's front door: it
//! validates the relying party's request and serves the QES login UI (the
//! built `apps/web` bundle). The browser proves a QES in a worker and
//! `fetch`-`POST`s the proof to `/authorize/verify`, which runs the verifier
//! + trusted-list checks, resolves the human to a pairwise pseudonym, and
//! mints a single-use authorization code.
//!
//! Error handling splits two ways. Until `client_id` **and** `redirect_uri`
//! are validated, a failure is a **hard error** — redirecting to an
//! unverified URI would be an open redirect (`GET` serves an error page;
//! the proof `POST` returns JSON). Once both are validated, the outcome is
//! a relying-party redirect target carrying a `code` or
//! `error=access_denied`: `GET /authorize` issues it as a `302`, while
//! `/authorize/verify` returns it as `200 { redirect_to }` — a
//! `fetch`-submitted proof cannot act on a `302`.

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use sqlx::SqlitePool;

use super::OidcState;
use crate::error::ApiError;
use crate::oidc::{codes, consent};
use crate::{accounts, challenges, clients, pairwise, public_blob, util, verifier};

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
    // A pending / rejected client is unusable — treated exactly as an
    // unknown client, so its review state never leaks to a caller.
    if !client.is_approved() {
        return hard_error("unknown client_id");
    }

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
    // For a Proof-of-Adulthood client (3b) the island additionally carries
    // the IdP-pinned `reference_date` (current UTC `YYYYMMDD`). The
    // `/auth/challenge` call also pins it server-side on the challenge row;
    // these two pinnings agree except across an exact-midnight-UTC race, in
    // which case the user retries and the next attempt is self-consistent.
    let nonce = params.get("nonce").map(String::as_str);
    let reference_date = client
        .requires_adulthood()
        .then(util::reference_date_today_utc);
    Html(login_page(
        &state.app.config.web_dist,
        &client,
        redirect_uri,
        state_param,
        nonce,
        code_challenge,
        reference_date,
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

/// `POST /authorize/verify` — verify a submitted QES proof and return the
/// relying-party redirect target for the browser to navigate to: a fresh
/// authorization `code` on success, `error=access_denied` on failure.
///
/// The target is returned as `200 { "redirect_to": <url> }`, not a `302` —
/// the apps/web app submits the proof with `fetch`, which cannot act on a
/// redirect, so it reads `redirect_to` and does `window.location.assign`.
pub async fn verify(State(state): State<OidcState>, Json(req): Json<VerifyRequest>) -> Response {
    let db = &state.app.db;

    // Re-validate the client + redirect_uri — the POST body is untrusted.
    // These are hard errors (JSON, not a redirect): an unverified
    // redirect_uri must never become a navigation target.
    let client = match clients::get_client(db, &req.client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return ApiError::BadRequest("unknown client_id".into()).into_response(),
        Err(e) => return e.into_response(),
    };
    // A non-approved client is unusable — treated exactly as unknown.
    if !client.is_approved() {
        return ApiError::BadRequest("unknown client_id".into()).into_response();
    }
    if !client.allows_redirect(&req.redirect_uri) {
        return ApiError::BadRequest("redirect_uri is not registered for this client".into())
            .into_response();
    }
    let redirect_uri = req.redirect_uri.as_str();
    let state_param = req.state.as_deref();

    match run_authentication(&state, &req, &client).await {
        Ok(AuthOutcome::Code(code)) => redirect_json(redirect_uri, "code", &code, state_param),
        Ok(AuthOutcome::ConsentRequired(ticket)) => {
            // First login to this RP — the browser shows the consent screen
            // and submits the decision to `/authorize/consent`.
            Json(json!({
                "consent_required": true,
                "client_name": client.client_name.clone(),
                "logo_uri": client.logo_uri.clone(),
                "ticket": ticket,
            }))
            .into_response()
        }
        Err(reason) => {
            tracing::info!("/authorize proof submission denied: {reason}");
            redirect_json(redirect_uri, "error", "access_denied", state_param)
        }
    }
}

/// The outcome of a verified proof submission.
enum AuthOutcome {
    /// Consent is already on file — a fresh single-use authorization code.
    Code(String),
    /// First login to this relying party — a single-use consent ticket the
    /// browser redeems at `/authorize/consent`.
    ConsentRequired(String),
}

// ---------------------------------------------------------------------------
// POST /authorize/consent  — the first-login consent decision
// ---------------------------------------------------------------------------

/// `POST /authorize/consent` request body.
#[derive(Deserialize)]
pub struct ConsentRequest {
    /// The single-use consent ticket from `/authorize/verify`.
    ticket: String,
    /// The user's decision — `"allow"` or `"deny"`.
    decision: String,
}

/// `POST /authorize/consent` — apply a user's first-time consent decision.
///
/// `allow` records the consent, mints the authorization code, and returns
/// `200 { redirect_to }` carrying the `code`; `deny` returns
/// `200 { redirect_to }` carrying `error=access_denied`. The proof was
/// already verified at `/authorize/verify` — this endpoint trusts the
/// single-use ticket and never re-verifies.
pub async fn consent_decision(
    State(state): State<OidcState>,
    Json(req): Json<ConsentRequest>,
) -> Response {
    let db = &state.app.db;
    let ctx = match consent::consume_consent_ticket(db, &req.ticket).await {
        Ok(ctx) => ctx,
        Err(_) => {
            return ApiError::BadRequest("invalid or expired consent ticket".into())
                .into_response()
        }
    };
    let state_param = ctx.state.as_deref();

    match req.decision.as_str() {
        "allow" => match grant_consent(db, &ctx).await {
            Ok(code) => redirect_json(&ctx.redirect_uri, "code", &code, state_param),
            Err(reason) => {
                tracing::info!("/authorize consent grant failed: {reason}");
                redirect_json(&ctx.redirect_uri, "error", "access_denied", state_param)
            }
        },
        "deny" => {
            tracing::info!("/authorize consent denied by the user");
            redirect_json(&ctx.redirect_uri, "error", "access_denied", state_param)
        }
        other => ApiError::BadRequest(format!(
            "consent decision must be 'allow' or 'deny', got '{other}'"
        ))
        .into_response(),
    }
}

/// Mint the authorization code for an `allow` decision — mode-aware.
///
/// Regular mode records the `consents` row (first-time-then-remembered)
/// and subjects the code with the relying party's pairwise pseudonym.
/// Privacy mode writes **no** `consents` row — consent is shown every
/// login — and subjects the code with the per-login random subject the
/// ticket carries.
async fn grant_consent(
    db: &SqlitePool,
    ctx: &consent::AuthorizationContext,
) -> Result<String, String> {
    let client = clients::get_client(db, &ctx.client_id)
        .await
        .map_err(|e| format!("client lookup failed: {e}"))?
        .ok_or_else(|| format!("client '{}' no longer exists", ctx.client_id))?;

    if client.is_privacy() {
        // `ctx.account_key` carries the per-login random subject bytes.
        let sub = hex::encode(&ctx.account_key);
        codes::mint_code(
            db,
            &ctx.client_id,
            &sub,
            ctx.nonce.as_deref(),
            &ctx.code_challenge,
        )
        .await
        .map_err(|e| format!("authorization-code minting failed: {e}"))
    } else {
        consent::record_consent(db, &ctx.account_key, &ctx.client_id)
            .await
            .map_err(|e| format!("recording consent failed: {e}"))?;
        mint_code_for(
            db,
            &ctx.client_id,
            &ctx.account_key,
            ctx.nonce.as_deref(),
            &ctx.code_challenge,
        )
        .await
    }
}

/// The authentication core — mode-aware × adulthood-aware (4-way). Decodes
/// the submission, then dispatches on `(mode, require_adulthood)`:
///
/// | `mode`    | `require_adulthood` | verify against           | account-side             |
/// |-----------|---------------------|--------------------------|--------------------------|
/// | regular   | false               | v16 circuit (schema 16)  | peppered Sybil account   |
/// | privacy   | false               | privacy circuit (v17)    | no account; random sub   |
/// | regular   | true                | v18 adult circuit        | peppered Sybil account   |
/// | privacy   | true                | v19 privacy+adult        | no account; random sub   |
///
/// The adult branches additionally pin `blob.reference_date` against the
/// per-challenge stash (mismatch → access_denied). Every failure collapses
/// into a human-readable reason string the caller turns into
/// `access_denied`.
async fn run_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
) -> Result<AuthOutcome, String> {
    let proof = util::b64_decode(&req.proof).map_err(|e| format!("proof is not base64: {e}"))?;
    let public_blob_bytes = util::b64_decode(&req.public_blob)
        .map_err(|e| format!("public_blob is not base64: {e}"))?;

    match (client.is_privacy(), client.requires_adulthood()) {
        (false, false) => {
            run_regular_authentication(state, req, client, proof, public_blob_bytes).await
        }
        (true, false) => {
            run_privacy_authentication(state, req, client, proof, public_blob_bytes).await
        }
        (false, true) => {
            run_adult_authentication(state, req, client, proof, public_blob_bytes).await
        }
        (true, true) => {
            run_privacy_adult_authentication(state, req, client, proof, public_blob_bytes).await
        }
    }
}

/// Consume the single-use QES freshness challenge and assert the proof
/// binds its nonce + context_hash. Returns the consumed challenge so the
/// adult variants can additionally pin its `reference_date` against the
/// proof's blob `reference_date`. The freshness / replay defense — shared
/// across all four (mode, require_adulthood) branches.
async fn consume_and_check_freshness(
    db: &SqlitePool,
    challenge_id: &str,
    proof_nonce: &[u8],
    proof_context_hash: &[u8],
) -> Result<challenges::Challenge, String> {
    let challenge = challenges::consume_challenge(db, challenge_id)
        .await
        .map_err(|e| format!("challenge rejected: {e}"))?;
    if challenge.nonce.as_slice() != proof_nonce {
        return Err("nonce in proof does not match the challenge".into());
    }
    if challenge.context_hash.as_slice() != proof_context_hash {
        return Err("context_hash in proof does not match the challenge".into());
    }
    Ok(challenge)
}

/// Regular (v16) mode: parse the schema-16 blob, verify against the v16
/// circuit, resolve the human to a peppered account + pairwise subject,
/// and route through first-time-then-remembered consent. A schema-17
/// (privacy) blob fails the parse here — the schema-mode match check.
async fn run_regular_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
    proof: Vec<u8>,
    public_blob_bytes: Vec<u8>,
) -> Result<AuthOutcome, String> {
    let db = &state.app.db;
    let public = public_blob::parse(&public_blob_bytes)
        .map_err(|e| format!("public_blob does not parse: {e}"))?;
    consume_and_check_freshness(db, &req.challenge_id, &public.nonce, &public.context_hash).await?;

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

    // Resolve the human → account → consent.
    let pepper = state
        .app
        .config
        .oidc_pepper
        .as_deref()
        .ok_or_else(|| "OIDC pepper is not configured".to_string())?;
    let (account_key, _is_new) = accounts::resolve_account(db, pepper, &outputs.enroll_nullifier)
        .await
        .map_err(|e| format!("account resolution failed: {e}"))?;

    // First login to this RP routes through the consent screen; a returning
    // user (an existing `consents` row) proceeds straight to a code. The
    // proof has already been verified exactly once, above.
    if consent::has_consent(db, &account_key, &client.client_id)
        .await
        .map_err(|e| format!("consent lookup failed: {e}"))?
    {
        let code = mint_code_for(
            db,
            &client.client_id,
            &account_key,
            req.nonce.as_deref(),
            &req.code_challenge,
        )
        .await?;
        return Ok(AuthOutcome::Code(code));
    }
    let ticket = consent::mint_consent_ticket(
        db,
        &consent::AuthorizationContext {
            account_key: account_key.to_vec(),
            client_id: client.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            state: req.state.clone(),
            nonce: req.nonce.clone(),
            code_challenge: req.code_challenge.clone(),
        },
    )
    .await
    .map_err(|e| format!("consent-ticket minting failed: {e}"))?;
    Ok(AuthOutcome::ConsentRequired(ticket))
}

/// Privacy (schema 17) mode: parse the schema-17 blob, verify against the
/// privacy circuit, and — with **no** account and **no** Sybil key — mint
/// a fresh 256-bit random subject behind the consent screen. Privacy
/// consent is shown on every login (no `consents` row is written), so this
/// always returns `ConsentRequired`. A v16 (schema-16) blob fails the
/// parse here — the schema-mode match check.
async fn run_privacy_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
    proof: Vec<u8>,
    public_blob_bytes: Vec<u8>,
) -> Result<AuthOutcome, String> {
    let db = &state.app.db;
    let public = public_blob::parse_privacy(&public_blob_bytes)
        .map_err(|e| format!("privacy public_blob does not parse: {e}"))?;
    consume_and_check_freshness(db, &req.challenge_id, &public.nonce, &public.context_hash).await?;

    // Cryptographic verification against the privacy circuit — CPU-heavy.
    let privacy_verifier = verifier::embedded_privacy_verifier()
        .map_err(|e| format!("privacy verifier unavailable: {e:#}"))?;
    let outputs =
        tokio::task::spawn_blocking(move || privacy_verifier.verify(&public_blob_bytes, &proof))
            .await
            .map_err(|e| format!("verification task failed: {e}"))?
            .map_err(|e| format!("privacy proof rejected: {e:#}"))?;

    // Off-circuit anchor check: the issuer must be a trusted EU QTSP.
    state
        .app
        .trusted_list
        .validate_issuer(&outputs.issuer_pk, util::now_unix())
        .map_err(|e| format!("issuer not trusted: {e}"))?;

    // Privacy mode resolves no account and no Sybil key — a fresh 256-bit
    // random subject per login, stashed in the consent ticket. Consent is
    // shown every login, so this always routes through the consent screen.
    let subject = util::random_bytes(32);
    let ticket = consent::mint_consent_ticket(
        db,
        &consent::AuthorizationContext {
            account_key: subject,
            client_id: client.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            state: req.state.clone(),
            nonce: req.nonce.clone(),
            code_challenge: req.code_challenge.clone(),
        },
    )
    .await
    .map_err(|e| format!("consent-ticket minting failed: {e}"))?;
    Ok(AuthOutcome::ConsentRequired(ticket))
}

/// Pin the proof's `reference_date` to the value the IdP stashed on the
/// challenge row — the freshness defense for the Proof-of-Adulthood date.
/// A missing stash (challenge issued by a non-adulthood path) and any
/// mismatch are both rejected. The proof's in-circuit age check is
/// `dob_int + 180000 <= reference_date`; the stash guarantees the
/// `reference_date` is one the IdP itself pinned at challenge-issue.
fn check_reference_date_pin(
    challenge: &challenges::Challenge,
    blob_reference_date: u32,
) -> Result<(), String> {
    let stashed = challenge.reference_date.ok_or_else(|| {
        "challenge has no reference_date stash (issued for a non-adulthood client)".to_string()
    })?;
    if stashed != blob_reference_date {
        return Err(format!(
            "reference_date in proof ({blob_reference_date}) does not match the stash ({stashed})"
        ));
    }
    Ok(())
}

/// Regular+adult (schema 18) mode: parse the schema-18 blob, pin its
/// `reference_date` against the per-challenge stash, verify against the
/// adult circuit, then resolve the human and route through
/// first-time-then-remembered consent (identical to v16's account-side
/// shape). A blob whose schema is anything other than 18 fails the parse.
async fn run_adult_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
    proof: Vec<u8>,
    public_blob_bytes: Vec<u8>,
) -> Result<AuthOutcome, String> {
    let db = &state.app.db;
    let public = public_blob::parse_adult(&public_blob_bytes)
        .map_err(|e| format!("adult public_blob does not parse: {e}"))?;
    let challenge =
        consume_and_check_freshness(db, &req.challenge_id, &public.nonce, &public.context_hash)
            .await?;
    check_reference_date_pin(&challenge, public.reference_date)?;

    // Cryptographic verification against the adult circuit — CPU-heavy.
    let adult_verifier = verifier::embedded_adult_verifier()
        .map_err(|e| format!("adult verifier unavailable: {e:#}"))?;
    let outputs =
        tokio::task::spawn_blocking(move || adult_verifier.verify(&public_blob_bytes, &proof))
            .await
            .map_err(|e| format!("verification task failed: {e}"))?
            .map_err(|e| format!("adult proof rejected: {e:#}"))?;

    // Off-circuit anchor check: the issuer must be a trusted EU QTSP.
    state
        .app
        .trusted_list
        .validate_issuer(&outputs.issuer_pk, util::now_unix())
        .map_err(|e| format!("issuer not trusted: {e}"))?;

    // Account-side shape — identical to v16 regular mode. Adulthood is an
    // orthogonal claim, not an account-resolution input.
    let pepper = state
        .app
        .config
        .oidc_pepper
        .as_deref()
        .ok_or_else(|| "OIDC pepper is not configured".to_string())?;
    let (account_key, _is_new) = accounts::resolve_account(db, pepper, &outputs.enroll_nullifier)
        .await
        .map_err(|e| format!("account resolution failed: {e}"))?;

    if consent::has_consent(db, &account_key, &client.client_id)
        .await
        .map_err(|e| format!("consent lookup failed: {e}"))?
    {
        let code = mint_code_for(
            db,
            &client.client_id,
            &account_key,
            req.nonce.as_deref(),
            &req.code_challenge,
        )
        .await?;
        return Ok(AuthOutcome::Code(code));
    }
    let ticket = consent::mint_consent_ticket(
        db,
        &consent::AuthorizationContext {
            account_key: account_key.to_vec(),
            client_id: client.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            state: req.state.clone(),
            nonce: req.nonce.clone(),
            code_challenge: req.code_challenge.clone(),
        },
    )
    .await
    .map_err(|e| format!("consent-ticket minting failed: {e}"))?;
    Ok(AuthOutcome::ConsentRequired(ticket))
}

/// Privacy+adult (schema 19) mode: parse the schema-19 blob, pin its
/// `reference_date` against the per-challenge stash, verify against the
/// privacy+adult circuit, and — with **no** account and **no** Sybil key —
/// mint a fresh 256-bit random subject behind the consent screen
/// (identical to v17 privacy's `sub` shape). A blob whose schema is
/// anything other than 19 fails the parse.
async fn run_privacy_adult_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
    proof: Vec<u8>,
    public_blob_bytes: Vec<u8>,
) -> Result<AuthOutcome, String> {
    let db = &state.app.db;
    let public = public_blob::parse_privacy_adult(&public_blob_bytes)
        .map_err(|e| format!("privacy+adult public_blob does not parse: {e}"))?;
    let challenge =
        consume_and_check_freshness(db, &req.challenge_id, &public.nonce, &public.context_hash)
            .await?;
    check_reference_date_pin(&challenge, public.reference_date)?;

    // Cryptographic verification against the privacy+adult circuit.
    let privacy_adult_verifier = verifier::embedded_privacy_adult_verifier()
        .map_err(|e| format!("privacy+adult verifier unavailable: {e:#}"))?;
    let outputs = tokio::task::spawn_blocking(move || {
        privacy_adult_verifier.verify(&public_blob_bytes, &proof)
    })
    .await
    .map_err(|e| format!("verification task failed: {e}"))?
    .map_err(|e| format!("privacy+adult proof rejected: {e:#}"))?;

    state
        .app
        .trusted_list
        .validate_issuer(&outputs.issuer_pk, util::now_unix())
        .map_err(|e| format!("issuer not trusted: {e}"))?;

    let subject = util::random_bytes(32);
    let ticket = consent::mint_consent_ticket(
        db,
        &consent::AuthorizationContext {
            account_key: subject,
            client_id: client.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            state: req.state.clone(),
            nonce: req.nonce.clone(),
            code_challenge: req.code_challenge.clone(),
        },
    )
    .await
    .map_err(|e| format!("consent-ticket minting failed: {e}"))?;
    Ok(AuthOutcome::ConsentRequired(ticket))
}

/// Resolve the relying party's pairwise subject and mint a single-use
/// authorization code bound to the PKCE `S256` challenge.
async fn mint_code_for(
    db: &SqlitePool,
    client_id: &str,
    account_key: &[u8],
    nonce: Option<&str>,
    code_challenge: &str,
) -> Result<String, String> {
    let pairwise_sub = pairwise::pairwise_sub(db, account_key, client_id)
        .await
        .map_err(|e| format!("pairwise subject lookup failed: {e}"))?;
    codes::mint_code(db, client_id, &pairwise_sub, nonce, code_challenge)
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

/// A `200 { "redirect_to": <url> }` response — the navigation target the
/// apps/web app passes to `window.location.assign`. A `fetch`-POSTed proof
/// cannot act on a `302`, so the target travels in the body instead. Used
/// for both the success `code` and the `access_denied` outcome.
fn redirect_json(redirect_uri: &str, key: &str, value: &str, state: Option<&str>) -> Response {
    let url = append_query(redirect_uri, key, value, state);
    Json(json!({ "redirect_to": url })).into_response()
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
/// Serves the built `apps/web` bundle (`<web_dist>/index.html`) with the
/// authorization context injected as a JSON island (`#siwq-oidc-context`)
/// the app reads to drive prove → submit. When the bundle is absent (web
/// not built), a minimal built-in fallback page carries the same island so
/// the flow stays exercisable.
fn login_page(
    web_dist: &str,
    client: &clients::RelyingParty,
    redirect_uri: &str,
    state: Option<&str>,
    nonce: Option<&str>,
    code_challenge: &str,
    reference_date: Option<u32>,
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
        // 3a: the verification mode drives which prover/circuit the
        // `@siwq/web` app uses — `regular` (v16) or `privacy` (schema 17).
        "mode": client.mode.as_str(),
        // 3b: the Proof-of-Adulthood toggle drives which adult variant the
        // app picks (v18 / v19) and surfaces the country / UNZR fail-fast
        // pre-check. `reference_date` is the IdP-pinned `YYYYMMDD` the app
        // binds as a public input to the adult proof (omitted for a
        // non-adulthood client — the field is `null`).
        "require_adulthood": client.requires_adulthood(),
        "reference_date": reference_date,
    });
    // Neutralize `</script>` breakout: `<` becomes the JSON escape `<`.
    let context_json = context.to_string().replace('<', "\\u003c");
    let island = format!(
        "<script id=\"siwq-oidc-context\" type=\"application/json\">{context_json}</script>"
    );

    match std::fs::read_to_string(format!("{web_dist}/index.html")) {
        Ok(html) => inject_island(&html, &island),
        Err(_) => fallback_page(&html_escape(&client.client_name), &island),
    }
}

/// Inject `island` immediately before the last `</body>` of `html`, or
/// append it if there is no `</body>` tag.
fn inject_island(html: &str, island: &str) -> String {
    match html.rfind("</body>") {
        Some(idx) => format!("{}{island}\n{}", &html[..idx], &html[idx..]),
        None => format!("{html}\n{island}\n"),
    }
}

/// A minimal built-in login page, used when the `apps/web` bundle is not
/// present. Carries the same `#siwq-oidc-context` island as the real UI.
fn fallback_page(client_name: &str, island: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Sign in with QES</title>\n</head>\n<body>\n<main>\n\
         <h1>Sign in to {client_name} with QES</h1>\n\
         <p>Authenticate with your Qualified Electronic Signature. No identity \
         is shared with {client_name} — only a zero-knowledge proof.</p>\n\
         </main>\n{island}\n</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::inject_island;

    /// The island lands immediately before the closing `</body>`.
    #[test]
    fn inject_island_places_the_island_before_the_closing_body() {
        let html = "<html><body><div id=\"root\"></div></body></html>";
        let out = inject_island(html, "<script>ISLAND</script>");
        assert!(out.contains("<div id=\"root\"></div><script>ISLAND</script>\n</body>"));
    }

    /// With no `</body>` tag, the island is appended.
    #[test]
    fn inject_island_appends_when_there_is_no_body_tag() {
        let out = inject_island("<p>fragment</p>", "<script>ISLAND</script>");
        assert!(out.contains("<p>fragment</p>"));
        assert!(out.contains("<script>ISLAND</script>"));
    }
}
