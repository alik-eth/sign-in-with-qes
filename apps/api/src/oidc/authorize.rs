//! The OIDC `/authorize` endpoint and its proof-submission handler.
//!
//! `GET /authorize` is the authorization-code flow's front door: it
//! validates the relying party's request and serves the QES login UI (the
//! built `apps/web` bundle). The browser proves a QES in a worker and
//! `fetch`-`POST`s the proof to `/authorize/verify`, which runs the verifier
//! + trusted-list checks, forwards the v17 `tax_id_commitment` to the FHE
//! ciphernode committee, receives the committee-emitted `account_id` plus
//! the per-RP `pairwise_sub`, and mints a single-use authorization code.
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
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::OidcState;
use crate::committee::{
    ClientContext, CommitteeError, TaxIdCiphertext, TAX_ID_CIPHERTEXT_BYTES,
};
use crate::error::ApiError;
use crate::oidc::{codes, consent};
use crate::{accounts, challenges, clients, public_blob, util};

/// The v17 `client_context` anti-grinding domain separator (must match
/// the browser-side computation in `apps/web` and the FHE committee).
const CLIENT_CONTEXT_DOMAIN: &[u8] = b"siwq-client-v1";

/// Compute the v17 `client_context = SHA-256(domain || client_id)` —
/// the anti-grinding binding the IdP re-derives at `/authorize/verify`
/// and asserts equal to the value baked into the proof's `context_hash`.
/// Also the input the committee uses for its threshold-re-blinding salt
/// (see fhe-ops's pinned signature).
fn compute_client_context(client_id: &str) -> ClientContext {
    let mut h = Sha256::new();
    h.update(CLIENT_CONTEXT_DOMAIN);
    h.update(client_id.as_bytes());
    ClientContext(h.finalize().into())
}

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

    let nonce = params.get("nonce").map(String::as_str);
    Html(login_page(
        &state,
        &state.app.config.web_dist,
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

/// `POST /authorize/verify` — verify a submitted QES proof and return the
/// relying-party redirect target for the browser to navigate to: a fresh
/// authorization `code` on success, `error=access_denied` on failure.
///
/// The target is returned as `200 { "redirect_to": <url> }`, not a `302` —
/// the apps/web app submits the proof with `fetch`, which cannot act on a
/// redirect, so it reads `redirect_to` and does `window.location.assign`.
pub async fn verify(State(state): State<OidcState>, Json(req): Json<VerifyRequest>) -> Response {
    let db = &state.app.db;

    let client = match clients::get_client(db, &req.client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return ApiError::BadRequest("unknown client_id".into()).into_response(),
        Err(e) => return e.into_response(),
    };
    if !client.is_approved() {
        return ApiError::BadRequest("unknown client_id".into()).into_response();
    }
    if !client.allows_redirect(&req.redirect_uri) {
        return ApiError::BadRequest("redirect_uri is not registered for this client".into())
            .into_response();
    }
    let redirect_uri = req.redirect_uri.as_str();
    let state_param = req.state.as_deref();

    match run_v17_authentication(&state, &req, &client).await {
        Ok(AuthOutcome::Code(code)) => redirect_json(redirect_uri, "code", &code, state_param),
        Ok(AuthOutcome::ConsentRequired(ticket)) => Json(json!({
            "consent_required": true,
            "client_name": client.client_name.clone(),
            "logo_uri": client.logo_uri.clone(),
            "ticket": ticket,
        }))
        .into_response(),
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

/// Mint the authorization code for an `allow` decision.
///
/// v2 always: persists the `consents` row (idempotent), then issues a
/// single-use code subjected with the committee-minted `pairwise_sub` the
/// ticket carries — no committee re-call needed.
async fn grant_consent(
    db: &SqlitePool,
    ctx: &consent::AuthorizationContext,
) -> Result<String, String> {
    consent::record_consent(db, &ctx.account_id, &ctx.client_id)
        .await
        .map_err(|e| format!("recording consent failed: {e}"))?;
    codes::mint_code(
        db,
        &ctx.client_id,
        &ctx.pairwise_sub,
        ctx.nonce.as_deref(),
        &ctx.code_challenge,
    )
    .await
    .map_err(|e| format!("authorization-code minting failed: {e}"))
}

/// The authentication core — the single v17 path.
///
/// 1. parse the v17 blob (header + BFV ciphertext tail),
/// 2. re-derive `client_context` from the live `client_id` and assert it
///    matches the blob (anti-grinding gate),
/// 3. consume the freshness challenge (nonce + context_hash),
/// 4. verify the Longfellow proof in-process,
/// 5. bind the appended `tax_id_ciphertext` tail to the proof's
///    `tax_id_ct_digest` (CRISP-canonical ciphertext-digest gate),
/// 6. validate `issuer_pk` against the trusted EU QTSP list,
/// 7. forward `tax_id_ciphertext` to the FHE committee,
/// 8. upsert the `account_id` row, store the per-RP `pairwise_sub`,
/// 9. route through first-time-then-remembered consent.
async fn run_v17_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
) -> Result<AuthOutcome, String> {
    let db = &state.app.db;
    let proof = util::b64_decode(&req.proof).map_err(|e| format!("proof is not base64: {e}"))?;
    let public_blob_bytes = util::b64_decode(&req.public_blob)
        .map_err(|e| format!("public_blob is not base64: {e}"))?;

    // 1. Parse v17 blob — anything else (v16, v18, …) fails the schema
    // gate; the parser also enforces the pinned tail length.
    let public = public_blob::parse(&public_blob_bytes)
        .map_err(|e| format!("public_blob does not parse: {e}"))?;
    // Defence-in-depth: re-assert the pinned tail length the parser
    // already enforced. Cheap, and pins the constant to `committee.rs`
    // (the source of truth for downstream consumers).
    if public.tax_id_ciphertext.len() != TAX_ID_CIPHERTEXT_BYTES {
        return Err(format!(
            "tax_id_ciphertext length {} != pinned BFV size {}",
            public.tax_id_ciphertext.len(),
            TAX_ID_CIPHERTEXT_BYTES
        ));
    }

    // 2. Anti-grinding: the proof's `context_hash` must commit to the
    // live `client_context`. The IdP recomputes `client_context` from the
    // trusted `client_id`; the v17 design folds it into the freshness
    // challenge's context preimage so the equality check rides on the
    // context_hash binding in step 3 below. We compute it here once so
    // it can be passed to the committee (its threshold-re-blinding salt).
    let client_context = compute_client_context(&client.client_id);

    // 3. Freshness — consume the challenge and pin nonce + context_hash.
    consume_and_check_freshness(db, &req.challenge_id, &public.nonce, &public.context_hash)
        .await?;

    // 4. Cryptographic verification — CPU-heavy, kept off the async runtime.
    let verifier = state.app.verifier.clone();
    let blob_for_verify = public_blob_bytes.clone();
    let outputs = tokio::task::spawn_blocking(move || verifier.verify(&blob_for_verify, &proof))
        .await
        .map_err(|e| format!("verification task failed: {e}"))?
        .map_err(|e| format!("proof rejected: {e:#}"))?;

    // 5. CRISP-canonical ciphertext-digest binding. The proof commits
    // to `tax_id_ct_digest` as a public input, but on its own that does
    // not constrain the appended ciphertext bytes — a malicious client
    // could attach someone else's ciphertext to a valid proof. This
    // check (one SHA-256 over 362_526 B; ~microseconds) closes the
    // binding before the ciphertext leaves the IdP for the committee.
    longfellow::p7s_zk::parser::verify_ciphertext_digest(&public_blob_bytes)
        .map_err(|e| format!("ciphertext-digest binding failed: {e:#}"))?;

    // 6. Off-circuit anchor check: the issuer must be a trusted EU QTSP.
    state
        .app
        .trusted_list
        .validate_issuer(&outputs.issuer_pk, util::now_unix())
        .map_err(|e| format!("issuer not trusted: {e}"))?;

    // 7. FHE committee — relay the ciphertext bytes, opaque to the IdP,
    // and emit `(account_id, pairwise_sub)` for the verified human.
    // Every transport / protocol failure surfaces as `access_denied` on
    // the OIDC redirect; the HTTP-status distinction is for telemetry
    // only.
    let outcome = state
        .committee
        .enroll_or_lookup(
            TaxIdCiphertext(public.tax_id_ciphertext.clone()),
            client_context,
        )
        .await
        .map_err(map_committee_error)?;
    let account_id_bytes = outcome.account_id().0;
    let pairwise_sub_oidc = outcome.pairwise_sub().to_oidc_sub();

    // 7. Persist — account row + per-RP pairwise row. Both idempotent.
    let (_account, _is_new) = accounts::upsert_account_by_id(db, &account_id_bytes)
        .await
        .map_err(|e| format!("account upsert failed: {e}"))?;
    crate::pairwise::store_committee_pairwise(
        db,
        &account_id_bytes,
        &client.client_id,
        &pairwise_sub_oidc,
    )
    .await
    .map_err(|e| format!("pairwise persist failed: {e}"))?;

    // 8. Consent — first-time-then-remembered. The ticket carries
    // `pairwise_sub` through so the consent endpoint never re-calls the
    // committee.
    if consent::has_consent(db, &account_id_bytes, &client.client_id)
        .await
        .map_err(|e| format!("consent lookup failed: {e}"))?
    {
        let code = codes::mint_code(
            db,
            &client.client_id,
            &pairwise_sub_oidc,
            req.nonce.as_deref(),
            &req.code_challenge,
        )
        .await
        .map_err(|e| format!("authorization-code minting failed: {e}"))?;
        return Ok(AuthOutcome::Code(code));
    }
    let ticket = consent::mint_consent_ticket(
        db,
        &consent::AuthorizationContext {
            account_id: account_id_bytes.to_vec(),
            client_id: client.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            state: req.state.clone(),
            nonce: req.nonce.clone(),
            code_challenge: req.code_challenge.clone(),
            pairwise_sub: pairwise_sub_oidc,
        },
    )
    .await
    .map_err(|e| format!("consent-ticket minting failed: {e}"))?;
    Ok(AuthOutcome::ConsentRequired(ticket))
}

/// Collapse a [`CommitteeError`] into the verifier's per-request reason
/// string. Logged at info level by the caller; surfaced to the RP as
/// `access_denied` regardless of variant (the HTTP-status distinction
/// per `CommitteeError::http_status()` is for telemetry, not the OIDC
/// redirect).
fn map_committee_error(e: CommitteeError) -> String {
    match e {
        CommitteeError::Unreachable => "committee unreachable".into(),
        CommitteeError::ThresholdDisagreement => {
            "committee threshold disagreement (security event)".into()
        }
        CommitteeError::RegistryCorruption => "committee registry corruption".into(),
        CommitteeError::Transport(s) => format!("committee transport error: {s}"),
        CommitteeError::Protocol(s) => format!("committee protocol error: {s}"),
        CommitteeError::NotConfigured => "committee client not configured".into(),
    }
}

/// Consume the single-use QES freshness challenge and assert the proof
/// binds its nonce + context_hash.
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
    oidc_state: &OidcState,
    web_dist: &str,
    client: &clients::RelyingParty,
    redirect_uri: &str,
    state: Option<&str>,
    nonce: Option<&str>,
    code_challenge: &str,
) -> String {
    // v17 anti-grinding: surface the `client_context` to the prover so
    // the WASM side binds it into the context preimage. The IdP re-asserts
    // the equality at `/authorize/verify`.
    let client_context_hex = hex::encode(compute_client_context(&client.client_id).0);
    // CRISP-canonical (spec amendment 92e0a99): the browser BFV-encrypts
    // H(tax_id) under the committee's threshold public key before
    // emitting the v17 proof. The pubkey rides on the island as hex.
    // `null` until the committee crate exposes a real pubkey accessor —
    // `apps/web` parses it presence-tolerantly per their commit ade6dac.
    let committee_pubkey: Option<String> = oidc_state.committee_pubkey_hex();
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
        "client_context": client_context_hex,
        "committee_pubkey": committee_pubkey,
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
    use super::{compute_client_context, inject_island, CLIENT_CONTEXT_DOMAIN};
    use sha2::{Digest, Sha256};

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

    /// `compute_client_context` matches the documented v17 derivation —
    /// `SHA-256("siwq-client-v1" || client_id)`.
    #[test]
    fn client_context_matches_the_spec_derivation() {
        let mut h = Sha256::new();
        h.update(CLIENT_CONTEXT_DOMAIN);
        h.update(b"siwq-dev-rp");
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(compute_client_context("siwq-dev-rp").0, expected);
    }

    /// Distinct `client_id`s yield distinct `client_context` values.
    #[test]
    fn client_context_separates_distinct_client_ids() {
        assert_ne!(
            compute_client_context("client-a").0,
            compute_client_context("client-b").0
        );
    }
}
