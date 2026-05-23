//! HTTP routing and request handlers for the non-OIDC surface.
//!
//! ## Routes
//!
//! - `POST /auth/challenge` → `{ challenge_id, nonce, context, expires_at }`
//!   — the QES freshness challenge the `/authorize` login page binds into a
//!   proof.
//! - `GET  /healthz` → liveness.
//!
//! The OpenID Connect surface — `/authorize`, `/token`, `/userinfo`,
//! discovery, JWKS — lives in [`crate::oidc`] and is merged into the full
//! application router by [`crate::build_app`].

use axum::extract::State;
use axum::http::{header, HeaderValue, Method};
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::cors::CorsLayer;

use crate::error::ApiResult;
use crate::state::AppState;
use crate::{challenges, clients, util};

/// Build the non-OIDC application router (`/healthz`, `/auth/challenge`).
///
/// In `SIWQ_DEV` mode it additionally mounts `GET /dev-rp/callback` — the
/// redirect target of the auto-seeded dev relying party (see
/// [`crate::clients::seed_dev_relying_party`]). That route exists **only**
/// under dev mode, so it is never reachable in production.
pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(
            HeaderValue::from_str(&state.config.web_origin)
                .unwrap_or_else(|_| HeaderValue::from_static("http://localhost:5173")),
        )
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        .allow_credentials(true);

    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/auth/challenge", post(post_challenge));
    if state.config.dev_mode {
        router = router.route("/dev-rp/callback", get(dev_rp_callback));
    }
    router.layer(cors).with_state(state)
}

// ---------------------------------------------------------------------------
// GET /healthz
// ---------------------------------------------------------------------------

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "siwq-api" }))
}

// ---------------------------------------------------------------------------
// GET /dev-rp/callback  (SIWQ_DEV only)
// ---------------------------------------------------------------------------

/// The `SIWQ_DEV` dev relying party's `redirect_uri` landing page.
///
/// Mounted only in dev mode. The OIDC `/authorize` flow ends by navigating
/// the browser to `redirect_uri?code=…`; for the auto-seeded dev RP that
/// `redirect_uri` is this route. It is not a real relying party — it just
/// answers `200` with a tiny page so the browser navigation completes
/// cleanly and a browser e2e harness can assert on the final URL (and, if
/// it likes, the body) rather than landing on a 404.
async fn dev_rp_callback() -> Html<&'static str> {
    Html(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
         <title>SIWQ Dev RP</title>\
         <body><h1>SIWQ Dev RP — callback received</h1>\
         <p>This is the SIWQ_DEV test relying party. \
         The authorization code is in the query string.</p></body></html>",
    )
}

// ---------------------------------------------------------------------------
// POST /auth/challenge
// ---------------------------------------------------------------------------

/// `POST /auth/challenge` request body. Every field optional.
///
/// `client_id` is the 3b Proof-of-Adulthood routing hint — when set and
/// the client is an adulthood client, the server pins
/// `reference_date = util::reference_date_today_utc()` on the challenge row
/// and echoes it in the response so the browser can bind it into the proof.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ChallengeRequest {
    /// The relying party's `client_id` (3b — needed only for adulthood
    /// `reference_date` pinning; the rest of the flow is RP-agnostic).
    client_id: Option<String>,
}

#[derive(Serialize)]
struct ChallengeResponse {
    /// Opaque id the client echoes back when submitting a proof.
    challenge_id: String,
    /// 32-byte freshness nonce, base64. The browser binds this verbatim.
    nonce: String,
    /// Context string the browser binds (preimage of the circuit's
    /// `context_hash`).
    context: String,
    /// Expiry, Unix seconds.
    expires_at: i64,
    /// 3b — the IdP-pinned `reference_date` (`YYYYMMDD u32`) for an
    /// adulthood client; omitted when the calling client is non-adulthood.
    /// The browser binds it as a public input to the v18 / v19 proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_date: Option<u32>,
}

async fn post_challenge(
    State(st): State<AppState>,
    body: Option<Json<ChallengeRequest>>,
) -> ApiResult<Json<ChallengeResponse>> {
    let req = body.map(|Json(r)| r).unwrap_or_default();

    // Pin a Proof-of-Adulthood `reference_date` when the caller named an
    // adulthood relying party. A missing / non-adulthood / unknown client
    // resolves to `None` — the challenge stays a plain freshness challenge.
    let reference_date = match &req.client_id {
        Some(id) if !id.is_empty() => match clients::get_client(&st.db, id).await? {
            Some(client) if client.requires_adulthood() => {
                Some(util::reference_date_today_utc())
            }
            _ => None,
        },
        _ => None,
    };

    let c = match (
        st.config.dev_mode,
        &st.config.dev_nonce,
        &st.config.dev_context,
    ) {
        // SIWQ_DEV: every challenge carries the fixed fixture nonce + context
        // (with a fresh, single-use challenge_id each call) so a pre-signed
        // test `.p7s` clears the freshness check. The server refuses a
        // non-loopback bind while dev mode is on (guarded at startup).
        (true, Some(nonce), Some(context)) => {
            let id = format!("chal_{}", util::random_hex(16));
            let context_hash = util::sha256(context.as_bytes());
            challenges::insert_challenge(
                &st.db,
                &id,
                nonce,
                context,
                &context_hash,
                st.config.challenge_ttl_secs,
                reference_date,
            )
            .await?
        }
        _ => {
            challenges::create_challenge(&st.db, st.config.challenge_ttl_secs, reference_date)
                .await?
        }
    };
    tracing::info!(
        "POST /auth/challenge issued challenge_id={} (dev_mode={}, reference_date={:?})",
        c.id,
        st.config.dev_mode,
        c.reference_date,
    );
    Ok(Json(ChallengeResponse {
        challenge_id: c.id,
        nonce: util::b64_encode(&c.nonce),
        context: c.context,
        expires_at: c.expires_at,
        reference_date: c.reference_date,
    }))
}
