//! Sign in with QES — OpenID Connect provider.
//!
//! A native Rust service that turns a Qualified Electronic Signature into an
//! OIDC login:
//!   1. issues authentication challenges (freshness `nonce` + `context`
//!      the browser binds into the QES-signed payload),
//!   2. verifies the client-side Longfellow ZK proof in-process via the
//!      verifier-only `longfellow` crate,
//!   3. forwards the proof's `tax_id_commitment` to the FHE ciphernode
//!      committee, which emits a committee-bound `account_id` plus a
//!      per-RP threshold-re-blinded `pairwise_sub` — the IdP never holds
//!      tax-ID-derived material at rest,
//!   4. issues ES256 ID tokens via the OAuth 2.0 authorization-code flow.
//!
//! The server never receives the raw QES — only the proof and its public
//! outputs (`nonce`, `tax_id_commitment`, `issuer_pk`, ...).

pub mod accounts;
pub mod challenges;
pub mod clients;
pub mod committee;
pub mod config;
pub mod dashboard;
pub mod db;
pub mod email;
pub mod error;
pub mod handlers;
pub mod oidc;
pub mod operators;
pub mod pairwise;
pub mod public_blob;
pub mod state;
pub mod trust;
pub mod util;
pub mod verifier;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{anyhow, Context};
use tower_http::services::{ServeDir, ServeFile};

pub use handlers::build_router;
pub use state::AppState;

/// Build application state, bind the listener, and serve until shutdown.
pub async fn run() -> anyhow::Result<()> {
    util::init_tracing();

    let config = Arc::new(config::Config::from_env());

    if config.dev_mode {
        tracing::warn!("==================== SIWQ_DEV ENABLED ====================");
        tracing::warn!("  /auth/challenge issues a FIXED fixture nonce — anti-");
        tracing::warn!("  replay freshness is DISABLED. For local testing only.");
        tracing::warn!("==========================================================");
        if !is_loopback_bind(&config.bind_addr) {
            anyhow::bail!(
                "SIWQ_DEV refuses a non-loopback bind ({}) — dev mode is localhost-only",
                config.bind_addr
            );
        }
        // The fixed fixture-challenge path needs BOTH the nonce and the
        // context preimage — with either unset the handler falls back to
        // random challenges and a pre-signed `.p7s` can never clear the
        // freshness check.
        if config.dev_nonce.is_none() || config.dev_context.is_none() {
            tracing::warn!(
                "SIWQ_DEV is on but SIWQ_DEV_NONCE / SIWQ_DEV_CONTEXT is unset \
                 — challenges stay random"
            );
        }
    }

    tracing::info!("siwq-api: loading p7s circuit and building verifier");
    let verifier = verifier::ProofVerifier::from_embedded_circuit()?;
    tracing::info!("siwq-api: verifier ready");

    let trusted_list = trust::TrustedList::embedded_default()?;
    tracing::info!(
        "siwq-api: trusted list ready ({} EU QTSP certificate(s))",
        trusted_list.len()
    );

    let db = db::connect(&config.database_url).await?;
    tracing::info!("siwq-api: database ready ({})", config.database_url);

    // SIWQ_DEV: auto-seed the deterministic dev relying party so a browser
    // e2e harness can drive `/authorize` with no admin endpoint and no DB
    // poking. Strictly dev-mode only (the server already refuses a
    // non-loopback bind while dev mode is on); idempotent across restarts.
    if config.dev_mode {
        clients::seed_dev_relying_party(&db).await?;
        tracing::warn!(
            "SIWQ_DEV: seeded dev relying party '{}' (redirect_uri {})",
            clients::DEV_RP_CLIENT_ID,
            clients::DEV_RP_REDIRECT_URI,
        );
    }

    // The OIDC provider cannot run without an ES256 signing key — v2 no
    // longer needs an account-keying pepper (the FHE committee emits
    // `account_id` outside the IdP entirely).
    let signing_key_path = config.oidc_signing_key.as_deref().ok_or_else(|| {
        anyhow!("SIWQ_OIDC_SIGNING_KEY must be set — it signs the OIDC ID tokens")
    })?;
    let oidc_keys = oidc::jwt::OidcKeys::from_pem_file(signing_key_path, &config.oidc_issuer)
        .context("loading the OIDC signing key")?;
    tracing::info!("siwq-api: OIDC signing key ready (kid {})", oidc_keys.kid());

    // FHE ciphernode committee client. The `SIWQ_COMMITTEE_MOCK` env
    // var (consulted at boot only) selects an in-process stand-in:
    //   - `mock`     ⇒ deterministic [`MockCommitteeClient`] (the
    //                  dev-mode default; also drives the v2 e2e suite).
    //   - `timeout`  ⇒ always-fails [`TimeoutCommitteeClient`] — backs
    //                  `apps/web/e2e/v2-committee-down.spec.ts` per
    //                  `web` Task 7 / matrix row 1.10.
    // Otherwise dev mode wires the mock; production wires the
    // `RemoteCommitteeClient` stub against `SIWQ_COMMITTEE_ENDPOINT`
    // (returns `NotConfigured` until `fhe-ops` ships the real client).
    // The startup ping is non-fatal: the IdP boots even with a dead
    // committee, but `/authorize/verify` fails until it comes up.
    let committee: Arc<dyn committee::CommitteeClient> =
        match std::env::var("SIWQ_COMMITTEE_MOCK").ok().as_deref() {
            Some("mock") => Arc::new(committee::MockCommitteeClient::new()),
            Some("timeout") => Arc::new(committee::TimeoutCommitteeClient),
            Some(other) => {
                anyhow::bail!(
                    "SIWQ_COMMITTEE_MOCK={other:?} is not a recognised mock mode \
                     (expected `mock` or `timeout`)"
                );
            }
            None if config.dev_mode => Arc::new(committee::MockCommitteeClient::new()),
            None => {
                let endpoint = config
                    .committee_endpoint
                    .clone()
                    .unwrap_or_else(|| "http://localhost:9090".to_string());
                Arc::new(committee::RemoteCommitteeClient::new(endpoint))
            }
        };
    if let Err(e) = committee.ping().await {
        tracing::warn!(
            "siwq-api: committee ping failed at startup ({e}) — /authorize/verify will reject \
             logins until the committee is reachable"
        );
    } else {
        tracing::info!("siwq-api: committee reachable");
    }

    let bind_addr = config.bind_addr.clone();
    let state = AppState {
        verifier: Arc::new(verifier),
        trusted_list: Arc::new(trusted_list),
        db,
        config: Arc::clone(&config),
    };
    let oidc_state = oidc::OidcState {
        app: state,
        keys: Arc::new(oidc_keys),
        committee,
        // CRISP-canonical pubkey accessor not yet wired (awaiting
        // fhe-ops Task 5). `apps/web` parses `null` presence-tolerantly;
        // the dashboard committee-status panel renders the fingerprint
        // as absent.
        committee_pubkey_hex: None,
    };

    let app = build_app(oidc_state);
    serve(&bind_addr, app).await
}

/// Assemble the full application router: the non-OIDC routes
/// ([`build_router`]), the OpenID Connect surface ([`oidc::router`]) —
/// discovery, JWKS, `/authorize`, `/token`, `/userinfo` — the 2b RP operator
/// dashboard API ([`dashboard::dashboard_router`]), and the built
/// `apps/dashboard` bundle served as static files at `/dashboard`.
pub fn build_app(oidc_state: oidc::OidcState) -> axum::Router {
    let app_state = oidc_state.app.clone();
    let dashboard_state = dashboard::DashboardState {
        db: app_state.db.clone(),
        config: Arc::clone(&app_state.config),
        // 2b ships only the dev-mode logger; an SMTP sender is additive.
        email: Arc::new(email::DevLogSender::new()),
        // Re-share the same committee client + pubkey the OIDC stack
        // uses, so the admin committee-status panel reflects what
        // `/authorize/verify` is actually calling.
        committee: Arc::clone(&oidc_state.committee),
        committee_pubkey_hex: oidc_state.committee_pubkey_hex.clone(),
    };

    // Serve the built apps/dashboard bundle, mirroring how apps/web is served
    // at `/authorize`: the SPA shell (`index.html`) at the exact path
    // `/dashboard`, its hashed assets under `/dashboard/assets`. The dashboard
    // API routes live on distinct sub-paths (`/dashboard/auth/*`,
    // `/dashboard/api/*`), so these static mounts never collide with them.
    let dashboard_dist = app_state.config.dashboard_dist.clone();
    let dashboard_shell = ServeFile::new(format!("{dashboard_dist}/index.html"));
    let dashboard_assets = ServeDir::new(format!("{dashboard_dist}/assets"));

    build_router(app_state)
        .merge(oidc::router(oidc_state))
        .merge(dashboard::dashboard_router(dashboard_state))
        .route_service("/dashboard", dashboard_shell)
        .nest_service("/dashboard/assets", dashboard_assets)
}

/// Resolve a configured `host:port` into the socket address(es) to bind.
///
/// A loopback bind expands to **both** IPv4 and IPv6 loopback. A browser's
/// `http://localhost` resolves to `::1` on many systems, while a bare
/// `127.0.0.1` bind is IPv4-only — without this the frontend's fetches
/// silently fail at the transport layer and the app falls back to its
/// offline path. A non-loopback bind stays a single explicit address.
fn bind_targets(bind_addr: &str) -> anyhow::Result<Vec<SocketAddr>> {
    let port = bind_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("SIWQ_BIND '{bind_addr}' has no valid port"))?;
    if is_loopback_bind(bind_addr) {
        Ok(vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ])
    } else {
        Ok(vec![bind_addr.parse::<SocketAddr>().map_err(|e| {
            anyhow!("SIWQ_BIND '{bind_addr}' is not a socket address: {e}")
        })?])
    }
}

/// Bind the listener(s) for `bind_addr` and serve `app` until shutdown.
///
/// Every resolved address is served concurrently. A per-address bind
/// failure (e.g. IPv6 disabled on the host) is logged and skipped; only an
/// empty result — nothing could be bound — is fatal.
async fn serve(bind_addr: &str, app: axum::Router) -> anyhow::Result<()> {
    let mut listeners = Vec::new();
    for addr in bind_targets(bind_addr)? {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!("siwq-api: listening on http://{addr}");
                listeners.push(listener);
            }
            Err(e) => tracing::warn!("siwq-api: could not bind {addr} ({e}) — skipping"),
        }
    }
    if listeners.is_empty() {
        anyhow::bail!("siwq-api: no address from '{bind_addr}' could be bound");
    }

    let mut handles = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let app = app.clone();
        handles.push(tokio::spawn(
            async move { axum::serve(listener, app).await },
        ));
    }
    for handle in handles {
        handle.await.context("serve task panicked")??;
    }
    Ok(())
}

/// Whether a `host:port` bind address is loopback-only.
///
/// Used to keep [`config::Config::dev_mode`] from ever being reachable off
/// the local machine.
fn is_loopback_bind(addr: &str) -> bool {
    if let Ok(socket) = addr.parse::<std::net::SocketAddr>() {
        return socket.ip().is_loopback();
    }
    // Hostname form (not an IP literal) — accept only explicit localhost.
    matches!(addr.rsplit_once(':'), Some((host, _)) if host.eq_ignore_ascii_case("localhost"))
}

#[cfg(test)]
mod tests {
    use super::{bind_targets, is_loopback_bind};

    #[test]
    fn loopback_binds_are_accepted() {
        assert!(is_loopback_bind("127.0.0.1:8787"));
        assert!(is_loopback_bind("[::1]:8787"));
        assert!(is_loopback_bind("localhost:8787"));
        assert!(is_loopback_bind("LOCALHOST:8787"));
    }

    #[test]
    fn non_loopback_binds_are_rejected() {
        assert!(!is_loopback_bind("0.0.0.0:8787"));
        assert!(!is_loopback_bind("192.168.1.10:8787"));
        assert!(!is_loopback_bind("example.com:8787"));
    }

    #[test]
    fn loopback_expands_to_dual_stack() {
        // A loopback bind must answer on BOTH IPv4 and IPv6 loopback so a
        // browser's `localhost` reaches it whichever family it resolves to.
        for addr in ["127.0.0.1:8787", "[::1]:8787", "localhost:8787"] {
            let targets = bind_targets(addr).unwrap();
            assert_eq!(targets.len(), 2, "{addr} should expand to two targets");
            assert!(targets.iter().any(|a| a.is_ipv4()));
            assert!(targets.iter().any(|a| a.is_ipv6()));
            assert!(targets
                .iter()
                .all(|a| a.port() == 8787 && a.ip().is_loopback()));
        }
    }

    #[test]
    fn non_loopback_binds_to_a_single_address() {
        let targets = bind_targets("0.0.0.0:8080").unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].port(), 8080);
    }

    #[test]
    fn bind_target_without_port_is_an_error() {
        assert!(bind_targets("127.0.0.1").is_err());
    }
}
