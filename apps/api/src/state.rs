//! Shared application state, threaded through every handler.

use std::sync::Arc;

use sqlx::SqlitePool;

use crate::config::Config;
use crate::trust::TrustedList;
use crate::verifier::ProofVerifier;

/// Cloneable handle to all process-wide resources.
#[derive(Clone)]
pub struct AppState {
    /// Process-wide Longfellow verifier (circuit decoded once at startup).
    pub verifier: Arc<ProofVerifier>,
    /// EU QTSP trusted list — validates the v14 `issuer_pk` off-circuit.
    pub trusted_list: Arc<TrustedList>,
    /// SQLite connection pool backing the enrollment registry.
    pub db: SqlitePool,
    /// Server configuration.
    pub config: Arc<Config>,
}
