//! Sign in with QES — OIDC Relying Party + bot-core facade.

pub mod config;
pub mod core;
pub mod oidc;
pub mod platform;
pub mod state;
pub mod storage;

// TODO: uncomment in Task 4 (core module implementation)
// pub use crate::core::{BotCore, BotCoreConfig, StartVerifyOutcome, VerifyOutcome, VerifiedClaims};

// TODO: uncomment in Task 2 (platform module implementation)
// pub use crate::platform::{InstallId, Platform};

#[derive(Debug, thiserror::Error)]
pub enum BotCoreError {
    #[error("storage error: {0}")]
    Storage(String),
    // TODO: uncomment in Task 3 (oidc module implementation)
    // #[error("oidc error: {0}")]
    // Oidc(#[from] crate::oidc::OidcError),
    // TODO: uncomment in Task 5 (state module implementation)
    // #[error("state error: {0}")]
    // State(#[from] crate::state::StateError),
    #[error("idp rejected the proof: {kind}")]
    IdpRejected { kind: String },
    #[error("misconfigured install: {reason}")]
    MisconfiguredInstall { reason: String },
}
