//! Sign in with QES — OIDC Relying Party + bot-core facade.

pub mod config;
pub mod core;
pub mod oidc;
pub mod platform;
pub mod state;
pub mod storage;

pub use crate::core::{BotCore, BotCoreConfig, StartVerifyOutcome, VerifiedClaims, VerifyOutcome};
pub use crate::platform::{InstallId, Platform};

#[derive(Debug, thiserror::Error)]
pub enum BotCoreError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("oidc error: {0}")]
    Oidc(#[from] crate::oidc::OidcError),
    #[error("state error: {0}")]
    State(#[from] crate::state::StateError),
    #[error("idp rejected the proof: {kind}")]
    IdpRejected { kind: String },
    #[error("misconfigured install: {reason}")]
    MisconfiguredInstall { reason: String },
}
