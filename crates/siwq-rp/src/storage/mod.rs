//! Persistence abstraction for the bot core.

pub mod sqlite;

use crate::config::OidcClientSecret;
use crate::platform::{InstallId, Platform};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSpec {
    pub platform: Platform,
    pub server_group_id: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: OidcClientSecret,
    pub redirect_uri: String,
    pub action_config_json: String,
    pub created_by_email: String,
}

#[derive(Debug, Clone)]
pub struct Install {
    pub install_id: InstallId,
    pub platform: Platform,
    pub server_group_id: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: OidcClientSecret,
    pub redirect_uri: String,
    pub action_config_json: String,
    pub created_by_email: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct PendingVerification {
    pub state_token: String,
    pub install_id: InstallId,
    pub chat_user_id: String,
    pub pkce_verifier: String,
    pub oidc_nonce: String,
    pub expires_at: i64,
    pub consumed: bool,
}

#[derive(Debug, Clone)]
pub struct Verification {
    pub install_id: InstallId,
    pub chat_user_id: String,
    pub oidc_sub: String,
    pub acr: String,
    pub age_over_18: Option<bool>,
    pub verified_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("backend error: {0}")]
    Backend(String),
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn upsert_install(&self, spec: InstallSpec) -> Result<InstallId, StorageError>;
    async fn get_install_by_id(&self, id: InstallId) -> Result<Option<Install>, StorageError>;
    async fn get_install(
        &self,
        platform: Platform,
        server_group_id: &str,
    ) -> Result<Option<Install>, StorageError>;

    async fn insert_pending(&self, p: PendingVerification) -> Result<(), StorageError>;
    async fn consume_pending(
        &self,
        state_token: &str,
    ) -> Result<Option<PendingVerification>, StorageError>;

    async fn upsert_verification(&self, v: Verification) -> Result<(), StorageError>;
    async fn get_verification(
        &self,
        install_id: InstallId,
        chat_user_id: &str,
    ) -> Result<Option<Verification>, StorageError>;
    async fn delete_verification(
        &self,
        install_id: InstallId,
        chat_user_id: &str,
    ) -> Result<(), StorageError>;
}
