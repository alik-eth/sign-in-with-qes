//! OIDC RP client against our IdP.

pub mod discovery;
pub mod flow;
pub mod id_token;

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("http error: {0}")]
    Http(String),
    #[error("discovery parse error: {0}")]
    Discovery(String),
    #[error("token endpoint rejected: {0}")]
    TokenEndpoint(String),
    #[error("id token invalid: {0}")]
    IdToken(String),
    #[error("jwks fetch error: {0}")]
    Jwks(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthUrlRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub code_challenge: &'a str,
}

#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

#[derive(Debug, Clone)]
pub struct TokenResponse {
    pub id_token: String,
    pub access_token: Option<String>,
    pub expires_in: Option<i64>,
}

pub struct OidcRpClient {
    http: reqwest::Client,
    pub discovery: DiscoveryDoc,
    jwks_cache: tokio::sync::RwLock<Option<jsonwebtoken::jwk::JwkSet>>,
}

impl OidcRpClient {
    pub async fn from_base_url(base: &url::Url) -> Result<Self, OidcError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| OidcError::Http(e.to_string()))?;
        let discovery = discovery::fetch(&client, base).await?;
        Ok(Self {
            http: client,
            discovery,
            jwks_cache: Default::default(),
        })
    }

    pub fn new_pkce(&self) -> PkcePair {
        flow::new_pkce()
    }

    pub fn auth_url(&self, req: &AuthUrlRequest<'_>) -> Result<String, OidcError> {
        flow::auth_url(&self.discovery, req)
    }

    pub async fn exchange_code(
        &self,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, OidcError> {
        flow::exchange_code(
            &self.http,
            &self.discovery,
            client_id,
            client_secret,
            redirect_uri,
            code,
            code_verifier,
        )
        .await
    }

    /// Return the IdP's JWKS, fetching once and caching for the client's
    /// lifetime. `JwkSet` is small, so we clone on read.
    pub async fn jwks(&self) -> Result<jsonwebtoken::jwk::JwkSet, OidcError> {
        // Read-lock fast path.
        if let Some(jwks) = self.jwks_cache.read().await.as_ref() {
            return Ok(jwks.clone());
        }
        // Write-lock slow path: re-check under exclusive lock, then fetch.
        let mut guard = self.jwks_cache.write().await;
        if let Some(jwks) = guard.as_ref() {
            return Ok(jwks.clone());
        }
        let fetched = id_token::fetch_jwks(&self.http, &self.discovery.jwks_uri).await?;
        *guard = Some(fetched.clone());
        Ok(fetched)
    }
}
