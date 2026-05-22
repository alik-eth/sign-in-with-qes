//! OIDC discovery: `/.well-known/openid-configuration` and the JWK Set.
//!
//! These two unauthenticated documents let a relying party bootstrap against
//! the IdP with nothing but the issuer URL — the discovery document names
//! every endpoint and capability, and the JWKS publishes the ID-token
//! signing key.

use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

use super::OidcState;

/// Build the OpenID Provider metadata document for `issuer`.
///
/// A trailing `/` on the issuer is trimmed so derived endpoint URLs never
/// double up a slash.
pub fn discovery_document(issuer: &str) -> Value {
    let issuer = issuer.trim_end_matches('/');
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid"],
        "code_challenge_methods_supported": ["S256"],
        "acr_values_supported": ["eidas-qes", "eidas-qes-personhood"],
    })
}

/// `GET /.well-known/openid-configuration` — OpenID Provider metadata.
pub async fn openid_configuration(State(state): State<OidcState>) -> Json<Value> {
    Json(discovery_document(&state.app.config.oidc_issuer))
}

/// `GET /.well-known/jwks.json` — the ID-token signing JWK Set.
pub async fn jwks(State(state): State<OidcState>) -> Json<Value> {
    Json(state.keys.jwks())
}

#[cfg(test)]
mod tests {
    use super::discovery_document;

    /// The discovery document names the full OIDC surface and trims a
    /// trailing slash from the issuer when deriving endpoint URLs.
    #[test]
    fn discovery_document_advertises_the_oidc_surface() {
        let doc = discovery_document("https://idp.example/");

        assert_eq!(doc["issuer"], "https://idp.example");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://idp.example/authorize"
        );
        assert_eq!(doc["token_endpoint"], "https://idp.example/token");
        assert_eq!(doc["userinfo_endpoint"], "https://idp.example/userinfo");
        assert_eq!(doc["jwks_uri"], "https://idp.example/.well-known/jwks.json");

        assert_eq!(doc["response_types_supported"][0], "code");
        assert_eq!(doc["grant_types_supported"][0], "authorization_code");
        assert_eq!(doc["subject_types_supported"][0], "pairwise");
        assert_eq!(doc["id_token_signing_alg_values_supported"][0], "ES256");
        assert_eq!(doc["scopes_supported"][0], "openid");
        assert_eq!(doc["code_challenge_methods_supported"][0], "S256");

        // Both authentication context classes are advertised — regular
        // (`eidas-qes`) and 3a privacy mode (`eidas-qes-personhood`).
        let acrs = doc["acr_values_supported"]
            .as_array()
            .expect("an acr_values_supported array");
        assert!(acrs.iter().any(|a| a == "eidas-qes"));
        assert!(acrs.iter().any(|a| a == "eidas-qes-personhood"));
    }
}
