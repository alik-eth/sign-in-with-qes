//! ID token validation against the IdP's JWKS.

use super::*;
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub exp: i64,
    pub iat: i64,
    pub nonce: String,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub age_over_18: Option<bool>,
}

pub async fn fetch_jwks(http: &reqwest::Client, jwks_uri: &str) -> Result<JwkSet, OidcError> {
    let resp = http
        .get(jwks_uri)
        .send()
        .await
        .map_err(|e| OidcError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(OidcError::Jwks(format!("HTTP {}", resp.status())));
    }
    resp.json().await.map_err(|e| OidcError::Jwks(e.to_string()))
}

pub fn validate(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now_unix: i64,
) -> Result<IdTokenClaims, OidcError> {
    let header = decode_header(id_token).map_err(|e| OidcError::IdToken(format!("header: {e}")))?;
    let kid = header
        .kid
        .ok_or_else(|| OidcError::IdToken("missing kid".into()))?;
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| OidcError::IdToken(format!("kid {kid} not in jwks")))?;
    let key = DecodingKey::from_jwk(jwk).map_err(|e| OidcError::IdToken(format!("jwk: {e}")))?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[expected_audience]);
    validation.set_issuer(&[expected_issuer]);
    validation.leeway = 0;
    // We do the `exp` check manually below using the caller-provided `now_unix`,
    // so signature + iss + aud are the only checks jsonwebtoken performs.
    validation.validate_exp = false;
    let data = decode::<IdTokenClaims>(id_token, &key, &validation)
        .map_err(|e| OidcError::IdToken(e.to_string()))?;
    if data.claims.nonce != expected_nonce {
        return Err(OidcError::IdToken("nonce mismatch".into()));
    }
    const IAT_SKEW_SECS: i64 = 60;
    if data.claims.iat > now_unix + IAT_SKEW_SECS {
        return Err(OidcError::IdToken("iat in the future".into()));
    }
    if now_unix >= data.claims.exp {
        return Err(OidcError::IdToken("token expired".into()));
    }
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};

    // ES256 fixture key — generated once, baked in.
    // regenerate with: openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt
    const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQ36pc7oSCFF6hCdu\n/adlJkaZNglB8i9RyJQrglQrx/ehRANCAASEaR0FYZIWrwa7ufcd4RZkA/tV1NBx\nx4VN7sDWhCHFhSG2YchOBBNqheH9/YJtWV+0+TdyF8jef9TgiLDtRLPl\n-----END PRIVATE KEY-----";
    const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"hGkdBWGSFq8Gu7n3HeEWZAP7VdTQcceFTe7A1oQhxYU","y":"IbZhyE4EE2qF4f39gm1ZX7T5N3IXyN5_1OCIsO1Es-U","kid":"k1","alg":"ES256","use":"sig"}]}"#;

    fn fixture_jwks() -> JwkSet {
        serde_json::from_str(JWKS_JSON).unwrap()
    }

    fn mint(claims: &IdTokenClaims) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("k1".into());
        encode(
            &header,
            claims,
            &EncodingKey::from_ec_pem(PRIV_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn fresh_claims() -> IdTokenClaims {
        IdTokenClaims {
            iss: "https://idp.example".into(),
            aud: "client-1".into(),
            sub: "sub-1".into(),
            exp: 9_999_999_999,
            iat: 1_700_000_000,
            nonce: "n-1".into(),
            acr: Some("eidas-qes".into()),
            age_over_18: None,
        }
    }

    #[test]
    fn validate_accepts_a_well_formed_token() {
        let tok = mint(&fresh_claims());
        let claims = validate(
            &tok,
            &fixture_jwks(),
            "https://idp.example",
            "client-1",
            "n-1",
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(claims.sub, "sub-1");
        assert_eq!(claims.acr.as_deref(), Some("eidas-qes"));
    }

    #[test]
    fn validate_rejects_wrong_issuer() {
        let tok = mint(&fresh_claims());
        let err = validate(
            &tok,
            &fixture_jwks(),
            "https://other.example",
            "client-1",
            "n-1",
            1_700_000_001,
        )
        .unwrap_err();
        assert!(matches!(err, OidcError::IdToken(_)));
    }

    #[test]
    fn validate_rejects_wrong_audience() {
        let tok = mint(&fresh_claims());
        assert!(validate(
            &tok,
            &fixture_jwks(),
            "https://idp.example",
            "other-client",
            "n-1",
            1_700_000_001
        )
        .is_err());
    }

    #[test]
    fn validate_rejects_wrong_nonce() {
        let tok = mint(&fresh_claims());
        assert!(validate(
            &tok,
            &fixture_jwks(),
            "https://idp.example",
            "client-1",
            "other-nonce",
            1_700_000_001
        )
        .is_err());
    }

    #[test]
    fn validate_rejects_iat_in_the_future() {
        let mut c = fresh_claims();
        c.iat = 1_700_010_000;
        let tok = mint(&c);
        let err = validate(
            &tok,
            &fixture_jwks(),
            "https://idp.example",
            "client-1",
            "n-1",
            1_700_000_001,
        )
        .unwrap_err();
        assert!(matches!(err, OidcError::IdToken(_)));
    }

    #[test]
    fn validate_rejects_expired_token() {
        let mut c = fresh_claims();
        c.exp = 1_000_000_000;
        let tok = mint(&c);
        assert!(validate(
            &tok,
            &fixture_jwks(),
            "https://idp.example",
            "client-1",
            "n-1",
            1_700_000_001
        )
        .is_err());
    }

    #[test]
    fn validate_rejects_token_signed_with_unknown_kid() {
        // Tamper with header.kid by re-encoding the JWT.
        let tok = mint(&fresh_claims());
        let parts: Vec<&str> = tok.split('.').collect();
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0])
            .unwrap();
        let mut h: serde_json::Value = serde_json::from_slice(&header).unwrap();
        h["kid"] = "unknown".into();
        let new_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&h).unwrap());
        let bad = format!("{}.{}.{}", new_header, parts[1], parts[2]);
        assert!(validate(
            &bad,
            &fixture_jwks(),
            "https://idp.example",
            "client-1",
            "n-1",
            1_700_000_001
        )
        .is_err());
    }

    #[test]
    fn validate_carries_age_over_18_through_when_present() {
        let mut c = fresh_claims();
        c.age_over_18 = Some(true);
        let tok = mint(&c);
        let claims = validate(
            &tok,
            &fixture_jwks(),
            "https://idp.example",
            "client-1",
            "n-1",
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(claims.age_over_18, Some(true));
    }
}
