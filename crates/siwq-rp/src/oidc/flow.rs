use super::*;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub fn new_pkce() -> PkcePair {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    PkcePair { verifier, challenge }
}

pub fn auth_url(d: &DiscoveryDoc, req: &AuthUrlRequest<'_>) -> Result<String, OidcError> {
    let mut url = url::Url::parse(&d.authorization_endpoint)
        .map_err(|e| OidcError::Discovery(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", req.client_id)
        .append_pair("redirect_uri", req.redirect_uri)
        .append_pair("scope", "openid")
        .append_pair("state", req.state)
        .append_pair("nonce", req.nonce)
        .append_pair("code_challenge", req.code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

pub async fn exchange_code(
    http: &reqwest::Client,
    d: &DiscoveryDoc,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse, OidcError> {
    #[derive(serde::Deserialize)]
    struct Raw {
        id_token: String,
        access_token: Option<String>,
        expires_in: Option<i64>,
    }
    let resp = http
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .map_err(|e| OidcError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(OidcError::TokenEndpoint(body));
    }
    let raw: Raw = resp
        .json()
        .await
        .map_err(|e| OidcError::TokenEndpoint(e.to_string()))?;
    Ok(TokenResponse {
        id_token: raw.id_token,
        access_token: raw.access_token,
        expires_in: raw.expires_in,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovery() -> DiscoveryDoc {
        DiscoveryDoc {
            issuer: "https://idp.example".into(),
            authorization_endpoint: "https://idp.example/authorize".into(),
            token_endpoint: "https://idp.example/token".into(),
            jwks_uri: "https://idp.example/jwks".into(),
            id_token_signing_alg_values_supported: vec!["ES256".into()],
        }
    }

    #[test]
    fn pkce_pair_is_well_formed() {
        let p = new_pkce();
        assert!(p.verifier.len() >= 43);
        let h = Sha256::digest(p.verifier.as_bytes());
        let want = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h);
        assert_eq!(p.challenge, want);
    }

    #[test]
    fn auth_url_carries_all_required_params() {
        let url = auth_url(
            &discovery(),
            &AuthUrlRequest {
                client_id: "c-1",
                redirect_uri: "https://bots.example/cb",
                state: "s-1",
                nonce: "n-1",
                code_challenge: "cc-1",
            },
        )
        .unwrap();
        assert!(url.starts_with("https://idp.example/authorize?"));
        for k in [
            "response_type=code",
            "client_id=c-1",
            "redirect_uri=https%3A%2F%2Fbots.example%2Fcb",
            "scope=openid",
            "state=s-1",
            "nonce=n-1",
            "code_challenge=cc-1",
            "code_challenge_method=S256",
        ] {
            assert!(url.contains(k), "missing {k} in {url}");
        }
    }

    #[tokio::test]
    async fn exchange_code_posts_form_and_parses_id_token() {
        use axum::{extract::Form, routing::post, Router};
        #[derive(serde::Deserialize)]
        struct TokenForm {
            grant_type: String,
            code: String,
            redirect_uri: String,
            client_id: String,
            client_secret: String,
            code_verifier: String,
        }
        let app = Router::new().route(
            "/token",
            post(|Form(f): Form<TokenForm>| async move {
                assert_eq!(f.grant_type, "authorization_code");
                assert_eq!(f.code, "the-code");
                assert_eq!(f.client_id, "c-1");
                assert_eq!(f.client_secret, "secret");
                assert_eq!(f.redirect_uri, "https://bots.example/cb");
                assert_eq!(f.code_verifier, "v-1");
                axum::Json(serde_json::json!({
                    "id_token": "header.payload.sig",
                    "access_token": "at",
                    "expires_in": 600
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let d = DiscoveryDoc {
            token_endpoint: format!("http://{addr}/token"),
            ..discovery()
        };
        let resp = exchange_code(
            &reqwest::Client::new(),
            &d,
            "c-1",
            "secret",
            "https://bots.example/cb",
            "the-code",
            "v-1",
        )
        .await
        .unwrap();
        assert_eq!(resp.id_token, "header.payload.sig");
        assert_eq!(resp.access_token.as_deref(), Some("at"));
        assert_eq!(resp.expires_in, Some(600));
    }
}
