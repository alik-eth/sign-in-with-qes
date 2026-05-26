use super::*;

pub async fn fetch(http: &reqwest::Client, base: &url::Url) -> Result<DiscoveryDoc, OidcError> {
    let url = base
        .join(".well-known/openid-configuration")
        .map_err(|e| OidcError::Discovery(e.to_string()))?;
    let resp = http
        .get(url)
        .send()
        .await
        .map_err(|e| OidcError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(OidcError::Discovery(format!("HTTP {}", resp.status())));
    }
    resp.json()
        .await
        .map_err(|e| OidcError::Discovery(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fetch_parses_discovery_doc() {
        let app = axum::Router::new().route(
            "/.well-known/openid-configuration",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "issuer": "https://idp.example",
                    "authorization_endpoint": "https://idp.example/authorize",
                    "token_endpoint": "https://idp.example/token",
                    "jwks_uri": "https://idp.example/jwks",
                    "id_token_signing_alg_values_supported": ["ES256"]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}/").parse().unwrap();
        let client = reqwest::Client::new();
        let d = fetch(&client, &base).await.unwrap();
        assert_eq!(d.issuer, "https://idp.example");
        assert_eq!(d.token_endpoint, "https://idp.example/token");
    }
}
