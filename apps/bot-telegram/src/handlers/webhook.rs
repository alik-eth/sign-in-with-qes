//! POST /telegram/webhook/{secret}

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::Value;
use std::sync::Arc;
use teloxide::types::Update;

#[derive(Clone)]
pub struct WebhookState {
    pub expected_secret: Arc<str>,
    pub expected_header_secret: Arc<str>,
    pub tx: tokio::sync::mpsc::Sender<Update>,
}

pub async fn webhook(
    State(s): State<WebhookState>,
    Path(url_secret): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if url_secret.as_str() != s.expected_secret.as_ref() {
        return (StatusCode::FORBIDDEN, "forbidden");
    }
    let hdr = headers
        .get("x-telegram-bot-api-secret-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if hdr != s.expected_header_secret.as_ref() {
        return (StatusCode::FORBIDDEN, "forbidden");
    }

    match serde_json::from_value::<Update>(body) {
        Ok(update) => match s.tx.send(update).await {
            Ok(()) => (StatusCode::OK, "ok"),
            Err(e) => {
                tracing::error!(error = %e, "dispatcher channel closed; cannot forward update");
                (StatusCode::SERVICE_UNAVAILABLE, "dispatcher down")
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "failed to parse Update");
            (StatusCode::BAD_REQUEST, "bad update")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::post;
    use axum::Router;
    use serde_json::json;
    use tower::ServiceExt;

    fn build_router(url_secret: &str, header_secret: &str) -> (Router, tokio::sync::mpsc::Receiver<Update>) {
        let (tx, rx) = tokio::sync::mpsc::channel::<Update>(8);
        let state = WebhookState {
            expected_secret: url_secret.into(),
            expected_header_secret: header_secret.into(),
            tx,
        };
        let app = Router::new()
            .route("/telegram/webhook/{secret}", post(webhook))
            .with_state(state);
        (app, rx)
    }

    #[tokio::test]
    async fn rejects_wrong_url_secret() {
        let (app, _rx) = build_router("right", "header");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/telegram/webhook/WRONG")
                    .header("x-telegram-bot-api-secret-token", "header")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rejects_wrong_header_secret() {
        let (app, _rx) = build_router("right", "header");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/telegram/webhook/right")
                    .header("x-telegram-bot-api-secret-token", "WRONG")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn accepts_valid_secrets_and_forwards_update() {
        let (app, mut rx) = build_router("right", "header");

        // Minimal Update payload teloxide can parse: a message in a private chat.
        let body = json!({
            "update_id": 1,
            "message": {
                "message_id": 1,
                "date": 0,
                "chat": {"id": 1, "type": "private"},
                "from": {"id": 1, "is_bot": false, "first_name": "u"},
                "text": "hi"
            }
        });

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/telegram/webhook/right")
                    .header("x-telegram-bot-api-secret-token", "header")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let upd = rx.try_recv().expect("update should be forwarded");
        assert_eq!(upd.id.0, 1);
    }
}
