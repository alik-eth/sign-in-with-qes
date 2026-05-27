//! Best-effort direct-message helper.
//!
//! Discord DMs are not delivery-guaranteed — users routinely disable DMs
//! from server members, in which case the API returns 403 (code 50007).
//! `dm_user` treats that case as non-fatal: the function returns
//! `Ok(false)` to signal "delivery skipped" so the verifier flow keeps
//! going. Other API failures bubble up as `DmError::Api`.

#![allow(dead_code)]

use std::sync::Arc;

use twilight_http::Client;
use twilight_http::error::ErrorType;
use twilight_model::id::Id;
use twilight_model::id::marker::UserMarker;

#[derive(Debug, thiserror::Error)]
pub enum DmError {
    /// Any non-403 Discord HTTP failure (transport, 5xx, malformed, etc).
    #[error("discord api error: {0}")]
    Api(String),
}

/// Open a DM channel with `user_id` and post `text`.
///
/// * `Ok(true)`  — message delivered.
/// * `Ok(false)` — user blocks DMs from server members (403); skipped.
/// * `Err(Api)`  — every other failure.
pub async fn dm_user(
    http: &Arc<Client>,
    user_id: Id<UserMarker>,
    text: &str,
) -> Result<bool, DmError> {
    let channel_resp = match http.create_private_channel(user_id).await {
        Ok(r) => r,
        Err(e) => {
            if is_forbidden(&e) {
                return Ok(false);
            }
            return Err(DmError::Api(format!("create_private_channel: {e}")));
        }
    };
    let channel = channel_resp
        .model()
        .await
        .map_err(|e| DmError::Api(format!("decode channel: {e}")))?;

    match http.create_message(channel.id).content(text).await {
        Ok(_) => Ok(true),
        Err(e) => {
            if is_forbidden(&e) {
                Ok(false)
            } else {
                Err(DmError::Api(format!("create_message: {e}")))
            }
        }
    }
}

fn is_forbidden(err: &twilight_http::Error) -> bool {
    matches!(
        err.kind(),
        ErrorType::Response { status, .. } if status.get() == 403
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Json};
    use axum::routing::post;
    use serde_json::{Value, json};
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Captured POSTs against the message route: (channel_id, posted_body).
    #[derive(Default)]
    struct CapturedMessages {
        posted: Vec<(u64, Value)>,
    }

    type SharedState = Arc<Mutex<CapturedMessages>>;

    async fn create_private_channel_handler() -> impl IntoResponse {
        // Minimal Channel: id + type=1 (DM).
        Json(json!({"id": "9999", "type": 1}))
    }

    async fn create_message_handler(
        State(state): State<SharedState>,
        Path(channel_id): Path<u64>,
        body: String,
    ) -> impl IntoResponse {
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        state.lock().unwrap().posted.push((channel_id, parsed));
        // Minimal acceptable success body; Response<Message> isn't decoded
        // unless `.model()` is called, so an empty JSON object is fine.
        (StatusCode::OK, Json(json!({})))
    }

    async fn create_private_channel_forbidden_handler() -> impl IntoResponse {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"code": 50007, "message": "Cannot send messages to this user"})),
        )
    }

    async fn bind_axum(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind 127.0.0.1");
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, handle)
    }

    fn make_client(addr: SocketAddr) -> Arc<Client> {
        Arc::new(
            Client::builder()
                .token("Bot fake-token".to_owned())
                .proxy(format!("{addr}"), true)
                .ratelimiter(None)
                .build(),
        )
    }

    #[tokio::test]
    async fn dm_user_posts_to_opened_channel() {
        let state: SharedState = Arc::new(Mutex::new(CapturedMessages::default()));
        let app = Router::new()
            .route(
                "/api/v10/users/@me/channels",
                post(create_private_channel_handler),
            )
            .route(
                "/api/v10/channels/{channel_id}/messages",
                post(create_message_handler),
            )
            .with_state(state.clone());
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let ok = dm_user(&client, Id::new(42), "hi there")
            .await
            .expect("dm ok");
        assert!(ok, "dm_user must return Ok(true) on success");
        let posted = state.lock().unwrap().posted.clone();
        assert_eq!(posted.len(), 1, "exactly one message posted");
        let (cid, body) = &posted[0];
        assert_eq!(*cid, 9999, "must POST to channel opened via DM endpoint");
        assert_eq!(body["content"].as_str(), Some("hi there"));
        handle.abort();
    }

    #[tokio::test]
    async fn dm_user_returns_false_when_dms_blocked() {
        let app = Router::new().route(
            "/api/v10/users/@me/channels",
            post(create_private_channel_forbidden_handler),
        );
        let (addr, handle) = bind_axum(app).await;
        let client = make_client(addr);
        let ok = dm_user(&client, Id::new(42), "hi there")
            .await
            .expect("forbidden is not an error");
        assert!(!ok, "blocked DMs must return Ok(false)");
        handle.abort();
    }
}
