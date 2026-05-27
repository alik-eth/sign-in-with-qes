//! axum::Router builder.

use crate::handlers::{callback, health, webhook};
use axum::{
    routing::{get, post},
    Router,
};

pub fn router(callback_state: callback::CallbackState, webhook_state: webhook::WebhookState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route(
            "/callback/{install_id}",
            get(callback::callback).with_state(callback_state),
        )
        .route(
            "/telegram/webhook/{secret}",
            post(webhook::webhook).with_state(webhook_state),
        )
}
