//! axum::Router builder.

use axum::{routing::get, Router};
use crate::handlers::{callback, health};

pub fn router(callback_state: callback::CallbackState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route(
            "/callback/{install_id}",
            get(callback::callback).with_state(callback_state),
        )
}
