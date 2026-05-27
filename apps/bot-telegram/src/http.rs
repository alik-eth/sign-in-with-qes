//! axum::Router builder.

use crate::handlers::{callback, health};
use axum::{routing::get, Router};

pub fn router(state: callback::CallbackState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/callback/{install_id}", get(callback::callback))
        .with_state(state)
}
