//! axum::Router builder.

use axum::{routing::{get, post}, Router};
use crate::handlers::{callback, health, interactions};

pub fn router(
    callback_state: callback::CallbackState,
    interaction_state: interactions::InteractionState,
) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route(
            "/callback/{install_id}",
            get(callback::callback).with_state(callback_state),
        )
        .route(
            "/discord/interactions",
            post(interactions::interactions).with_state(interaction_state),
        )
}
