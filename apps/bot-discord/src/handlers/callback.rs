//! GET /callback/{install_id}?state=...&code=...
//!
//! Completes the OIDC code flow via `BotCore::handle_callback`, then either
//! grants the configured Discord role or renders a "claims unsatisfied" page.
//! All terminal HTML responses are cache-disabled so a leaked code/state
//! cannot be re-played from a stale tab.

use crate::action;
use crate::action_config::DiscordAction;
use crate::dm;
use crate::view::{self, ClaimsUnsatisfied, Success};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use siwq_rp::{platform::Platform, BotCore, InstallId};
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::Id;
use twilight_model::id::marker::{GuildMarker, RoleMarker, UserMarker};

#[derive(Clone)]
pub struct CallbackState {
    pub core: Arc<BotCore>,
    pub http: Arc<Client>,
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub state: String,
    pub code: String,
}

pub async fn callback(
    State(s): State<CallbackState>,
    Path(install_id): Path<i64>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let install_id = InstallId(install_id);
    let out = match s
        .core
        .handle_callback(Platform::Discord, install_id, &q.state, &q.code)
        .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = %e, "handle_callback failed");
            return html(StatusCode::BAD_REQUEST, view::render_failure(&e));
        }
    };

    // Parse the Discord action config carried on the Install row.
    let action = match DiscordAction::from_json(&out.install.action_config_json) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, "malformed action_config_json");
            return html(
                StatusCode::INTERNAL_SERVER_ERROR,
                view::render_internal_error("Install configuration is malformed."),
            );
        }
    };

    // server_group_id is a Discord guild snowflake serialised as decimal.
    let guild_id: Id<GuildMarker> = match out.install.server_group_id.parse::<u64>() {
        Ok(n) => Id::new(n),
        Err(e) => {
            tracing::error!(error = %e, group = %out.install.server_group_id, "bad guild id");
            return html(
                StatusCode::INTERNAL_SERVER_ERROR,
                view::render_internal_error("Install configuration is malformed."),
            );
        }
    };

    // chat_user_id is the Discord user snowflake serialised as decimal.
    let user_id: Id<UserMarker> = match out.chat_user_id.parse::<u64>() {
        Ok(n) => Id::new(n),
        Err(e) => {
            tracing::error!(error = %e, user = %out.chat_user_id, "bad user id");
            return html(
                StatusCode::INTERNAL_SERVER_ERROR,
                view::render_internal_error("Install configuration is malformed."),
            );
        }
    };

    if !out.install_satisfies_claims {
        let body = view::render_claims_unsatisfied(&ClaimsUnsatisfied {
            require_age_over_18: action.require_age_over_18,
        });
        // Best-effort DM mirroring the page.
        let _ = dm::dm_user(
            &s.http,
            user_id,
            "Your verification was recorded but the server's policy was not satisfied. No role was granted.",
        )
        .await;
        return html(StatusCode::OK, body);
    }

    // Grant the configured role.
    let ctx = action::ActionContext {
        guild_id,
        user_id,
        role_id: Id::<RoleMarker>::new(action.role_id),
    };
    if let Err(e) = action::grant_role(&s.http, &ctx).await {
        tracing::error!(error = %e, "grant_role failed");
        return html(
            StatusCode::INTERNAL_SERVER_ERROR,
            view::render_internal_error("Verified, but role grant failed."),
        );
    }

    // Best-effort welcome DM.
    let dm_body = match action.welcome_message.as_deref() {
        Some(w) => format!("Verified. You now have access in this server.\n\n{w}"),
        None => "Verified. You now have access in this server.".to_string(),
    };
    let _ = dm::dm_user(&s.http, user_id, &dm_body).await;

    // Resolve a human-readable guild name for the success page.
    let server_name = match s.http.guild(guild_id).await {
        Ok(resp) => match resp.model().await {
            Ok(g) => g.name,
            Err(e) => {
                tracing::warn!(error = %e, "decode guild failed; falling back");
                "this server".to_string()
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "fetch guild failed; falling back");
            "this server".to_string()
        }
    };

    html(
        StatusCode::OK,
        view::render_success(&Success {
            server_name,
            welcome_message: action.welcome_message,
        }),
    )
}

fn html(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
            (header::PRAGMA, "no-cache"),
        ],
        body,
    )
        .into_response()
}
