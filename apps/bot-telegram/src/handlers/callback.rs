//! GET /callback/{install_id}?state=...&code=...

use crate::action;
use crate::action_config::TelegramAction;
use crate::view::{self, ClaimsUnsatisfied, Success};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use siwq_rp::{platform::Platform, BotCore, InstallId};
use std::sync::Arc;
use teloxide::types::UserId;
use teloxide::Bot;

#[derive(Clone)]
pub struct CallbackState {
    pub core: Arc<BotCore>,
    pub bot: Bot,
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
    match s
        .core
        .handle_callback(Platform::Telegram, install_id, &q.state, &q.code)
        .await
    {
        Ok(out) => {
            // Parse the Telegram action config carried on the Install row.
            let action = match TelegramAction::from_json(&out.install.action_config_json) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(error = %e, "malformed action_config_json");
                    return html(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        view::render_internal_error("Install configuration is malformed."),
                    );
                }
            };

            if !out.install_satisfies_claims {
                let html_body = view::render_claims_unsatisfied(&ClaimsUnsatisfied {
                    require_age_over_18: action.require_age_over_18,
                });
                // Best-effort DM the same message.
                let user_id = parse_user_id(&out.chat_user_id);
                let _ = action::dm_user(
                    &s.bot,
                    user_id,
                    "Your verification was recorded but the group's policy was not satisfied. No invite was issued.",
                )
                .await;
                return html(StatusCode::OK, html_body);
            }

            // Issue invite link.
            let ctx = action::ActionContext {
                bot: &s.bot,
                user_id: parse_user_id(&out.chat_user_id),
                action: &action,
                oidc_sub: &out.claims.oidc_sub,
            };
            let link = match action::issue_invite_link(&ctx).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(error = %e, "createChatInviteLink failed");
                    return html(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        view::render_internal_error("Verified, but invite link creation failed."),
                    );
                }
            };

            // Best-effort DM the link.
            let dm = format!(
                "Verified. Your one-time invite (1h): {}{}",
                link.invite_link,
                action
                    .welcome_message
                    .as_deref()
                    .map(|w| format!("\n\n{w}"))
                    .unwrap_or_default(),
            );
            let _ = action::dm_user(&s.bot, ctx.user_id, &dm).await;

            html(
                StatusCode::OK,
                view::render_success(&Success {
                    invite_link: link.invite_link,
                    welcome_message: action.welcome_message,
                }),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "handle_callback failed");
            html(StatusCode::BAD_REQUEST, view::render_failure(&e))
        }
    }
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

fn parse_user_id(s: &str) -> UserId {
    UserId(s.parse::<u64>().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_user_id_recovers_a_valid_u64() {
        assert_eq!(parse_user_id("123").0, 123);
    }

    #[test]
    fn parse_user_id_falls_back_to_zero_on_garbage() {
        assert_eq!(parse_user_id("nope").0, 0);
    }
}
