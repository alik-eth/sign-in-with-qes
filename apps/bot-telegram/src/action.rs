//! Telegram Bot API outbound calls. Pure glue, no policy.

// Consumed by Task 6 (callback handler); silenced until then.
#![allow(dead_code)]

use crate::action_config::TelegramAction;
use teloxide::prelude::*;
use teloxide::types::{ChatId, ChatInviteLink, UserId};

pub struct ActionContext<'a> {
    pub bot: &'a Bot,
    pub user_id: UserId,
    pub action: &'a TelegramAction,
    pub oidc_sub: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    #[error("telegram api: {0}")]
    Telegram(String),
}

/// Issue a single-use, 1-hour invite link to `action.target_chat_id`.
pub async fn issue_invite_link(ctx: &ActionContext<'_>) -> Result<ChatInviteLink, ActionError> {
    use std::time::{SystemTime, UNIX_EPOCH};
    use teloxide::payloads::CreateChatInviteLinkSetters;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let expire = now + 3600;
    let name = format!(
        "siwq:{}",
        ctx.oidc_sub.chars().take(8).collect::<String>(),
    );

    let link = ctx
        .bot
        .create_chat_invite_link(ChatId(ctx.action.target_chat_id))
        .name(name)
        .expire_date(
            chrono::DateTime::from_timestamp(expire, 0)
                .ok_or_else(|| ActionError::Telegram("invalid expire timestamp".into()))?,
        )
        .member_limit(1)
        .creates_join_request(false)
        .await
        .map_err(|e| ActionError::Telegram(e.to_string()))?;
    Ok(link)
}

/// Best-effort DM. Returns Ok(false) when Telegram returns 403 (user blocked the bot).
pub async fn dm_user(bot: &Bot, user_id: UserId, text: &str) -> Result<bool, ActionError> {
    match bot.send_message(user_id, text).await {
        Ok(_) => Ok(true),
        Err(e) => {
            // 403: user has blocked the bot or never started a conversation.
            // We treat as success-with-no-dm; caller falls back to browser response.
            let s = e.to_string();
            if s.contains("403") || s.to_lowercase().contains("blocked") {
                tracing::warn!(error = %s, "dm blocked, falling back to browser-only delivery");
                return Ok(false);
            }
            Err(ActionError::Telegram(s))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_config::Action;
    use axum::{routing::post, Json, Router};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use teloxide::Bot;

    type Captured = Arc<Mutex<Vec<(String, Value)>>>;

    async fn stub_telegram() -> (String, Captured) {
        let captured: Captured = Arc::new(Mutex::new(Vec::new()));
        let cap_invite = captured.clone();
        let cap_send = captured.clone();
        let app = Router::new()
            .route(
                "/bottest-token/CreateChatInviteLink",
                post(move |Json(body): Json<Value>| {
                    let cap = cap_invite.clone();
                    async move {
                        cap.lock()
                            .unwrap()
                            .push(("createChatInviteLink".into(), body));
                        Json(json!({
                            "ok": true,
                            "result": {
                                "invite_link": "https://t.me/+abcdef",
                                "creator": {
                                    "id": 1, "is_bot": true, "first_name": "Bot",
                                },
                                "creates_join_request": false,
                                "is_primary": false,
                                "is_revoked": false,
                                "member_limit": 1,
                            }
                        }))
                    }
                }),
            )
            .route(
                "/bottest-token/SendMessage",
                post(move |Json(body): Json<Value>| {
                    let cap = cap_send.clone();
                    async move {
                        cap.lock().unwrap().push(("sendMessage".into(), body));
                        Json(json!({
                            "ok": true,
                            "result": {
                                "message_id": 1,
                                "chat": {"id": 1, "type": "private", "first_name": "U"},
                                "date": 0,
                            }
                        }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        (format!("http://{addr}"), captured)
    }

    fn bot_pointed_at(api_url: &str) -> Bot {
        // Note: using `test-token` (colon-free) — the Bot URL builder produces
        // `/bot{token}/{Method}` with method as PascalCase (Payload::NAME via
        // `stringify!`), so routes below match the literal path.
        let bot = Bot::new("test-token");
        bot.set_api_url(api_url.parse().unwrap())
    }

    #[tokio::test]
    async fn issue_invite_link_calls_create_chat_invite_link_with_correct_params() {
        let (url, captured) = stub_telegram().await;
        let bot = bot_pointed_at(&url);
        let action = TelegramAction {
            action: Action::InviteLink,
            target_chat_id: -1001,
            welcome_message: None,
            require_age_over_18: false,
        };
        let ctx = ActionContext {
            bot: &bot,
            user_id: UserId(42),
            action: &action,
            oidc_sub: "sub-abcdef12345",
        };
        let link = issue_invite_link(&ctx).await.unwrap();
        assert_eq!(link.invite_link, "https://t.me/+abcdef");

        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "createChatInviteLink");
        let body = &calls[0].1;
        assert_eq!(body["chat_id"], -1001);
        assert_eq!(body["member_limit"], 1);
        assert!(body["expire_date"].is_number());
        assert!(body["name"].as_str().unwrap().starts_with("siwq:"));
    }

    #[tokio::test]
    async fn dm_user_sends_message_to_correct_user_id() {
        let (url, captured) = stub_telegram().await;
        let bot = bot_pointed_at(&url);
        let ok = dm_user(&bot, UserId(99), "hi there").await.unwrap();
        assert!(ok);
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "sendMessage");
        assert_eq!(calls[0].1["chat_id"], 99);
        assert_eq!(calls[0].1["text"], "hi there");
    }
}
