//! /configure dialogue FSM. In-memory, per-user keyed.
//!
//! The 5-step admin onboarding conversation:
//!   1. /configure in group  -> bot validates admin, DMs prompt for client_id
//!   2. admin DMs client_id  -> bot prompts for client_secret
//!   3. admin DMs client_secret  -> bot wraps via AEAD, asks for /here in target chat
//!   4. admin /here in target chat  -> bot captures target_chat_id, asks for welcome
//!   5. admin DMs welcome (or "skip")  -> bot asks about age-over-18 gate
//!   6. admin DMs yes/no  -> bot upserts install (twice, second pass to set
//!      redirect_uri), DMs the redirect_uri to register with the IdP.
//!
//! Dialogue state is keyed by the **admin's user_id** (encoded as a `ChatId`),
//! NOT by `Message::chat.id` — `/configure` runs in a group, the secret/welcome
//! steps run in the admin's DM, and `/here` runs in the target chat. Only the
//! user_id is consistent across the three chats, so each handler constructs its
//! own `Dialogue::new(storage, ChatId(user_id as i64))` off the shared
//! `Arc<InMemStorage<_>>`.

use crate::action_config::{Action, TelegramAction};
use crate::dispatch::AppDeps;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use siwq_rp::storage::InstallSpec;
use siwq_rp::{config::OidcClientSecret, platform::Platform};
use std::sync::Arc;
use teloxide::dispatching::dialogue::{Dialogue, InMemStorage};
use teloxide::prelude::*;
use teloxide::types::ChatMemberKind;

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub enum ConfigureState {
    #[default]
    Idle,
    AwaitingClientId {
        lobby_chat_id: i64,
        admin_user_id: u64,
    },
    AwaitingClientSecret {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
    },
    AwaitingHereInTargetChat {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
        oidc_client_secret_wrapped: OidcClientSecret,
    },
    AwaitingWelcomeMessage {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
        oidc_client_secret_wrapped: OidcClientSecret,
        target_chat_id: i64,
    },
    AwaitingAdulthoodChoice {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
        oidc_client_secret_wrapped: OidcClientSecret,
        target_chat_id: i64,
        welcome_message: Option<String>,
    },
}

/// Construct a per-user dialogue handle from the shared storage. Keying by the
/// admin's user_id (cast to `ChatId`) is what makes state set in the group
/// visible from the DM and `/here` in the target chat.
fn user_dialogue(
    storage: Arc<InMemStorage<ConfigureState>>,
    user_id: u64,
) -> Dialogue<ConfigureState, InMemStorage<ConfigureState>> {
    Dialogue::new(storage, ChatId(user_id as i64))
}

/// Entry point: /configure issued in a group. Verifies admin, DMs step 1.
pub async fn start_configure(
    bot: Bot,
    msg: Message,
    _deps: AppDeps,
    storage: Arc<InMemStorage<ConfigureState>>,
) -> anyhow::Result<()> {
    if msg.chat.is_private() {
        bot.send_message(
            msg.chat.id,
            "Run /configure in the group you want to configure.",
        )
        .await?;
        return Ok(());
    }
    let Some(from) = msg.from.as_ref() else {
        return Ok(());
    };

    let me = bot
        .get_chat_member(msg.chat.id, from.id)
        .await
        .context("get_chat_member")?;
    if !me.is_administrator() && !me.is_owner() {
        bot.send_message(msg.chat.id, "Only chat admins can run /configure.")
            .await?;
        return Ok(());
    }

    bot.send_message(msg.chat.id, "I sent you a DM. Continue there.")
        .await?;
    bot.send_message(from.id, "Step 1/5: paste your OIDC client_id.")
        .await?;
    let dialogue = user_dialogue(storage, from.id.0);
    dialogue
        .update(ConfigureState::AwaitingClientId {
            lobby_chat_id: msg.chat.id.0,
            admin_user_id: from.id.0,
        })
        .await?;
    Ok(())
}

/// DM message handler. Routes on dialogue state. Non-DM messages and messages
/// from non-admin users are silently ignored.
pub async fn on_dm(
    bot: Bot,
    msg: Message,
    deps: AppDeps,
    storage: Arc<InMemStorage<ConfigureState>>,
) -> anyhow::Result<()> {
    if !msg.chat.is_private() {
        return Ok(());
    }
    let Some(from) = msg.from.as_ref() else {
        return Ok(());
    };
    let dialogue = user_dialogue(storage, from.id.0);
    let state = dialogue.get_or_default().await?;
    let text = msg.text().unwrap_or("").trim().to_string();

    match state {
        ConfigureState::Idle => Ok(()),
        ConfigureState::AwaitingClientId {
            lobby_chat_id,
            admin_user_id,
        } if from.id.0 == admin_user_id => {
            bot.send_message(
                msg.chat.id,
                "Step 2/5: paste your OIDC client_secret. I'll wrap it with AEAD before storing.",
            )
            .await?;
            dialogue
                .update(ConfigureState::AwaitingClientSecret {
                    lobby_chat_id,
                    admin_user_id,
                    oidc_client_id: text,
                })
                .await?;
            Ok(())
        }
        ConfigureState::AwaitingClientSecret {
            lobby_chat_id,
            admin_user_id,
            oidc_client_id,
        } if from.id.0 == admin_user_id => {
            let wrapped = deps.runtime.wrap_secret(&text);
            bot.send_message(
                msg.chat.id,
                "Step 3/5: add me to the private target group with `Invite Users via Link`, then run /here there.",
            )
            .await?;
            dialogue
                .update(ConfigureState::AwaitingHereInTargetChat {
                    lobby_chat_id,
                    admin_user_id,
                    oidc_client_id,
                    oidc_client_secret_wrapped: wrapped,
                })
                .await?;
            Ok(())
        }
        ConfigureState::AwaitingWelcomeMessage {
            lobby_chat_id,
            admin_user_id,
            oidc_client_id,
            oidc_client_secret_wrapped,
            target_chat_id,
        } if from.id.0 == admin_user_id => {
            let welcome = if text.eq_ignore_ascii_case("skip") {
                None
            } else {
                Some(text)
            };
            bot.send_message(msg.chat.id, "Step 5/5: require age over 18? Reply yes or no.")
                .await?;
            dialogue
                .update(ConfigureState::AwaitingAdulthoodChoice {
                    lobby_chat_id,
                    admin_user_id,
                    oidc_client_id,
                    oidc_client_secret_wrapped,
                    target_chat_id,
                    welcome_message: welcome,
                })
                .await?;
            Ok(())
        }
        ConfigureState::AwaitingAdulthoodChoice {
            lobby_chat_id,
            admin_user_id,
            oidc_client_id,
            oidc_client_secret_wrapped,
            target_chat_id,
            welcome_message,
        } if from.id.0 == admin_user_id => {
            let require = matches!(text.to_lowercase().as_str(), "yes" | "y" | "true");
            let action = TelegramAction {
                action: Action::InviteLink,
                target_chat_id,
                welcome_message: welcome_message.clone(),
                require_age_over_18: require,
            };

            // First upsert to mint an install_id. redirect_uri unknown until then.
            let spec = InstallSpec {
                platform: Platform::Telegram,
                server_group_id: lobby_chat_id.to_string(),
                oidc_client_id: oidc_client_id.clone(),
                oidc_client_secret: oidc_client_secret_wrapped.clone(),
                redirect_uri: String::new(),
                action_config_json: action.to_json(),
                created_by_email: format!("tg:{admin_user_id}"),
            };
            let install_id = deps
                .core
                .upsert_install(spec)
                .await
                .context("upsert_install")?;

            // Second upsert: now-known install_id -> redirect_uri.
            // siwq-rp lacks an update_redirect_uri helper; double-upsert is the
            // documented MVP workaround.
            let redirect_uri = format!("{}/callback/{}", deps.public_base_url, install_id.0);
            let spec2 = InstallSpec {
                platform: Platform::Telegram,
                server_group_id: lobby_chat_id.to_string(),
                oidc_client_id,
                oidc_client_secret: oidc_client_secret_wrapped,
                redirect_uri: redirect_uri.clone(),
                action_config_json: action.to_json(),
                created_by_email: format!("tg:{admin_user_id}"),
            };
            let _ = deps
                .core
                .upsert_install(spec2)
                .await
                .context("upsert_install (redirect_uri)")?;

            bot.send_message(
                msg.chat.id,
                format!(
                    "Done. Your redirect_uri is:\n{}\nRegister this URL with your IdP's OIDC client, then members can run /verify.",
                    redirect_uri,
                ),
            )
            .await?;
            bot.send_message(
                ChatId(lobby_chat_id),
                "Bot configured. Members can run /verify.",
            )
            .await?;
            dialogue.update(ConfigureState::Idle).await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// /here handler — captures `target_chat_id` from the chat where it's invoked.
pub async fn here(
    bot: Bot,
    msg: Message,
    _deps: AppDeps,
    storage: Arc<InMemStorage<ConfigureState>>,
) -> anyhow::Result<()> {
    let Some(from) = msg.from.as_ref() else {
        return Ok(());
    };

    // `/here` must be invoked in the target group/supergroup itself. Running it
    // in a DM or channel cannot yield a usable invite-link target.
    if !msg.chat.is_group() && !msg.chat.is_supergroup() {
        bot.send_message(
            msg.chat.id,
            "Run /here in the private target group you want members to join after verifying.",
        )
        .await?;
        return Ok(());
    }

    let dialogue = user_dialogue(storage, from.id.0);
    let state = dialogue.get_or_default().await?;

    let (lobby_chat_id, admin_user_id, oidc_client_id, oidc_client_secret_wrapped) = match state {
        ConfigureState::AwaitingHereInTargetChat {
            lobby_chat_id,
            admin_user_id,
            oidc_client_id,
            oidc_client_secret_wrapped,
        } if from.id.0 == admin_user_id => (
            lobby_chat_id,
            admin_user_id,
            oidc_client_id,
            oidc_client_secret_wrapped,
        ),
        _ => return Ok(()),
    };

    // Validate that the bot can issue invite links in this chat.
    // teloxide-core 0.10's ChatMember has no helper for can_invite_users;
    // inspect the kind directly.
    let me = bot.get_me().await.context("get_me")?;
    let mem = bot
        .get_chat_member(msg.chat.id, me.id)
        .await
        .context("get_chat_member (self)")?;
    let can_invite = match &mem.kind {
        ChatMemberKind::Owner(_) => true,
        ChatMemberKind::Administrator(a) => a.can_invite_users,
        ChatMemberKind::Restricted(r) => r.can_invite_users,
        _ => false,
    };
    if !can_invite {
        bot.send_message(
            from.id,
            "I don't have `Invite Users via Link` here. Grant it and run /here again.",
        )
        .await?;
        return Ok(());
    }

    let target_chat_id = msg.chat.id.0;
    let chat = bot.get_chat(msg.chat.id).await.context("get_chat")?;
    let title = chat.title().unwrap_or("(no title)").to_string();
    bot.send_message(
        from.id,
        format!("Got it: {title}. Step 4/5: optional welcome message — send text or `skip`."),
    )
    .await?;
    dialogue
        .update(ConfigureState::AwaitingWelcomeMessage {
            lobby_chat_id,
            admin_user_id,
            oidc_client_id,
            oidc_client_secret_wrapped,
            target_chat_id,
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsm_default_is_idle() {
        let s = ConfigureState::default();
        assert!(matches!(s, ConfigureState::Idle));
    }

    #[test]
    fn fsm_serializes_for_dialogue_storage() {
        let s = ConfigureState::AwaitingClientId {
            lobby_chat_id: -1,
            admin_user_id: 1,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: ConfigureState = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            ConfigureState::AwaitingClientId {
                lobby_chat_id: -1,
                admin_user_id: 1
            }
        ));
    }

    /// The whole point of keying by `user_id` instead of `chat.id`: state set
    /// when `/configure` runs in the lobby group must be visible when the admin
    /// later DMs the bot. Both handlers construct a `Dialogue::new` keyed by
    /// `ChatId(user_id)`, so a write under that key is readable under the same
    /// key regardless of which Telegram chat the message originated in.
    #[tokio::test]
    async fn state_set_under_one_chat_visible_under_another_when_keyed_by_user() {
        let storage = InMemStorage::<ConfigureState>::new();
        let admin_user_id: u64 = 12345;
        let user_chat_key = ChatId(admin_user_id as i64);

        let dialogue_in_group = Dialogue::new(storage.clone(), user_chat_key);
        dialogue_in_group
            .update(ConfigureState::AwaitingClientId {
                lobby_chat_id: -1001,
                admin_user_id,
            })
            .await
            .unwrap();

        let dialogue_in_dm = Dialogue::new(storage.clone(), user_chat_key);
        let state = dialogue_in_dm.get_or_default().await.unwrap();
        assert!(
            matches!(state, ConfigureState::AwaitingClientId { admin_user_id: id, .. } if id == 12345)
        );
    }

    /// Per-user keying must also keep distinct admins' dialogues isolated —
    /// Alice's in-flight `/configure` must not leak into Bob's session.
    #[tokio::test]
    async fn state_under_different_user_keys_is_isolated() {
        let storage = InMemStorage::<ConfigureState>::new();

        let alice = Dialogue::new(storage.clone(), ChatId(111));
        alice
            .update(ConfigureState::AwaitingClientId {
                lobby_chat_id: -1,
                admin_user_id: 111,
            })
            .await
            .unwrap();

        let bob = Dialogue::new(storage.clone(), ChatId(222));
        let bob_state = bob.get_or_default().await.unwrap();
        assert!(matches!(bob_state, ConfigureState::Idle));
    }
}
