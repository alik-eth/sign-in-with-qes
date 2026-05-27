//! Simple (non-FSM) command handlers: /verify, /status, /revoke.

use crate::dispatch::AppDeps;
use anyhow::Context;
use siwq_rp::{platform::Platform, StartVerifyOutcome};
use teloxide::macros::BotCommands;
use teloxide::prelude::*;
use teloxide::types::{InlineKeyboardButton, InlineKeyboardMarkup};

#[derive(BotCommands, Clone, Debug)]
#[command(rename_rule = "lowercase", description = "Sign in with QES")]
pub enum Cmd {
    #[command(description = "start verification in this group")]
    Verify,
    #[command(description = "show this group's bot config")]
    Status,
    #[command(description = "revoke a member's verification (admin DM only): /revoke <user_id>")]
    Revoke(String),
}

pub async fn handle(bot: Bot, msg: Message, cmd: Cmd, deps: AppDeps) -> anyhow::Result<()> {
    match cmd {
        Cmd::Verify => verify(bot, msg, deps).await,
        Cmd::Status => status(bot, msg, deps).await,
        Cmd::Revoke(arg) => revoke(bot, msg, deps, arg).await,
    }
}

async fn verify(bot: Bot, msg: Message, deps: AppDeps) -> anyhow::Result<()> {
    let Some(from) = msg.from.as_ref() else {
        return Ok(());
    };
    let chat_id = msg.chat.id.0.to_string();
    let user_id = from.id.0.to_string();

    let outcome = deps
        .core
        .start_verify(Platform::Telegram, &chat_id, &user_id)
        .await
        .context("start_verify")?;

    match outcome {
        StartVerifyOutcome::NotConfigured => {
            bot.send_message(
                msg.chat.id,
                "This group isn't configured. Ask a chat admin to run /configure.",
            )
            .await?;
        }
        StartVerifyOutcome::AlreadyVerified { .. } => {
            bot.send_message(msg.chat.id, "You're already verified.")
                .await?;
        }
        StartVerifyOutcome::DeepLink { url, .. } => {
            let kb = InlineKeyboardMarkup::new([[InlineKeyboardButton::url(
                "Verify your identity",
                url.parse()?,
            )]]);
            bot.send_message(msg.chat.id, "Tap below to verify. Link expires in 10 min.")
                .reply_markup(kb)
                .await?;
        }
    }
    Ok(())
}

async fn status(bot: Bot, msg: Message, deps: AppDeps) -> anyhow::Result<()> {
    // Admin-gate: action_config_json reveals target_chat_id of the gated private chat.
    if !msg.chat.is_private() {
        let Some(from) = msg.from.as_ref() else {
            return Ok(());
        };
        let me = bot
            .get_chat_member(msg.chat.id, from.id)
            .await
            .context("get_chat_member")?;
        if !me.is_administrator() && !me.is_owner() {
            bot.send_message(msg.chat.id, "Only chat admins can run /status.")
                .await?;
            return Ok(());
        }
    }

    let chat_id = msg.chat.id.0.to_string();
    let install = deps
        .core
        .get_install(Platform::Telegram, &chat_id)
        .await
        .context("get_install")?;
    match install {
        None => {
            bot.send_message(msg.chat.id, "Not configured. Run /configure.")
                .await?;
        }
        Some(i) => {
            // Note: secrets are never read out. We display only non-sensitive metadata.
            let line = format!(
                "Configured.\nclient_id: {}\nredirect_uri: {}\naction_config: {}",
                i.oidc_client_id, i.redirect_uri, i.action_config_json,
            );
            bot.send_message(msg.chat.id, line).await?;
        }
    }
    Ok(())
}

async fn revoke(bot: Bot, msg: Message, deps: AppDeps, arg: String) -> anyhow::Result<()> {
    if !msg.chat.is_private() {
        bot.send_message(
            msg.chat.id,
            "Use /revoke in a DM with me, not in the group.",
        )
        .await?;
        return Ok(());
    }
    // We need an install_id to revoke. The DM has no group context — admin must
    // include the user_id; we infer the group from the most recently configured
    // install owned by this admin. For MVP: not implemented; reply with usage.
    let _ = arg;
    let _ = deps;
    bot.send_message(
        msg.chat.id,
        "Revoke is not implemented in MVP. Manual sqlite deletion is the workaround.",
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use teloxide::utils::command::BotCommands;

    #[test]
    fn parses_known_commands() {
        assert!(matches!(Cmd::parse("/verify", "bot").unwrap(), Cmd::Verify));
        assert!(matches!(Cmd::parse("/status", "bot").unwrap(), Cmd::Status));
        assert!(matches!(
            Cmd::parse("/revoke 123", "bot").unwrap(),
            Cmd::Revoke(s) if s == "123"
        ));
    }

    #[test]
    fn rejects_unknown_command() {
        assert!(Cmd::parse("/banana", "bot").is_err());
    }
}
