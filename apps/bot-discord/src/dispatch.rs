//! Interaction router: takes a parsed Discord interaction JSON value
//! and produces the JSON response value the webhook handler will return.
//!
//! Discord interactions arrive as JSON over the webhook (Ed25519 signed).
//! We route on `type`:
//!   * 1 (PING)              → type-1 PONG
//!   * 2 (APPLICATION_COMMAND) → /verify, /status, /configure, /revoke
//!   * 5 (MODAL_SUBMIT)      → /configure submit
//!
//! Permission gating: admin-only commands check the caller's `member.permissions`
//! bitmask for MANAGE_GUILD (0x20). Discord also gates these commands server-side
//! via `default_member_permissions`, so this is defence in depth.

#![allow(dead_code)] // Wired by handlers/interactions.rs (this same task).

use std::sync::Arc;

use serde_json::{json, Value};
use twilight_http::Client;
use twilight_model::id::Id;
use twilight_model::id::marker::{GuildMarker, RoleMarker, UserMarker};

use crate::action::{self, ActionError};
use crate::action_config::{Action, DiscordAction};
use crate::commands::{CMD_CONFIGURE, CMD_REVOKE, CMD_STATUS, CMD_VERIFY};
use crate::errors;
use crate::modal;
use siwq_rp::config::BotsRuntime;
use siwq_rp::platform::Platform;
use siwq_rp::storage::InstallSpec;
use siwq_rp::{BotCore, BotCoreError, StartVerifyOutcome};

/// MANAGE_GUILD permission bit, used to gate /status, /configure, /revoke.
pub const PERM_MANAGE_GUILD_BIT: u64 = 0x20;

#[derive(Clone)]
pub struct AppDeps {
    pub core: Arc<BotCore>,
    pub runtime: BotsRuntime,
    pub http: Arc<Client>,
    pub public_base_url: String,
}

// ---------------------------------------------------------------------------
// Response builders. Discord uses interaction-response type 4 = CHANNEL_MESSAGE,
// with `data.flags = 64` for "ephemeral" (visible only to the invoking user).

const FLAG_EPHEMERAL: u64 = 64;

pub fn pong() -> Value {
    json!({ "type": 1 })
}

pub fn ephemeral(content: &str) -> Value {
    json!({
        "type": 4,
        "data": { "content": content, "flags": FLAG_EPHEMERAL }
    })
}

pub fn message(content: &str) -> Value {
    json!({
        "type": 4,
        "data": { "content": content }
    })
}

pub fn ephemeral_with_link(text: &str, url: &str) -> Value {
    // Discord renders a bare URL as a clickable link in message content.
    let content = format!("{text}\n{url}");
    ephemeral(&content)
}

// ---------------------------------------------------------------------------
// Extraction helpers.

/// True iff the caller's member.permissions bitmask has the MANAGE_GUILD bit.
pub fn caller_is_admin(interaction: &Value) -> bool {
    let perms_str = interaction
        .get("member")
        .and_then(|m| m.get("permissions"))
        .and_then(|v| v.as_str());
    let Some(s) = perms_str else { return false };
    s.parse::<u64>()
        .map(|bits| bits & PERM_MANAGE_GUILD_BIT != 0)
        .unwrap_or(false)
}

/// `guild_id` is a top-level decimal snowflake string on guild-scoped interactions.
pub fn guild_id_of(interaction: &Value) -> Option<Id<GuildMarker>> {
    let s = interaction.get("guild_id").and_then(|v| v.as_str())?;
    s.parse::<u64>().ok().map(Id::new)
}

/// Discord puts the invoking user under `member.user` (in guild) or `user` (DM).
pub fn caller_user_id(interaction: &Value) -> Option<Id<UserMarker>> {
    let s = interaction
        .get("member")
        .and_then(|m| m.get("user"))
        .and_then(|u| u.get("id"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            interaction
                .get("user")
                .and_then(|u| u.get("id"))
                .and_then(|v| v.as_str())
        })?;
    s.parse::<u64>().ok().map(Id::new)
}

// ---------------------------------------------------------------------------
// Top-level dispatch.

pub async fn dispatch(deps: AppDeps, interaction: Value) -> Value {
    let kind = interaction.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
    match kind {
        1 => pong(),
        2 => dispatch_application_command(deps, &interaction).await,
        5 => handle_configure_submit(deps, &interaction).await,
        other => {
            tracing::warn!(interaction_type = other, "unhandled interaction type");
            ephemeral("Unsupported interaction type.")
        }
    }
}

async fn dispatch_application_command(deps: AppDeps, interaction: &Value) -> Value {
    let name = interaction
        .get("data")
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match name {
        n if n == CMD_VERIFY => handle_verify(deps, interaction).await,
        n if n == CMD_STATUS => handle_status(deps, interaction).await,
        n if n == CMD_CONFIGURE => handle_configure_open(deps, interaction).await,
        n if n == CMD_REVOKE => handle_revoke(deps, interaction).await,
        other => {
            tracing::warn!(command = %other, "unknown application command");
            ephemeral("Unknown command.")
        }
    }
}

// ---------------------------------------------------------------------------
// /verify — anyone in the guild.

async fn handle_verify(deps: AppDeps, interaction: &Value) -> Value {
    let Some(guild_id) = guild_id_of(interaction) else {
        return ephemeral("This command must be run in a server.");
    };
    let Some(user_id) = caller_user_id(interaction) else {
        return ephemeral("Could not determine your user id.");
    };
    let outcome = deps
        .core
        .start_verify(
            Platform::Discord,
            &guild_id.to_string(),
            &user_id.to_string(),
        )
        .await;
    match outcome {
        Ok(StartVerifyOutcome::NotConfigured) => ephemeral(
            "This server hasn't been configured yet. Ask an admin to run /configure.",
        ),
        Ok(StartVerifyOutcome::AlreadyVerified { verified_at: _ }) => {
            ephemeral("You're already verified in this server.")
        }
        Ok(StartVerifyOutcome::DeepLink { url, .. }) => {
            ephemeral_with_link("Open this link to verify (single use):", &url)
        }
        Err(e) => {
            tracing::warn!(error = %e, "start_verify failed");
            ephemeral(&errors::telegram_message(&e))
        }
    }
}

// ---------------------------------------------------------------------------
// /status — admin only. Shows the configured client_id + redirect_uri.

async fn handle_status(deps: AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("This command is admin-only (MANAGE_GUILD).");
    }
    let Some(guild_id) = guild_id_of(interaction) else {
        return ephemeral("This command must be run in a server.");
    };
    match deps
        .core
        .get_install(Platform::Discord, &guild_id.to_string())
        .await
    {
        Ok(None) => ephemeral("This server is not configured. Run /configure to set it up."),
        Ok(Some(install)) => {
            let redirect = if install.redirect_uri.is_empty() {
                "(unset)".to_string()
            } else {
                install.redirect_uri
            };
            let body = format!(
                "**Sign in with QES — server config**\nclient_id: `{}`\nredirect_uri: `{}`",
                install.oidc_client_id, redirect,
            );
            ephemeral(&body)
        }
        Err(e) => {
            tracing::warn!(error = %e, "get_install failed");
            ephemeral(&errors::telegram_message(&e))
        }
    }
}

// ---------------------------------------------------------------------------
// /configure — admin only. Opens the modal.

async fn handle_configure_open(_deps: AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("This command is admin-only (MANAGE_GUILD).");
    }
    modal::configure_modal_response()
}

// ---------------------------------------------------------------------------
// /configure submit (interaction type 5).

async fn handle_configure_submit(deps: AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("This command is admin-only (MANAGE_GUILD).");
    }
    let Some(guild_id) = guild_id_of(interaction) else {
        return ephemeral("This command must be run in a server.");
    };
    let Some(caller_id) = caller_user_id(interaction) else {
        return ephemeral("Could not determine your user id.");
    };

    let data = match interaction.get("data") {
        Some(d) => d,
        None => return ephemeral("Malformed submission."),
    };
    let form = match modal::parse_modal_submit(data) {
        Ok(f) => f,
        Err(modal::ModalParseError::MissingField(name)) => {
            return ephemeral(&format!("Missing field: {name}"));
        }
        Err(modal::ModalParseError::Malformed) => {
            return ephemeral("Malformed submission.");
        }
    };

    let role_id = match form.role_id.parse::<u64>() {
        Ok(n) => Id::<RoleMarker>::new(n),
        Err(_) => {
            return ephemeral("role_id must be a numeric snowflake.");
        }
    };

    // Resolve the bot's own user id so we can check role hierarchy.
    let bot_user_id = match deps.http.current_user().await {
        Ok(resp) => match resp.model().await {
            Ok(u) => u.id,
            Err(e) => {
                tracing::error!(error = %e, "decode current_user");
                return ephemeral("Internal error resolving bot identity.");
            }
        },
        Err(e) => {
            tracing::error!(error = %e, "fetch current_user");
            return ephemeral("Internal error resolving bot identity.");
        }
    };

    if let Err(e) =
        action::validate_role_hierarchy(&deps.http, guild_id, role_id, bot_user_id).await
    {
        let msg = match e {
            ActionError::InsufficientPermissions => {
                "Bot's top role is not above the target role. Move the bot's role higher and try again.".to_string()
            }
            other => format!("Failed to validate role hierarchy: {other}"),
        };
        return ephemeral(&msg);
    }

    // Wrap the client secret at rest (AEAD).
    let wrapped_secret = deps.runtime.wrap_secret(&form.client_secret);

    let action_cfg = DiscordAction {
        action: Action::GrantRole,
        role_id: role_id.get(),
        welcome_message: form.welcome_message.clone(),
        require_age_over_18: form.require_age_over_18,
    };
    let action_config_json = action_cfg.to_json();
    let created_by_email = format!("discord:{}", caller_id.get());

    // First upsert: mints install_id. redirect_uri unknown until then.
    let spec1 = InstallSpec {
        platform: Platform::Discord,
        server_group_id: guild_id.to_string(),
        oidc_client_id: form.client_id.clone(),
        oidc_client_secret: wrapped_secret.clone(),
        redirect_uri: String::new(),
        action_config_json: action_config_json.clone(),
        created_by_email: created_by_email.clone(),
    };
    let install_id = match deps.core.upsert_install(spec1).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "upsert_install (initial)");
            return ephemeral(&fmt_core_err(&e));
        }
    };

    // Second upsert: now-known install_id → redirect_uri.
    let redirect_uri = format!("{}/callback/{}", deps.public_base_url, install_id.0);
    let spec2 = InstallSpec {
        platform: Platform::Discord,
        server_group_id: guild_id.to_string(),
        oidc_client_id: form.client_id,
        oidc_client_secret: wrapped_secret,
        redirect_uri: redirect_uri.clone(),
        action_config_json,
        created_by_email,
    };
    if let Err(e) = deps.core.upsert_install(spec2).await {
        tracing::error!(error = %e, "upsert_install (redirect_uri)");
        return ephemeral(&fmt_core_err(&e));
    }

    ephemeral(&format!(
        "Configured. Register this redirect_uri with your IdP's OIDC client:\n`{redirect_uri}`\nMembers can now run /verify."
    ))
}

// ---------------------------------------------------------------------------
// /revoke — admin only.

async fn handle_revoke(deps: AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("This command is admin-only (MANAGE_GUILD).");
    }
    let Some(guild_id) = guild_id_of(interaction) else {
        return ephemeral("This command must be run in a server.");
    };
    // Optional `user` option (USER type → string snowflake value); else self.
    let opts = interaction
        .get("data")
        .and_then(|d| d.get("options"))
        .and_then(|v| v.as_array());
    let target_from_opt = opts.and_then(|arr| {
        arr.iter()
            .find(|o| o.get("name").and_then(|n| n.as_str()) == Some("user"))
            .and_then(|o| {
                o.get("value").and_then(|v| {
                    v.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                })
            })
    });
    let target_user = match target_from_opt {
        Some(s) => s,
        None => match caller_user_id(interaction) {
            Some(id) => id.to_string(),
            None => return ephemeral("Could not determine target user."),
        },
    };

    let install = match deps
        .core
        .get_install(Platform::Discord, &guild_id.to_string())
        .await
    {
        Ok(Some(i)) => i,
        Ok(None) => return ephemeral("This server is not configured."),
        Err(e) => {
            tracing::warn!(error = %e, "get_install");
            return ephemeral(&fmt_core_err(&e));
        }
    };

    match deps
        .core
        .revoke_verification(install.install_id, &target_user)
        .await
    {
        Ok(()) => ephemeral(&format!("Revoked verification for user `{target_user}`.")),
        Err(e) => {
            tracing::warn!(error = %e, "revoke_verification");
            ephemeral(&fmt_core_err(&e))
        }
    }
}

fn fmt_core_err(e: &BotCoreError) -> String {
    errors::telegram_message(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_is_admin_reads_the_manage_guild_bit() {
        // 0x20 = 32 = MANAGE_GUILD bit set
        let v = json!({ "member": { "permissions": "32" } });
        assert!(caller_is_admin(&v));
        // bit absent
        let v = json!({ "member": { "permissions": "1" } });
        assert!(!caller_is_admin(&v));
        // missing member entirely
        let v = json!({});
        assert!(!caller_is_admin(&v));
        // permissions not a string (Discord always sends a string; defensive check)
        let v = json!({ "member": { "permissions": 32 } });
        assert!(!caller_is_admin(&v));
    }

    #[test]
    fn guild_id_of_parses_a_string_snowflake() {
        let v = json!({ "guild_id": "1234567890123456789" });
        assert_eq!(guild_id_of(&v).unwrap().get(), 1234567890123456789u64);
        // missing guild_id (DM context)
        let v = json!({});
        assert!(guild_id_of(&v).is_none());
        // non-numeric
        let v = json!({ "guild_id": "abc" });
        assert!(guild_id_of(&v).is_none());
    }

    #[test]
    fn pong_returns_type_one() {
        let v = pong();
        assert_eq!(v["type"], 1);
        assert!(v.get("data").is_none());
    }
}
