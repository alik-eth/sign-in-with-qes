//! Slash command definitions for /verify, /status, /configure, /revoke.

#![allow(dead_code)] // Consumed by Task 9 (dispatch) and registrar.

use serde::Serialize;

/// MANAGE_GUILD permission bitmask, as a stringified u64 per Discord's API.
pub const PERM_MANAGE_GUILD: &str = "32";

/// Command name constants — single source of truth for the names.
pub const CMD_VERIFY: &str = "verify";
pub const CMD_STATUS: &str = "status";
pub const CMD_CONFIGURE: &str = "configure";
pub const CMD_REVOKE: &str = "revoke";

/// One slash command definition, ready to POST to Discord.
#[derive(Debug, Serialize)]
pub struct CommandDef {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "type")]
    pub kind: u8, // 1 = CHAT_INPUT
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_member_permissions: Option<&'static str>,
    pub dm_permission: bool,
}

pub fn all_commands() -> Vec<CommandDef> {
    vec![
        CommandDef {
            name: CMD_VERIFY,
            description: "Verify your identity with Sign in with QES",
            kind: 1,
            default_member_permissions: None,
            dm_permission: false,
        },
        CommandDef {
            name: CMD_STATUS,
            description: "Show this server's bot configuration (admins only)",
            kind: 1,
            default_member_permissions: Some(PERM_MANAGE_GUILD),
            dm_permission: false,
        },
        CommandDef {
            name: CMD_CONFIGURE,
            description: "Configure Sign in with QES for this server (admins only)",
            kind: 1,
            default_member_permissions: Some(PERM_MANAGE_GUILD),
            dm_permission: false,
        },
        CommandDef {
            name: CMD_REVOKE,
            description: "Revoke a member's verification (admins only)",
            kind: 1,
            default_member_permissions: Some(PERM_MANAGE_GUILD),
            dm_permission: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_commands_returns_four() {
        assert_eq!(all_commands().len(), 4);
    }

    #[test]
    fn verify_is_open_to_everyone() {
        let cmds = all_commands();
        let verify = cmds.iter().find(|c| c.name == CMD_VERIFY).unwrap();
        assert!(verify.default_member_permissions.is_none());
    }

    #[test]
    fn admin_commands_are_manage_guild_gated() {
        let cmds = all_commands();
        for name in &[CMD_STATUS, CMD_CONFIGURE, CMD_REVOKE] {
            let c = cmds.iter().find(|c| c.name == *name).unwrap();
            assert_eq!(c.default_member_permissions, Some(PERM_MANAGE_GUILD));
        }
    }

    #[test]
    fn command_def_serializes_to_expected_shape() {
        let v = serde_json::to_value(&all_commands()[0]).unwrap();
        assert_eq!(v["name"], "verify");
        assert_eq!(v["type"], 1);
        assert_eq!(v["dm_permission"], false);
        assert!(
            v.get("default_member_permissions").is_none(),
            "verify should NOT have the field set"
        );
    }
}
