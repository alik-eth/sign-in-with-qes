//! Typed wrapper for `Install.action_config_json` (Discord variant).

#![allow(dead_code)] // Consumed by Tasks 7 (callback) and 9 (modal).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    GrantRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscordAction {
    pub action: Action,
    pub role_id: u64,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionConfigError {
    #[error("malformed action_config json: {0}")]
    Json(String),
    #[error("role_id is not a valid u64: {0}")]
    BadRoleId(String),
}

#[derive(Serialize, Deserialize)]
struct Wire {
    action: Action,
    role_id: String,
    #[serde(default)]
    welcome_message: Option<String>,
    #[serde(default)]
    require_age_over_18: bool,
}

impl DiscordAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError> {
        let w: Wire = serde_json::from_str(s).map_err(|e| ActionConfigError::Json(e.to_string()))?;
        let role_id = w.role_id.parse::<u64>().map_err(|e| ActionConfigError::BadRoleId(e.to_string()))?;
        Ok(Self {
            action: w.action,
            role_id,
            welcome_message: w.welcome_message,
            require_age_over_18: w.require_age_over_18,
        })
    }

    pub fn to_json(&self) -> String {
        let w = Wire {
            action: self.action,
            role_id: self.role_id.to_string(),
            welcome_message: self.welcome_message.clone(),
            require_age_over_18: self.require_age_over_18,
        };
        serde_json::to_string(&w).expect("DiscordAction wire is always serializable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_payload() {
        let s = r#"{
          "action": "grant_role",
          "role_id": "1234567890123456789",
          "welcome_message": "hi",
          "require_age_over_18": true
        }"#;
        let a = DiscordAction::from_json(s).unwrap();
        assert_eq!(a.action, Action::GrantRole);
        assert_eq!(a.role_id, 1234567890123456789);
        assert_eq!(a.welcome_message.as_deref(), Some("hi"));
        assert!(a.require_age_over_18);
    }

    #[test]
    fn defaults_apply_when_optional_fields_missing() {
        let s = r#"{"action":"grant_role","role_id":"123"}"#;
        let a = DiscordAction::from_json(s).unwrap();
        assert_eq!(a.role_id, 123);
        assert_eq!(a.welcome_message, None);
        assert!(!a.require_age_over_18);
    }

    #[test]
    fn rejects_missing_required_field() {
        let s = r#"{"action":"grant_role"}"#;
        assert!(matches!(
            DiscordAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_non_string_role_id() {
        let s = r#"{"action":"grant_role","role_id":1234567890123456789}"#;
        assert!(matches!(
            DiscordAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_bad_role_id_string() {
        let s = r#"{"action":"grant_role","role_id":"abc"}"#;
        assert!(matches!(
            DiscordAction::from_json(s),
            Err(ActionConfigError::BadRoleId(_))
        ));
    }

    #[test]
    fn round_trips_via_to_json_from_json() {
        let a = DiscordAction {
            action: Action::GrantRole,
            role_id: 7,
            welcome_message: Some("hi".into()),
            require_age_over_18: false,
        };
        let s = a.to_json();
        let b = DiscordAction::from_json(&s).unwrap();
        assert_eq!(a, b);
    }
}
