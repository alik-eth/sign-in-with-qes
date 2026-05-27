//! Typed wrapper for `Install.action_config_json` (Telegram variant).

// `Action`, `to_json`, and the `Wire` struct are consumed by Task 9 (dialogue FSM).
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    InviteLink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramAction {
    pub action: Action,
    pub target_chat_id: i64,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionConfigError {
    #[error("malformed action_config json: {0}")]
    Json(String),
    #[error("target_chat_id is not a valid i64: {0}")]
    BadChatId(String),
}

#[derive(Serialize, Deserialize)]
struct Wire {
    action: Action,
    target_chat_id: String,
    #[serde(default)]
    welcome_message: Option<String>,
    #[serde(default)]
    require_age_over_18: bool,
}

impl TelegramAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError> {
        let w: Wire = serde_json::from_str(s).map_err(|e| ActionConfigError::Json(e.to_string()))?;
        let target_chat_id = w
            .target_chat_id
            .parse::<i64>()
            .map_err(|e| ActionConfigError::BadChatId(e.to_string()))?;
        Ok(Self {
            action: w.action,
            target_chat_id,
            welcome_message: w.welcome_message,
            require_age_over_18: w.require_age_over_18,
        })
    }

    pub fn to_json(&self) -> String {
        let w = Wire {
            action: self.action,
            target_chat_id: self.target_chat_id.to_string(),
            welcome_message: self.welcome_message.clone(),
            require_age_over_18: self.require_age_over_18,
        };
        serde_json::to_string(&w).expect("TelegramAction wire is always serializable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_payload() {
        let s = r#"{
          "action": "invite_link",
          "target_chat_id": "-1001234567890",
          "welcome_message": "hi",
          "require_age_over_18": true
        }"#;
        let a = TelegramAction::from_json(s).unwrap();
        assert_eq!(a.action, Action::InviteLink);
        assert_eq!(a.target_chat_id, -1001234567890);
        assert_eq!(a.welcome_message.as_deref(), Some("hi"));
        assert!(a.require_age_over_18);
    }

    #[test]
    fn defaults_apply_when_optional_fields_missing() {
        let s = r#"{"action":"invite_link","target_chat_id":"123"}"#;
        let a = TelegramAction::from_json(s).unwrap();
        assert_eq!(a.target_chat_id, 123);
        assert_eq!(a.welcome_message, None);
        assert!(!a.require_age_over_18);
    }

    #[test]
    fn rejects_missing_required_field() {
        let s = r#"{"action":"invite_link"}"#;
        assert!(matches!(
            TelegramAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_non_string_chat_id() {
        // Numeric chat IDs are rejected because we explicitly chose strings
        // to avoid f64-precision drift in downstream tooling.
        let s = r#"{"action":"invite_link","target_chat_id":-1001234567890}"#;
        assert!(matches!(
            TelegramAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_bad_chat_id_string() {
        let s = r#"{"action":"invite_link","target_chat_id":"abc"}"#;
        assert!(matches!(
            TelegramAction::from_json(s),
            Err(ActionConfigError::BadChatId(_))
        ));
    }

    #[test]
    fn round_trips_via_to_json_from_json() {
        let a = TelegramAction {
            action: Action::InviteLink,
            target_chat_id: -1001,
            welcome_message: Some("hi".into()),
            require_age_over_18: false,
        };
        let s = a.to_json();
        let b = TelegramAction::from_json(&s).unwrap();
        assert_eq!(a, b);
    }
}
