//! Discord `/configure` MODAL (type 9) response + submit parser.
//!
//! `/configure` is an admin-only slash command. Rather than driving an
//! FSM via DM (as the Telegram bot does), Discord lets us pop a single
//! modal with five text inputs. The bot returns a type-9 interaction
//! response carrying the modal definition; when the user clicks
//! "Submit", Discord sends back a type-5 MODAL_SUBMIT interaction whose
//! `data.components` we parse into a `ConfigureForm`.

#![allow(dead_code)] // Consumed by dispatch.rs (this same task).

use serde_json::{json, Value};

pub const CONFIGURE_MODAL_CUSTOM_ID: &str = "configure-submit";

pub const FIELD_CLIENT_ID: &str = "client_id";
pub const FIELD_CLIENT_SECRET: &str = "client_secret";
pub const FIELD_ROLE_ID: &str = "role_id";
pub const FIELD_WELCOME: &str = "welcome";
pub const FIELD_REQUIRE_AGE: &str = "require_age";

/// Type-9 (MODAL) interaction-response JSON for the `/configure` slash
/// command. Discord wraps every text input in its own Action Row.
pub fn configure_modal_response() -> Value {
    json!({
        "type": 9,
        "data": {
            "custom_id": CONFIGURE_MODAL_CUSTOM_ID,
            "title": "Configure Sign in with QES",
            "components": [
                {
                    "type": 1,
                    "components": [{
                        "type": 4,
                        "custom_id": FIELD_CLIENT_ID,
                        "label": "OIDC client_id",
                        "style": 1,
                        "required": true,
                        "max_length": 200,
                    }],
                },
                {
                    "type": 1,
                    "components": [{
                        "type": 4,
                        "custom_id": FIELD_CLIENT_SECRET,
                        "label": "OIDC client_secret",
                        "style": 1,
                        "required": true,
                        "max_length": 400,
                    }],
                },
                {
                    "type": 1,
                    "components": [{
                        "type": 4,
                        "custom_id": FIELD_ROLE_ID,
                        "label": "Role ID to grant on success",
                        "style": 1,
                        "required": true,
                        "max_length": 32,
                    }],
                },
                {
                    "type": 1,
                    "components": [{
                        "type": 4,
                        "custom_id": FIELD_WELCOME,
                        "label": "Welcome message (optional)",
                        "style": 2,
                        "required": false,
                        "max_length": 1000,
                    }],
                },
                {
                    "type": 1,
                    "components": [{
                        "type": 4,
                        "custom_id": FIELD_REQUIRE_AGE,
                        "label": "Require age over 18? (yes/no)",
                        "style": 1,
                        "required": true,
                        "max_length": 8,
                    }],
                },
            ],
        }
    })
}

/// Parsed `/configure` submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureForm {
    pub client_id: String,
    pub client_secret: String,
    pub role_id: String,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModalParseError {
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("malformed modal submit payload")]
    Malformed,
}

/// Walk `interaction.data.components[*].components[0]` extracting each
/// `custom_id` → `value` pair, then map them onto a `ConfigureForm`.
pub fn parse_modal_submit(data: &Value) -> Result<ConfigureForm, ModalParseError> {
    let rows = data
        .get("components")
        .and_then(|v| v.as_array())
        .ok_or(ModalParseError::Malformed)?;

    let mut client_id: Option<String> = None;
    let mut client_secret: Option<String> = None;
    let mut role_id: Option<String> = None;
    let mut welcome: Option<String> = None;
    let mut require_age_raw: Option<String> = None;

    for row in rows {
        let inner = row
            .get("components")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .ok_or(ModalParseError::Malformed)?;
        let cid = inner
            .get("custom_id")
            .and_then(|v| v.as_str())
            .ok_or(ModalParseError::Malformed)?;
        let val = inner
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match cid {
            FIELD_CLIENT_ID => client_id = Some(val),
            FIELD_CLIENT_SECRET => client_secret = Some(val),
            FIELD_ROLE_ID => role_id = Some(val),
            FIELD_WELCOME => welcome = Some(val),
            FIELD_REQUIRE_AGE => require_age_raw = Some(val),
            _ => {} // ignore unknown custom_ids
        }
    }

    let client_id = client_id
        .filter(|s| !s.trim().is_empty())
        .ok_or(ModalParseError::MissingField(FIELD_CLIENT_ID))?;
    let client_secret = client_secret
        .filter(|s| !s.trim().is_empty())
        .ok_or(ModalParseError::MissingField(FIELD_CLIENT_SECRET))?;
    let role_id = role_id
        .filter(|s| !s.trim().is_empty())
        .ok_or(ModalParseError::MissingField(FIELD_ROLE_ID))?;
    let welcome_message = welcome.and_then(|s| {
        let t = s.trim();
        if t.is_empty() { None } else { Some(t.to_string()) }
    });
    let require_raw =
        require_age_raw.ok_or(ModalParseError::MissingField(FIELD_REQUIRE_AGE))?;
    let require_age_over_18 =
        matches!(require_raw.trim().to_lowercase().as_str(), "yes" | "y" | "true");

    Ok(ConfigureForm {
        client_id: client_id.trim().to_string(),
        client_secret: client_secret.trim().to_string(),
        role_id: role_id.trim().to_string(),
        welcome_message,
        require_age_over_18,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submit_payload(
        client_id: &str,
        client_secret: &str,
        role_id: &str,
        welcome: &str,
        require_age: &str,
    ) -> Value {
        json!({
            "custom_id": CONFIGURE_MODAL_CUSTOM_ID,
            "components": [
                { "type": 1, "components": [{ "type": 4, "custom_id": FIELD_CLIENT_ID, "value": client_id }] },
                { "type": 1, "components": [{ "type": 4, "custom_id": FIELD_CLIENT_SECRET, "value": client_secret }] },
                { "type": 1, "components": [{ "type": 4, "custom_id": FIELD_ROLE_ID, "value": role_id }] },
                { "type": 1, "components": [{ "type": 4, "custom_id": FIELD_WELCOME, "value": welcome }] },
                { "type": 1, "components": [{ "type": 4, "custom_id": FIELD_REQUIRE_AGE, "value": require_age }] },
            ]
        })
    }

    #[test]
    fn parses_full_payload() {
        let data = submit_payload("cid", "csec", "123456789", "hi all", "yes");
        let f = parse_modal_submit(&data).unwrap();
        assert_eq!(f.client_id, "cid");
        assert_eq!(f.client_secret, "csec");
        assert_eq!(f.role_id, "123456789");
        assert_eq!(f.welcome_message.as_deref(), Some("hi all"));
        assert!(f.require_age_over_18);
    }

    #[test]
    fn blank_welcome_becomes_none() {
        let data = submit_payload("cid", "csec", "1", "   ", "no");
        let f = parse_modal_submit(&data).unwrap();
        assert_eq!(f.welcome_message, None);
        assert!(!f.require_age_over_18);
    }

    #[test]
    fn yes_no_is_case_insensitive() {
        for v in ["YES", "Y", "TrUe", "yes", "y", "true"] {
            let data = submit_payload("cid", "csec", "1", "", v);
            assert!(parse_modal_submit(&data).unwrap().require_age_over_18, "{v}");
        }
        for v in ["no", "NO", "n", "false", "anything", ""] {
            let data = submit_payload("cid", "csec", "1", "", v);
            assert!(!parse_modal_submit(&data).unwrap().require_age_over_18, "{v}");
        }
    }

    #[test]
    fn rejects_missing_client_id() {
        let data = submit_payload("", "csec", "1", "", "yes");
        assert_eq!(
            parse_modal_submit(&data),
            Err(ModalParseError::MissingField(FIELD_CLIENT_ID))
        );
    }

    #[test]
    fn modal_response_has_expected_shape() {
        let v = configure_modal_response();
        assert_eq!(v["type"], 9);
        assert_eq!(v["data"]["custom_id"], CONFIGURE_MODAL_CUSTOM_ID);
        let rows = v["data"]["components"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        for row in rows {
            assert_eq!(row["type"], 1);
            let inner = row["components"].as_array().unwrap();
            assert_eq!(inner.len(), 1);
            assert_eq!(inner[0]["type"], 4);
        }
    }
}
