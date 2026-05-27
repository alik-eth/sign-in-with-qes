//! BotCoreError → user-facing strings. Two formatters.
//!
//! Security: `Storage(_)` and `MisconfiguredInstall { reason }` carry sql/AEAD
//! internals and MUST be flattened to a generic message. Only
//! `IdpRejected { kind }` carries a controlled short string from `siwq-rp`
//! and may be surfaced directly.

// Consumed by Task 6 (callback handler); silenced until then.
#![allow(dead_code)]

use siwq_rp::BotCoreError;

/// Short sentence safe to send as a Telegram message.
pub fn telegram_message(err: &BotCoreError) -> String {
    match err {
        BotCoreError::IdpRejected { kind } => format!("Verification failed: {kind}."),
        BotCoreError::State(_) | BotCoreError::Oidc(_) => {
            "Verification failed; the link may have expired or already been used. Run /verify again."
                .to_string()
        }
        BotCoreError::Storage(_) | BotCoreError::MisconfiguredInstall { .. } => {
            "Internal error. Contact your group admin.".to_string()
        }
    }
}

/// Same content as `telegram_message`, intended for the HTML callback page.
pub fn html_message(err: &BotCoreError) -> String {
    telegram_message(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use siwq_rp::BotCoreError;

    fn variants() -> Vec<BotCoreError> {
        vec![
            BotCoreError::IdpRejected {
                kind: "state install mismatch".into(),
            },
            BotCoreError::IdpRejected {
                kind: "state expired or already used".into(),
            },
            BotCoreError::MisconfiguredInstall {
                reason: "install missing".into(),
            },
            BotCoreError::Storage("sqlx panic".into()),
        ]
    }

    #[test]
    fn every_variant_renders_a_non_empty_string() {
        for v in variants() {
            assert!(!telegram_message(&v).is_empty(), "telegram_message empty for {v:?}");
            assert!(!html_message(&v).is_empty(), "html_message empty for {v:?}");
        }
    }

    #[test]
    fn formatters_never_leak_storage_internals() {
        let err = BotCoreError::Storage("sqlite at /data/siwq-bots.db: file is locked".into());
        let msg = telegram_message(&err);
        assert!(!msg.contains("/data/"));
        assert!(!msg.contains("sqlite"));
        assert!(!msg.contains("locked"));
    }

    #[test]
    fn formatters_never_leak_misconfigured_install_reason() {
        let err = BotCoreError::MisconfiguredInstall {
            reason: "aead decrypt failed: tag mismatch".into(),
        };
        let msg = telegram_message(&err);
        assert!(!msg.contains("aead"));
        assert!(!msg.contains("tag mismatch"));
    }

    #[test]
    fn idp_rejected_kind_is_surfaced_directly() {
        let err = BotCoreError::IdpRejected {
            kind: "state platform mismatch".into(),
        };
        let msg = telegram_message(&err);
        assert!(msg.contains("state platform mismatch"));
    }
}
