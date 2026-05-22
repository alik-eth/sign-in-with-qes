//! Email delivery — the [`EmailSender`] trait and its dev-mode logger.
//!
//! 2b introduces operator sign-in by emailed magic link. The delivery
//! mechanism is abstracted behind [`EmailSender`] so a real SMTP backend
//! can be dropped in later; 2b ships only [`DevLogSender`], which logs the
//! link instead of sending it.

use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::ApiError;

/// Delivers transactional emails — currently only the operator sign-in
/// magic link. Object-safe (`&dyn EmailSender`) via `async-trait`.
#[async_trait]
pub trait EmailSender: Send + Sync {
    /// Deliver a magic-link sign-in email to `email`, pointing at `link`.
    async fn send_magic_link(&self, email: &str, link: &str) -> Result<(), ApiError>;
}

/// Dev-mode [`EmailSender`]: never sends a real email — it logs the magic
/// link via `tracing::info!` so a developer (or an e2e harness) can read it
/// from the server output.
///
/// [`DevLogSender::new`] logs only; [`DevLogSender::capturing`] additionally
/// records each link as `"{email}|{link}"` so a test can assert on it. A
/// real SMTP `EmailSender` is out of scope for 2b.
#[derive(Debug, Default)]
pub struct DevLogSender {
    /// When `Some`, every sent link is also stored as `"{email}|{link}"`.
    sink: Option<Mutex<Vec<String>>>,
}

impl DevLogSender {
    /// A logging-only dev sender.
    pub fn new() -> Self {
        Self::default()
    }

    /// A dev sender that logs *and* records every link, for test assertions.
    pub fn capturing() -> Self {
        Self {
            sink: Some(Mutex::new(Vec::new())),
        }
    }

    /// The `"{email}|{link}"` records captured so far — empty unless this
    /// sender was built with [`DevLogSender::capturing`].
    pub fn captured(&self) -> Vec<String> {
        match &self.sink {
            Some(sink) => sink.lock().expect("DevLogSender sink poisoned").clone(),
            None => Vec::new(),
        }
    }
}

#[async_trait]
impl EmailSender for DevLogSender {
    async fn send_magic_link(&self, email: &str, link: &str) -> Result<(), ApiError> {
        tracing::info!("DEV email — magic link for {email}: {link}");
        if let Some(sink) = &self.sink {
            sink.lock()
                .expect("DevLogSender sink poisoned")
                .push(format!("{email}|{link}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A capturing [`DevLogSender`] records every magic link it is asked to
    /// "send" as `"{email}|{link}"`, and reports success.
    #[tokio::test]
    async fn dev_sender_records_the_link() {
        let sender = DevLogSender::capturing();
        sender
            .send_magic_link(
                "op@example.com",
                "https://idp/dashboard/auth/callback?token=abc",
            )
            .await
            .unwrap();
        assert_eq!(
            sender.captured(),
            vec![
                "op@example.com|https://idp/dashboard/auth/callback?token=abc".to_string(),
            ],
        );
    }

    /// A non-capturing [`DevLogSender`] still succeeds, but records nothing.
    #[tokio::test]
    async fn plain_dev_sender_captures_nothing() {
        let sender = DevLogSender::new();
        sender
            .send_magic_link("op@example.com", "https://idp/link")
            .await
            .unwrap();
        assert!(sender.captured().is_empty());
    }
}
