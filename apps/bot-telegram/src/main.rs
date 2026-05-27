//! apps/bot-telegram — Sign in with QES for Telegram groups.

mod action;
mod action_config;
mod commands;
mod dialogue;
mod dispatch;
mod errors;
mod handlers;
mod http;
mod view;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_telegram=info,siwq_rp=info".into()),
        )
        .init();

    // Real wiring lands in Task 10 (env-driven BotCore + Bot construction,
    // CallbackState + WebhookState + dispatcher spawn). For now we early-return
    // so the binary builds; unit/integration tests drive the handlers directly
    // via axum::oneshot, bypassing main.
    tracing::info!("scaffold-only — real wiring lands in Task 10");
    Ok(())
}
