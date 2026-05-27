//! apps/bot-discord — Sign in with QES for Discord guilds.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    tracing::info!("bot-discord scaffold up");
    Ok(())
}
