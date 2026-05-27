//! apps/bot-discord — Sign in with QES for Discord guilds.

use bot_discord::http;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    let app = http::router();

    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    tracing::info!(bind = %bind, "bot-discord listening");

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
