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

    tracing::info!("scaffold-only — Task 10 wires real state");
    return Ok(());

    #[allow(unreachable_code)]
    {
        // Keep `http::router` reachable to dead_code analysis without invoking it
        // with a diverging expression. Task 10 wires real CallbackState.
        let _router_fn = http::router;
        Ok(())
    }
}
