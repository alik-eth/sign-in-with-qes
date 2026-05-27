//! apps/bot-discord — Sign in with QES for Discord guilds.
//!
//! Reads config from the environment, wires up `BotCore` over SQLite, builds
//! the axum router, and serves it. Slash commands are (re-)registered on
//! every boot (Discord's bulk-overwrite endpoint is idempotent).

use anyhow::Context;
use bot_discord::dispatch::AppDeps;
use bot_discord::handlers::callback::CallbackState;
use bot_discord::handlers::interactions::InteractionState;
use bot_discord::{http, registrar, signature};
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig};
use siwq_rp::storage::sqlite::SqliteStorage;
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::Id;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    let bot_token = std::env::var("DISCORD_BOT_TOKEN").context("DISCORD_BOT_TOKEN missing")?;
    let app_id_str =
        std::env::var("DISCORD_APPLICATION_ID").context("DISCORD_APPLICATION_ID missing")?;
    let public_key_hex =
        std::env::var("DISCORD_PUBLIC_KEY").context("DISCORD_PUBLIC_KEY missing")?;
    let public_base_url =
        std::env::var("BOT_PUBLIC_BASE_URL").context("BOT_PUBLIC_BASE_URL missing")?;
    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());

    let app_id: u64 = app_id_str
        .parse()
        .context("DISCORD_APPLICATION_ID is not a u64")?;
    let public_key =
        signature::parse_public_key(&public_key_hex).context("DISCORD_PUBLIC_KEY parse")?;

    let rt = BotsRuntime::from_env().context("BotsRuntime::from_env")?;
    let storage: Arc<dyn siwq_rp::storage::Storage> = Arc::new(
        SqliteStorage::open(&rt.db_path)
            .await
            .context("SqliteStorage::open")?,
    );
    let core = Arc::new(
        BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage)
            .await
            .context("BotCore::new")?,
    );

    let http_client = Arc::new(Client::new(bot_token));

    // Register slash commands (idempotent bulk overwrite).
    registrar::register_all(&http_client, Id::new(app_id))
        .await
        .context("register_all")?;

    let deps = AppDeps {
        core: core.clone(),
        runtime: rt,
        http: http_client.clone(),
        public_base_url,
    };
    let cb_state = CallbackState {
        core,
        http: http_client,
    };
    let int_state = InteractionState {
        deps,
        public_key,
    };

    let app = http::router(cb_state, int_state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(bind = %bind, "bot-discord listening");
    axum::serve(listener, app).await?;
    Ok(())
}
