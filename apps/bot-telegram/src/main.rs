//! apps/bot-telegram — Sign in with QES for Telegram groups.
//!
//! Startup flow:
//! 1. Read env -> [`BotsRuntime`], plus webhook-specific env (TELEGRAM_WEBHOOK_SECRET,
//!    BOT_PUBLIC_BASE_URL, BOT_BIND_ADDR).
//! 2. Open SQLite storage, construct [`BotCore`] (this performs OIDC discovery).
//! 3. Construct teloxide [`Bot`] from env. Call `setWebhook` with our secret URL
//!    and secret header.
//! 4. Build the axum router (callback + healthz + webhook), bind the bind address.
//! 5. Spawn the teloxide [`Dispatcher`] driven by a custom mpsc-backed
//!    [`UpdateListener`]; the webhook handler feeds it via the channel.
//! 6. `axum::serve` blocks. Ctrl-C teloxide handler triggers dispatcher shutdown.
//!
//! Dispatcher driving uses **Path B** (mpsc bridge + custom `StatefulListener`):
//! we keep our own `/telegram/webhook/{secret}` route (it does URL-path + header
//! secret double-check + JSON parsing + tracing), forward the parsed
//! [`teloxide::types::Update`] across an mpsc channel, and wrap the receiver in
//! `teloxide::update_listeners::StatefulListener`. See Task 10 notes in the PR.

use anyhow::Context;
use bot_telegram::{dispatch, handlers, http};
use futures::stream::StreamExt;
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig};
use siwq_rp::storage::sqlite::SqliteStorage;
use std::convert::Infallible;
use std::sync::Arc;
use teloxide::stop::{mk_stop_token, StopToken};
use teloxide::types::AllowedUpdate;
use teloxide::update_listeners::StatefulListener;
use teloxide::Bot;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_telegram=info,siwq_rp=info".into()),
        )
        .init();

    let webhook_url_secret = std::env::var("TELEGRAM_WEBHOOK_SECRET")
        .context("TELEGRAM_WEBHOOK_SECRET missing")?;
    let public_base_url = std::env::var("BOT_PUBLIC_BASE_URL")
        .context("BOT_PUBLIC_BASE_URL missing")?;
    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());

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

    let bot = Bot::from_env();
    let webhook_url = format!("{public_base_url}/telegram/webhook/{webhook_url_secret}");
    {
        use teloxide::payloads::SetWebhookSetters;
        use teloxide::prelude::Requester;
        let parsed_url: url::Url = webhook_url
            .parse()
            .context("BOT_PUBLIC_BASE_URL is not a valid URL")?;
        bot.set_webhook(parsed_url)
            .secret_token(webhook_url_secret.clone())
            .await
            .context("setWebhook")?;
    }

    let deps = dispatch::AppDeps {
        core: core.clone(),
        runtime: rt,
        public_base_url,
    };

    // Channel from webhook handler -> dispatcher's update listener.
    let (tx, rx) = mpsc::channel::<teloxide::types::Update>(64);

    // Build the custom mpsc-backed UpdateListener via StatefulListener.
    let (stop_token, stop_flag) = mk_stop_token();
    let listener_state = ListenerState {
        rx: Some(rx),
        stop_token: stop_token.clone(),
    };
    let update_listener = StatefulListener::new(
        listener_state,
        |st: &mut ListenerState| {
            let rx = st
                .rx
                .take()
                .expect("StatefulListener stream factory invoked twice");
            ReceiverStream::new(rx).map(Ok::<_, Infallible>)
        },
        |st: &mut ListenerState| st.stop_token.clone(),
    );

    // Build the dispatcher and drive it in a background task.
    let mut dispatcher = dispatch::build_dispatcher(bot.clone(), deps);
    let dispatcher_handle = tokio::spawn(async move {
        use teloxide::error_handlers::LoggingErrorHandler;
        dispatcher
            .dispatch_with_listener(
                update_listener,
                LoggingErrorHandler::with_custom_text("bot-telegram dispatcher error"),
            )
            .await;
    });

    let cb_state = handlers::callback::CallbackState {
        core: core.clone(),
        bot: bot.clone(),
    };
    let wh_state = handlers::webhook::WebhookState {
        expected_secret: webhook_url_secret.clone().into(),
        expected_header_secret: webhook_url_secret.into(),
        tx,
    };

    let app = http::router(cb_state, wh_state);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .with_context(|| format!("bind {bind}"))?;
    tracing::info!(bind = %bind, "bot-telegram listening");

    // Drive the HTTP server. When axum::serve returns (e.g. Ctrl-C), stop the
    // dispatcher and wait for it to drain.
    let serve_result = axum::serve(listener, app).await;
    stop_token.stop();
    drop(stop_flag); // listener stops independently via the StopFlag wired in.
    let _ = dispatcher_handle.await;
    serve_result.context("axum::serve")?;
    Ok(())
}

/// Mutable state owned by the custom [`StatefulListener`].
///
/// `rx` is taken on the first call to the stream factory; teloxide's
/// dispatcher invokes the factory once. `stop_token` is cloned out on each
/// `stop_token()` call.
struct ListenerState {
    rx: Option<mpsc::Receiver<teloxide::types::Update>>,
    stop_token: StopToken,
}

/// Suppress the unused-`AllowedUpdate`-import warning when the hint variant
/// is not wired (we don't override `hint_allowed_updates`).
#[allow(dead_code)]
fn _allowed_updates_marker(_a: AllowedUpdate) {}
