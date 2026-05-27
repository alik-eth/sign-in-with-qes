//! teloxide Dispatcher wiring.
//!
//! The dispatcher is built once at startup. The handler tree splits into
//! - simple command branch (verify/status/revoke — no FSM state)
//! - /configure + /here command branch (FSM-driving)
//! - DM catch-all branch (drives all AwaitingX states)
//!
//! All three FSM-touching branches take `Arc<InMemStorage<ConfigureState>>`
//! directly rather than going through `dialogue::enter` — `dialogue::enter`
//! would key state by `Message::chat.id`, but the three FSM-touching chats
//! (lobby group, admin DM, target chat) have different chat ids. Each handler
//! reconstructs the per-user `Dialogue` from the shared storage internally,
//! keyed by the invoking user's id. See `dialogue::user_dialogue`.
//!
//! Task 10 wires this from `main` with real env-driven dependencies.

use crate::dialogue::ConfigureState;
use siwq_rp::BotCore;
use std::sync::Arc;
use teloxide::dispatching::dialogue::InMemStorage;
use teloxide::dispatching::{DefaultKey, Dispatcher, UpdateFilterExt, UpdateHandler};
use teloxide::prelude::*;

#[derive(Clone)]
pub struct AppDeps {
    pub core: Arc<BotCore>,
    pub runtime: siwq_rp::config::BotsRuntime,
    pub public_base_url: String,
}

#[allow(dead_code)]
pub fn build_dispatcher(bot: Bot, deps: AppDeps) -> Dispatcher<Bot, anyhow::Error, DefaultKey> {
    Dispatcher::builder(bot, handler())
        .dependencies(dptree::deps![
            deps,
            InMemStorage::<ConfigureState>::new()
        ])
        .enable_ctrlc_handler()
        .build()
}

/// /configure + /here — these two commands feed the FSM. Parsed by a private
/// command enum so that misparses of /verify/etc don't accidentally land here.
#[derive(teloxide::macros::BotCommands, Clone)]
#[command(rename_rule = "lowercase")]
enum ConfigureCmd {
    Configure,
    Here,
}

fn handler() -> UpdateHandler<anyhow::Error> {
    use teloxide::dispatching::HandlerExt;

    // Simple commands: verify/status/revoke. No FSM state read.
    let cmd_branch = dptree::entry()
        .filter_command::<crate::commands::Cmd>()
        .endpoint(crate::commands::handle);

    // /configure and /here: each handler constructs its own per-user Dialogue
    // from the shared Arc<InMemStorage<ConfigureState>>.
    let configure_cmd_branch = dptree::entry()
        .filter_command::<ConfigureCmd>()
        .endpoint(
            |bot: Bot,
             msg: Message,
             deps: AppDeps,
             storage: Arc<InMemStorage<ConfigureState>>,
             cmd: ConfigureCmd| async move {
                match cmd {
                    ConfigureCmd::Configure => {
                        crate::dialogue::start_configure(bot, msg, deps, storage).await
                    }
                    ConfigureCmd::Here => crate::dialogue::here(bot, msg, deps, storage).await,
                }
            },
        );

    // Catch-all for DMs: drives all the AwaitingX states.
    let dm_branch = dptree::endpoint(
        |bot: Bot, msg: Message, deps: AppDeps, storage: Arc<InMemStorage<ConfigureState>>| async move {
            crate::dialogue::on_dm(bot, msg, deps, storage).await
        },
    );

    dptree::entry()
        .branch(Update::filter_message().branch(cmd_branch))
        .branch(Update::filter_message().branch(configure_cmd_branch))
        .branch(Update::filter_message().branch(dm_branch))
}
