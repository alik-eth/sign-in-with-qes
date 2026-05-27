//! teloxide Dispatcher wiring.
//!
//! The dispatcher is built once at startup. The handler tree splits into
//! - simple command branch (verify/status/revoke — no FSM state)
//! - dialogue-scoped branches for /configure + /here + DM steps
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

/// /configure + /here — these two commands feed the FSM and need a `ConfigureDialogue`
/// from the dialogue::enter scope, so they live under the dialogue branch (separate
/// from the simple `Cmd` enum to keep its handler signature unchanged).
#[derive(teloxide::macros::BotCommands, Clone)]
#[command(rename_rule = "lowercase")]
enum ConfigureCmd {
    Configure,
    Here,
}

fn handler() -> UpdateHandler<anyhow::Error> {
    use teloxide::dispatching::dialogue;
    use teloxide::dispatching::HandlerExt;

    // Simple commands: verify/status/revoke. No FSM state read.
    let cmd_branch = dptree::entry()
        .filter_command::<crate::commands::Cmd>()
        .endpoint(crate::commands::handle);

    // /configure and /here: parsed by their own command enum so that misparses
    // of /verify/etc don't accidentally land here. Both need dialogue state.
    let configure_cmd_branch = dptree::entry()
        .filter_command::<ConfigureCmd>()
        .endpoint(
            |bot: Bot,
             msg: Message,
             deps: AppDeps,
             dialogue: crate::dialogue::ConfigureDialogue,
             state: crate::dialogue::ConfigureState,
             cmd: ConfigureCmd| async move {
                match cmd {
                    ConfigureCmd::Configure => {
                        crate::dialogue::start_configure(bot, msg, deps, dialogue).await
                    }
                    ConfigureCmd::Here => crate::dialogue::here(bot, msg, deps, dialogue, state).await,
                }
            },
        );

    // Catch-all for DMs: drives all the AwaitingX states.
    let dm_branch = dptree::endpoint(crate::dialogue::on_dm);

    // dialogue::enter injects `ConfigureDialogue` and `ConfigureState` into deps.
    let with_dialogue = dialogue::enter::<Update, InMemStorage<ConfigureState>, ConfigureState, _>()
        .branch(Update::filter_message().branch(configure_cmd_branch))
        .branch(Update::filter_message().branch(dm_branch));

    dptree::entry()
        .branch(Update::filter_message().branch(cmd_branch))
        .branch(with_dialogue)
}
