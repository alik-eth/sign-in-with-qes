//! teloxide Dispatcher wiring.
//!
//! The dispatcher is built once at startup. The handler tree is split into
//! - command branch (every command kind)
//! - dm-conversation branch (the /configure FSM, lands in Task 9)
//!
//! Tasks 8 and 9 attach their handlers; this task lays the skeleton.

use crate::dialogue::ConfigureState;
use siwq_rp::BotCore;
use std::sync::Arc;
use teloxide::dispatching::dialogue::InMemStorage;
use teloxide::dispatching::{DefaultKey, Dispatcher, UpdateFilterExt, UpdateHandler};
use teloxide::prelude::*;

#[allow(dead_code)]
#[derive(Clone)]
pub struct AppDeps {
    pub core: Arc<BotCore>,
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

fn handler() -> UpdateHandler<anyhow::Error> {
    // Task 8 attaches command handlers; Task 9 attaches the dialogue branch.
    // For now: a placeholder that logs every message.
    Update::filter_message().branch(dptree::endpoint(|msg: Message| async move {
        tracing::debug!(chat_id = %msg.chat.id, "received message");
        Ok::<(), anyhow::Error>(())
    }))
}
