//! /configure dialogue FSM. Expanded in Task 9.

use serde::{Deserialize, Serialize};

#[allow(dead_code)]
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub enum ConfigureState {
    #[default]
    Idle,
}
