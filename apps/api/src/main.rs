//! `siwq-api` binary entry point — a thin wrapper over [`siwq_api::run`].
//!
//! All logic lives in the `siwq_api` library crate so it can be exercised
//! by integration tests under `tests/`.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    siwq_api::run().await
}
