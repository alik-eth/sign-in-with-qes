# syntax=docker/dockerfile:1.6
#
# Build:
#   docker build -f apps/bot-telegram/Dockerfile -t siwq-bot-telegram:latest .
# Run:
#   docker run --rm -p 8080:8080 \
#     -e TELOXIDE_TOKEN=... \
#     -e TELEGRAM_WEBHOOK_SECRET=... \
#     -e BOT_PUBLIC_BASE_URL=https://bot.example/ \
#     -e SIWQ_IDP_BASE_URL=https://idp.example/ \
#     -e SIWQ_BOTS_DB_PATH=/data/siwq-bots.db \
#     -e SIWQ_BOTS_SECRET_KEY=$(openssl rand -hex 32) \
#     -v $PWD/data:/data \
#     siwq-bot-telegram:latest

FROM rust:1.81-slim AS builder
WORKDIR /work
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN --mount=type=cache,target=/work/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build -p bot-telegram --release \
    && cp target/release/bot-telegram /usr/local/bin/bot-telegram

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/bot-telegram /usr/local/bin/bot-telegram
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/bot-telegram"]
