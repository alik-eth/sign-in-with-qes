# syntax=docker/dockerfile:1.6
FROM rust:1.81-slim AS builder
WORKDIR /work
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN --mount=type=cache,target=/work/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build -p bot-discord --release && \
    cp target/release/bot-discord /usr/local/bin/bot-discord

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/bot-discord /usr/local/bin/bot-discord
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/bot-discord"]
