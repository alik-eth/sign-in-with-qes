# syntax=docker/dockerfile:1.6
FROM rust:1.85-slim AS builder
WORKDIR /work
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN --mount=type=cache,target=/work/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build -p siwq-api --release \
    && cp target/release/siwq-api /usr/local/bin/siwq-api

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY --from=builder /usr/local/bin/siwq-api /usr/local/bin/siwq-api
COPY apps/web/dist        /srv/apps/web/dist
COPY apps/dashboard/dist  /srv/apps/dashboard/dist
COPY apps/api/trusted     /srv/apps/api/trusted
COPY apps/api/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
