# bot-telegram — Sign in with QES for Telegram groups

A Telegram bot that gates a group on a QES (Qualified Electronic Signature)
OIDC proof. Group admins onboard via `/configure` in a DM; group members run
`/verify` and get a one-time invite link upon a successful eIDAS-QES
authentication.

This crate is the binary; the OIDC heavy lifting lives in
[`crates/siwq-rp`](../../crates/siwq-rp).

## Environment

| Variable                  | Required | Purpose                                                                                                  |
| ------------------------- | -------- | -------------------------------------------------------------------------------------------------------- |
| `TELOXIDE_TOKEN`          | yes      | Telegram Bot API token (from BotFather).                                                                 |
| `TELEGRAM_WEBHOOK_SECRET` | yes      | Shared secret used both in the webhook URL path AND in the `X-Telegram-Bot-Api-Secret-Token` header.     |
| `BOT_PUBLIC_BASE_URL`     | yes      | Public HTTPS base URL of this bot (e.g. `https://siwq-tg-bot.fly.dev`). `setWebhook` is called with this. |
| `BOT_BIND_ADDR`           | no       | TCP bind address. Default `0.0.0.0:8080`.                                                                |
| `SIWQ_IDP_BASE_URL`       | yes      | OIDC IdP discovery base URL. Must serve `/.well-known/openid-configuration`.                             |
| `SIWQ_BOTS_DB_PATH`       | yes      | SQLite file path for installs + verifications. Persist this across deploys.                              |
| `SIWQ_BOTS_SECRET_KEY`    | yes      | 32-byte hex AEAD key (`openssl rand -hex 32`). Used to wrap OIDC client secrets at rest.                 |
| `RUST_LOG`                | no       | tracing filter. Default `bot_telegram=info,siwq_rp=info`.                                                |

## Build and run locally

```bash
# 1. Generate the AEAD key once and keep it safe.
export SIWQ_BOTS_SECRET_KEY=$(openssl rand -hex 32)
export TELOXIDE_TOKEN=...
export TELEGRAM_WEBHOOK_SECRET=$(openssl rand -hex 16)
export BOT_PUBLIC_BASE_URL=https://your.tunnel.example
export SIWQ_IDP_BASE_URL=https://idp.example/
export SIWQ_BOTS_DB_PATH=/tmp/siwq-bots.db

# 2. Run.
cargo run -p bot-telegram --release
```

You almost certainly need an HTTPS tunnel (cloudflared / ngrok) — Telegram
refuses plain-HTTP webhooks.

## Deploy to fly.io

```bash
# One-time:
fly launch --copy-config --no-deploy            # uses apps/bot-telegram/fly.toml
fly volumes create siwq_bots_data --size 1 --region fra

# Set secrets (NOT in fly.toml):
fly secrets set TELOXIDE_TOKEN=...
fly secrets set TELEGRAM_WEBHOOK_SECRET=$(openssl rand -hex 16)
fly secrets set SIWQ_IDP_BASE_URL=https://idp.example/
fly secrets set SIWQ_BOTS_SECRET_KEY=$(openssl rand -hex 32)
fly secrets set BOT_PUBLIC_BASE_URL=https://siwq-tg-bot.fly.dev

# Ship:
fly deploy
```

`setWebhook` runs on every boot and is idempotent.

## Smoke-test runbook (post-deploy)

1. `curl -sf https://siwq-tg-bot.fly.dev/healthz` -> `ok`.
2. In a fresh Telegram group, add the bot as admin (Invite Users + Manage Chats).
3. DM the bot `/configure`. Walk through the FSM (paste the OIDC client id +
   secret + redirect URI, then `/here` from the target group).
4. From the target group, run `/verify`. The bot responds with an inline
   button containing the IdP deep link.
5. Complete the auth flow at the IdP. The browser lands on
   `/callback/{install_id}` which renders a success page containing your
   one-time, single-use, 1-hour invite link. The bot also DMs the link.
6. `/status` confirms the install row exists; `/revoke` clears your
   verification row.

## Known limitations

- **No retry / dead-letter for outbound Telegram calls.** A transient Bot API
  error on `createChatInviteLink` surfaces as a 500 to the user's browser and
  the verification row is still persisted (revocation is manual via
  `/revoke`).
- **Cookie / session not implemented on the callback page.** Re-loading the
  success page after the state has been consumed will show a 400. This is
  intentional: state tokens are single-use.
- **DM failures fall through silently** (treated as "user hasn't started the
  bot"). The invite link is always shown in the browser response, so the user
  is not blocked.
- **Adulthood claim parsing is opaque-JSON.** The bot only looks for a
  top-level `require_age_over_18: true` in the install's `action_config_json`.
  The token's `age_over_18` claim must arrive as a literal JSON boolean.

## Architecture (this crate only)

```
src/lib.rs                — module roots
src/main.rs               — binary entrypoint; env -> BotCore -> Bot -> Dispatcher + axum
src/dispatch.rs           — teloxide Dispatcher handler tree (commands + dialogue + DM fallback)
src/dialogue.rs           — /configure FSM (Idle -> AwaitingClientId -> ... -> ReadyForHere)
src/commands.rs           — /verify, /status, /revoke
src/handlers/callback.rs  — GET /callback/{install_id}?state=..&code=.. (OIDC RP-leg)
src/handlers/webhook.rs   — POST /telegram/webhook/{secret} (URL + header secret check)
src/handlers/health.rs    — GET /healthz
src/action.rs             — Telegram outbound: createChatInviteLink, sendMessage
src/action_config.rs      — typed wrapper for Install.action_config_json
src/view.rs               — server-rendered HTML for the callback responses
src/errors.rs             — user-facing failure strings
tests/integration.rs      — mock IdP + stub Telegram end-to-end coverage
```

Dispatcher driving uses a custom `StatefulListener` backed by a
`tokio::sync::mpsc::Receiver<Update>` that the webhook handler feeds. We
deliberately keep our own `/telegram/webhook/{secret}` route rather than
delegating to teloxide's `axum_to_router` because the latter doesn't expose
the dual-secret (URL-path + header) check we want.
