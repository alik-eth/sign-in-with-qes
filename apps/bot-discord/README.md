# bot-discord

Sign in with QES — Discord bot.

## Local dev

Set env vars:
- `DISCORD_BOT_TOKEN` — bot token from the Developer Portal
- `DISCORD_APPLICATION_ID` — application ID from the Developer Portal
- `DISCORD_PUBLIC_KEY` — Ed25519 public key, hex (from Developer Portal)
- `SIWQ_IDP_BASE_URL` — running apps/api
- `SIWQ_BOTS_DB_PATH` — path to SQLite file (e.g. `./bot.db`)
- `SIWQ_BOTS_SECRET_KEY` — 64-hex chars (32 bytes)
- `BOT_PUBLIC_BASE_URL` — your reachable URL (ngrok for local dev)

Run: `cargo run -p bot-discord`

## Deploy to fly.io

```sh
fly secrets set \
  DISCORD_BOT_TOKEN=... \
  DISCORD_APPLICATION_ID=... \
  DISCORD_PUBLIC_KEY=... \
  SIWQ_IDP_BASE_URL=https://your-idp.example \
  SIWQ_BOTS_SECRET_KEY=... \
  BOT_PUBLIC_BASE_URL=https://siwq-discord-bot.fly.dev
fly volumes create siwq_bots_data --size 1
fly deploy
```

## One-time post-deploy step

In the Discord Developer Portal:
1. Navigate to your application → General Information.
2. Set "Interactions Endpoint URL" to `https://siwq-discord-bot.fly.dev/discord/interactions`.
3. Click Save. Discord sends a PING immediately and expects PONG within ~2s. If the endpoint is live, save succeeds. If it fails, your bot probably isn't responding to the webhook — check fly logs.

## Smoke test runbook (manual, before shipping)

1. Create a test Discord application via the Developer Portal; copy App ID, Public Key, Bot Token.
2. Build an OAuth2 invite URL with scopes `bot + applications.commands` and `Manage Roles` permission.
3. Invite the bot to a test guild.
4. Move the bot's auto-created role ABOVE the role you intend to grant (Server Settings → Roles).
5. Deploy to fly (or local + ngrok with `BOT_PUBLIC_BASE_URL=https://your-tunnel.ngrok.io`).
6. Set the "Interactions Endpoint URL" as above.
7. Run `/configure` in the guild. Submit the modal with real OIDC client credentials and a test role ID.
8. Bot replies with the redirect_uri. Register it with your IdP's OIDC client.
9. From a second test account, run `/verify`. Click the inline button. Complete OIDC.
10. Confirm the role is granted on the second account.

## Known limitations

- No verification expiry: rows persist; admin must manually delete to force re-verify.
- No JWKS rotation refresh: bot must be restarted if IdP rotates signing keys.
- No graceful SIGTERM shutdown; fly's SIGTERM hard-kills in-flight callbacks.

## Architecture

Single binary, axum router:
- `POST /discord/interactions` — Ed25519-verified interaction receiver.
- `GET /callback/{install_id}` — OIDC redirect handler.
- `GET /healthz` — fly health check.

Interactions are request/response (3-second Discord deadline); no background dispatcher. Per-route axum state. SQLite via `siwq-rp::storage::sqlite::SqliteStorage` on `/data` fly volume.

See `docs/superpowers/specs/2026-05-27-4c-apps-bot-discord-design.md` for full design.
