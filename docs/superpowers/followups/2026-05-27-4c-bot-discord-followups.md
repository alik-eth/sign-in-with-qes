# 4c bot-discord — post-ship follow-ups

Non-blocking items surfaced by the final whole-project review of `apps/bot-discord` (commits `5bd7907..cc11b2e`). None gate deployment; file each as its own focused task when picked up.

## Code hygiene

1. **Strip stale `#![allow(dead_code)]`.** All 10 modules in `apps/bot-discord/src/` (`action`, `action_config`, `commands`, `dispatch`, `dm`, `errors`, `modal`, `registrar`, `signature`, `view`) carry the attribute from scaffold days. Every module now has live consumers — verified by the final reviewer that removal still passes `cargo clippy -p bot-discord --all-targets -- -D warnings`.

2. **Drop unused dependencies.** `apps/bot-discord/Cargo.toml` lists `reqwest` and `twilight-util` but neither is imported anywhere in `src/` or `tests/`. `url` is only used in `tests/integration.rs` — move from `[dependencies]` to `[dev-dependencies]`.

## Spec gaps (deferred enhancements)

3. **Expand `/status` output.** Currently shows `client_id` + `redirect_uri`. Spec (`docs/superpowers/specs/2026-05-27-4c-apps-bot-discord-design.md` lines 220-225) also asks for: `require_age_over_18`, presence-of-welcome-message, resolved role name (via `http.role(guild_id, role_id)`). Touch: `apps/bot-discord/src/dispatch.rs::handle_status`.

4. **Render `/verify` deep-link as a Discord Link Button.** Spec lines 79-80 want a button component (`type=2`, `style=5`); current `ephemeral_with_link` concatenates the bare URL into message content. Discord auto-linkifies, so UX is fine today — but button form is more idiomatic and matches the spec. Touch: `apps/bot-discord/src/dispatch.rs::ephemeral_with_link`.

5. **`/revoke` should remove the previously-granted Discord role.** Currently `/revoke` only deletes the verification row in storage; the role remains assigned. Either auto-remove via `http.remove_guild_member_role` or document the limitation prominently. Touch: `apps/bot-discord/src/dispatch.rs::handle_revoke`.

## Docs

6. **Document `/revoke` in README.** Task 9 implemented it, but `apps/bot-discord/README.md` is silent. Add a one-liner under "Smoke test runbook" or a new "Commands" section: `/revoke [user]` — admin-only, defaults to caller. Note the role-not-removed caveat (item 5).

## Tests

7. **Add Cache-Control regression test on callback responses.** No integration test asserts the `Cache-Control: no-store, no-cache, must-revalidate` + `Pragma: no-cache` headers. If the `html()` helper is ever refactored away, the headers could silently drop and we'd miss it. Add the assertion to `callback_happy_path_grants_role` and `callback_age_required_but_absent_does_not_grant_role` in `apps/bot-discord/tests/integration.rs`.

8. **Either exercise or remove `Captures.grant_role_should_403`.** The field is dead in `tests/integration.rs` — no test exercises the role-grant-403 callback path. Wire a 4th test ("role grant 403 → render_internal_error('Verified, but role grant failed.')") or drop the field.

---

## Real Diia QES adult-path support (deferred)

10. **UNZR OID mismatch between synthetic fixture and real Diia.** The verifier circuits v18 / v19 pin OID `1.2.804.2.1.1.1.11.1.4.5.1` (UA state-attribute arc, slot `.5.1`); real Diia QES encodes UNZR under `1.2.804.2.1.1.1.11.1.4.11.1` (slot `.11.1`). One byte differs in the 14-byte OID DER (`05` → `0b` at offset 12). Affects: `crates/p7s/src/witness.rs::UA_UNZR_OID_DER`, `crates/p7s/src/bin/gen_anchor_a_fixture.rs`, `crates/longfellow/src/p7s_zk/parser.rs`. Requires: (a) flip the constant, (b) regenerate UNZR-bearing fixtures, (c) rebuild the v18 / v19 circuits with the new OID in the assertion table, (d) refresh committed proving/verifying keys, (e) re-run the adulthood-flow test suite end-to-end against a real Diia-signed sample. Non-adult flows (v16 / v17) are unaffected and verify real Diia today.

11. **Anchor at Ukrainian CCA root instead of DIIA QTSP intermediate.** Current `apps/api/src/trust.rs::embedded_default` anchors directly at DIIA QTSP `UA-43395033-2311` and `UA-43395033-2503` — bypasses the upstream Ministry of Digital Transformation CCA root. Fetch the CCA cert (`UA-43220851-256` / `UA-43220851-2503` per the DIIA bundle's `issuer=` fields), re-anchor at CCA, move the two DIIA QTSP certs to the `intermediates` slot. Cleaner audit trail; tracks DIIA's rotation cadence more durably. Bundle URL: `http://ca.diia.gov.ua/uploads/certificates/diia_ecdsa.p7b` (DIIA QTSPs only); CCA root from `https://czo.gov.ua/`.

12. **Wire a real SMTP backend for operator magic-link sign-in.** Today `apps/api/src/email.rs` ships only `DevLogSender`, which prints the link to `tracing::info!` — usable solo via `fly logs --app siwq-api | grep "magic link"`, but blocks any non-root operator from self-service sign-in. Implement a `SmtpSender` (or Postmark / SES) impl of the `EmailSender` trait, wire it behind a `SIWQ_EMAIL_PROVIDER` env switch with sensible production defaults.

## Carried over from before 4c (4b pre-ship)

9. **`apps/bot-telegram` deploy hygiene.** Same gaps the 4c plan caught:
   - Add `apps/bot-telegram/.dockerignore` (mirror 4c's: `target/`, `.git/`, `*.db`, `*.env*`).
   - Add `min_machines_running = 1` + `auto_stop_machines = "off"` to `apps/bot-telegram/fly.toml` `[[services]]` block. Telegram webhook can tolerate cold start more than Discord (no 3s deadline), but consistency with 4c is worth it.
