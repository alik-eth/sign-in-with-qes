/**
 * Client for the RP operator dashboard API (`/dashboard/*`).
 *
 * `apps/dashboard` is served by `siwq-api` at `/dashboard`, so every call here
 * is same-origin and the browser attaches the `HttpOnly` operator-session
 * cookie automatically. Routes and payload shapes mirror exactly
 * `apps/api/src/dashboard/{auth,clients,admin}.rs`.
 */

/** Root of the dashboard surface — every endpoint is below this prefix. */
const BASE = '/dashboard';

/** Lifecycle status of a relying party, as reviewed by an admin. */
export type ClientStatus = 'pending' | 'approved' | 'rejected';

/** A relying party owned by the calling operator (`GET /api/clients`). */
export interface Client {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  status: ClientStatus;
  logo_uri: string | null;
  rejection_reason: string | null;
  /** Whether the client is confidential (has a `client_secret`). */
  confidential: boolean;
}

/** A pending client in the cross-operator admin queue (`GET /api/admin/pending`). */
export interface PendingClient {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  logo_uri: string | null;
  operator_email: string;
  status: 'pending';
}

/** Result of creating a client — `client_secret` is present (once) for confidential clients. */
export interface CreatedClient {
  client_id: string;
  client_secret?: string;
}

/** Fields accepted by `POST /api/clients`. */
export interface CreateClientInput {
  client_name: string;
  redirect_uris: string[];
  confidential: boolean;
}

/** Fields accepted by `PATCH /api/clients/:id` — each independently optional. */
export interface PatchClientInput {
  client_name?: string;
  logo_uri?: string;
  redirect_uris?: string[];
}

/* ── transport helpers ─────────────────────────────────────────────────── */

/** Pull the `{ error }` message out of a failed `ApiError` JSON response. */
async function readError(res: Response): Promise<string> {
  const body = (await res.json().catch(() => null)) as { error?: string } | null;
  return body?.error || `request failed (HTTP ${res.status})`;
}

/** Parse a successful JSON response, or throw the API error message. */
async function jsonOrThrow<T>(res: Response): Promise<T> {
  if (!res.ok) throw new Error(await readError(res));
  return (await res.json()) as T;
}

/** A JSON-bodied request to the dashboard API. */
function send(path: string, method: string, body?: unknown): Promise<Response> {
  return fetch(`${BASE}${path}`, {
    method,
    headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/* ── operator auth ─────────────────────────────────────────────────────── */

/**
 * Request a magic-link sign-in email for `email`. Always resolves on a
 * well-formed request — the IdP never reveals whether the email was known.
 */
export async function requestMagicLink(email: string): Promise<void> {
  const res = await send('/auth/request', 'POST', { email });
  if (!res.ok) throw new Error(await readError(res));
}

/** The signed-in operator's email, or `null` when there is no valid session. */
export async function whoami(): Promise<string | null> {
  const res = await fetch(`${BASE}/api/whoami`);
  if (res.status === 401) return null;
  const d = await jsonOrThrow<{ email: string }>(res);
  return d.email;
}

/** End the operator session and clear the cookie. Idempotent. */
export async function logout(): Promise<void> {
  await send('/auth/logout', 'POST');
}

/* ── client CRUD ───────────────────────────────────────────────────────── */

/** List the calling operator's clients. */
export async function listClients(): Promise<Client[]> {
  return jsonOrThrow<Client[]>(await fetch(`${BASE}/api/clients`));
}

/** Register a new client — created `pending`, owned by the calling operator. */
export async function createClient(
  input: CreateClientInput,
): Promise<CreatedClient> {
  return jsonOrThrow<CreatedClient>(await send('/api/clients', 'POST', input));
}

/**
 * Edit a client. Editing `client_name`, `logo_uri`, or `redirect_uris` on an
 * `approved` client reverts it to `pending` for admin re-review.
 */
export async function patchClient(
  id: string,
  input: PatchClientInput,
): Promise<Client> {
  return jsonOrThrow<Client>(
    await send(`/api/clients/${encodeURIComponent(id)}`, 'PATCH', input),
  );
}

/** Issue a fresh `client_secret` (confidential clients). Does not re-review. */
export async function rotateSecret(id: string): Promise<string> {
  const d = await jsonOrThrow<{ client_secret: string }>(
    await send(`/api/clients/${encodeURIComponent(id)}/rotate-secret`, 'POST'),
  );
  return d.client_secret;
}

/* ── admin approval ────────────────────────────────────────────────────── */

/**
 * The cross-operator pending-approval queue, or `null` when the caller is not
 * an admin (`403`) — the dashboard uses `null` to decide whether to render the
 * admin panel at all.
 */
export async function adminPending(): Promise<PendingClient[] | null> {
  const res = await fetch(`${BASE}/api/admin/pending`);
  if (res.status === 403) return null;
  return jsonOrThrow<PendingClient[]>(res);
}

/** Approve a pending client. */
export async function adminApprove(id: string): Promise<void> {
  const res = await send(`/api/admin/clients/${encodeURIComponent(id)}/approve`, 'POST');
  if (!res.ok) throw new Error(await readError(res));
}

/** Reject a pending client, recording the reason shown to its operator. */
export async function adminReject(id: string, reason: string): Promise<void> {
  const res = await send(
    `/api/admin/clients/${encodeURIComponent(id)}/reject`,
    'POST',
    { reason },
  );
  if (!res.ok) throw new Error(await readError(res));
}

/* ── committee status (v2) ─────────────────────────────────────────────── */

/** Operational status of a single ciphernode in the privacy committee. */
export type CiphernodeStatus = 'online' | 'offline' | 'degraded';

/** A single ciphernode entry in the committee-status view. */
export interface Ciphernode {
  id: string;
  url: string;
  status: CiphernodeStatus;
  /** Wall-clock ms since the last heartbeat from this node. */
  last_seen_ms: number;
}

/**
 * Snapshot of the FHE privacy committee's operational state, surfaced in the
 * admin console (`GET /dashboard/api/admin/committee/status`).
 *
 * In R&D mode the PO operates all 5 ciphernodes and this view is the operator's
 * only health signal in the absence of external monitoring. Per the v2 spec
 * §"Reuse and structure" and team-lead's approved payload.
 *
 * `committee_threshold` is `[t, n]` — `t` of `n` nodes required to decrypt.
 * `last_successful_round_unix` lets the panel render "last seen working: 2
 * minutes ago" without deriving it from per-node `last_seen_ms` values.
 */
export interface CommitteeStatus {
  /** `[threshold, totalNodes]` — e.g. `[3, 5]` for 3-of-5. */
  committee_threshold: [number, number];
  ciphernodes: Ciphernode[];
  /**
   * Short fingerprint of the committee's BFV public key, for visual ID.
   * `null` until rust-core lands the `SIWQ_COMMITTEE_PUBKEY_HEX` env-var
   * commit (and absent in real-committee mode until fhe-ops's Task 5).
   */
  committee_pubkey_fingerprint: string | null;
  /**
   * Unix seconds of the last successful committee round (proof verify +
   * decrypt). Used to render a single "last seen working" timestamp.
   */
  last_successful_round_unix: number;
}

/**
 * Fetch the committee-status snapshot for the admin panel. Returns `null`
 * when:
 *
 *   - the caller is not an admin (`403`) — non-admins see no committee panel.
 *   - the endpoint is not yet wired (`404`) — graceful pre-rust-core state.
 *
 * The dashboard uses `null` to decide whether to render the panel at all, so
 * the dashboard build stays green before rust-core ships the endpoint.
 */
export async function adminCommitteeStatus(): Promise<CommitteeStatus | null> {
  const res = await fetch(`${BASE}/api/admin/committee/status`);
  if (res.status === 403 || res.status === 404) return null;
  return jsonOrThrow<CommitteeStatus>(res);
}
