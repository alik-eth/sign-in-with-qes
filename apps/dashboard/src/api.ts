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

/**
 * Verification mode (3a) — fixed at client creation, immutable thereafter.
 * `regular` issues a Sybil-resistant per-user account; `privacy` attests
 * personhood only — no account, no recognising a returning user.
 */
export type ClientMode = 'regular' | 'privacy';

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
  /** Verification mode — `regular` or `privacy`. */
  mode: ClientMode;
  /**
   * Proof-of-Adulthood gate (3b) — when `true`, the client only accepts
   * proofs that additionally attest the user is at least 18 years old.
   * Fixed at creation, immutable thereafter.
   */
  require_adulthood: boolean;
}

/** A pending client in the cross-operator admin queue (`GET /api/admin/pending`). */
export interface PendingClient {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  logo_uri: string | null;
  operator_email: string;
  status: 'pending';
  /** Verification mode — `regular` or `privacy` — reviewed with the client. */
  mode: ClientMode;
  /** Proof-of-Adulthood gate (3b) — reviewed with the client. */
  require_adulthood: boolean;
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
  /** Verification mode — set once here, immutable after creation. */
  mode: ClientMode;
  /**
   * Proof-of-Adulthood gate (3b) — when `true`, the client requires an
   * `age_over_18` attestation alongside the QES proof. Set once here,
   * immutable after creation.
   */
  require_adulthood: boolean;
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
