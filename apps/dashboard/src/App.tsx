/**
 * Sign in with QES — RP operator dashboard.
 *
 * The operator console: a third-party relying-party operator signs in by email
 * magic link, registers OIDC clients, and tracks their admin-approval status.
 * An operator whose email is an admin additionally sees the cross-operator
 * pending-approval queue. Served by `siwq-api` at `/dashboard`; all data calls
 * are same-origin (see `api.ts`).
 */
import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import {
  adminApprove,
  adminCommitteeStatus,
  adminPending,
  adminReject,
  createClient,
  listClients,
  logout,
  patchClient,
  requestMagicLink,
  rotateSecret,
  whoami,
  type Ciphernode,
  type Client,
  type ClientStatus,
  type CommitteeStatus,
  type CreatedClient,
  type PendingClient,
} from './api';

/* ── redirect-URI text helpers ──────────────────────────────────────────── */

/** Split a textarea value into a clean redirect-URI list — one per line. */
function parseUris(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/** Render a redirect-URI list back into one-per-line textarea text. */
const urisToText = (uris: string[]): string => uris.join('\n');

/* ── small presentational pieces ────────────────────────────────────────── */

function StatusBadge({ status }: { status: ClientStatus }) {
  return <span className={`badge badge--${status}`}>{status}</span>;
}

/** A one-time secret reveal — the secret is shown once and never refetchable. */
function SecretReveal({ label, secret }: { label: string; secret: string }) {
  return (
    <div className="secret">
      <div className="secret-label">{label}</div>
      <code className="secret-value">{secret}</code>
      <p className="secret-warn">
        Copy this now — it is shown once and cannot be retrieved later.
      </p>
    </div>
  );
}

/** An inline error line, or nothing when `message` is empty. */
function ErrorLine({ message }: { message: string | null }) {
  if (!message) return null;
  return <p className="error-line">{message}</p>;
}

/* ── sign-in screen ─────────────────────────────────────────────────────── */

function SignInScreen() {
  const [email, setEmail] = useState('');
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await requestMagicLink(email.trim());
      setSent(true);
    } catch (err) {
      setError(String((err as Error)?.message ?? err));
    } finally {
      setBusy(false);
    }
  };

  if (sent) {
    return (
      <div className="card card--narrow">
        <h1 className="card-title">Check your email</h1>
        <p className="lead">
          If <strong>{email.trim()}</strong> can sign in, a magic link is on its
          way. Open it to reach your dashboard.
        </p>
        <p className="hint">
          Running locally? The dashboard runs in dev mode — the link is written
          to the <code>siwq-api</code> server log instead of being emailed.
        </p>
        <button
          className="btn btn--ghost"
          onClick={() => {
            setSent(false);
            setEmail('');
          }}
        >
          Use a different email
        </button>
      </div>
    );
  }

  return (
    <div className="card card--narrow">
      <h1 className="card-title">Operator sign-in</h1>
      <p className="lead">
        Manage your Sign in with QES relying parties. Enter your email and we
        will send you a single-use sign-in link.
      </p>
      <form className="form" onSubmit={onSubmit}>
        <label className="field">
          <span className="field-label">Email address</span>
          <input
            className="input"
            type="email"
            required
            autoFocus
            placeholder="you@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </label>
        <ErrorLine message={error} />
        <button className="btn" type="submit" disabled={busy || !email.trim()}>
          {busy ? 'Sending…' : 'Send sign-in link'}
        </button>
      </form>
    </div>
  );
}

/* ── create-client form ─────────────────────────────────────────────────── */

function CreateClientForm({ onCreated }: { onCreated: () => void }) {
  const [name, setName] = useState('');
  const [urisText, setUrisText] = useState('');
  const [confidential, setConfidential] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedClient | null>(null);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const redirect_uris = parseUris(urisText);
    if (redirect_uris.length === 0) {
      setError('Add at least one redirect URI.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await createClient({
        client_name: name.trim(),
        redirect_uris,
        confidential,
      });
      setCreated(result);
      setName('');
      setUrisText('');
      setConfidential(false);
      onCreated();
    } catch (err) {
      setError(String((err as Error)?.message ?? err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel">
      <h2 className="panel-title">Register a new client</h2>
      {created && (
        <div className="created">
          <p className="created-head">
            Client <code>{created.client_id}</code> created — it is{' '}
            <strong>pending</strong> admin approval.
          </p>
          {created.client_secret && (
            <SecretReveal label="Client secret" secret={created.client_secret} />
          )}
          <button
            className="btn btn--ghost"
            onClick={() => setCreated(null)}
          >
            Dismiss
          </button>
        </div>
      )}
      <form className="form" onSubmit={onSubmit}>
        <label className="field">
          <span className="field-label">Client name</span>
          <input
            className="input"
            type="text"
            required
            placeholder="Acme Login"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <span className="field-hint">
            Shown to users on the consent screen.
          </span>
        </label>
        <label className="field">
          <span className="field-label">Redirect URIs</span>
          <textarea
            className="input input--area"
            rows={3}
            placeholder={'https://app.example.com/callback'}
            value={urisText}
            onChange={(e) => setUrisText(e.target.value)}
          />
          <span className="field-hint">One per line — exact match.</span>
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={confidential}
            onChange={(e) => setConfidential(e.target.checked)}
          />
          <span>
            Confidential client — issue a <code>client_secret</code>. Leave
            unchecked for a public (PKCE) client.
          </span>
        </label>
        <ErrorLine message={error} />
        <button className="btn" type="submit" disabled={busy || !name.trim()}>
          {busy ? 'Creating…' : 'Create client'}
        </button>
      </form>
    </section>
  );
}

/* ── edit-client form (inline) ──────────────────────────────────────────── */

function EditClientForm({
  client,
  onSaved,
  onCancel,
}: {
  client: Client;
  onSaved: () => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(client.client_name);
  const [logo, setLogo] = useState(client.logo_uri ?? '');
  const [urisText, setUrisText] = useState(urisToText(client.redirect_uris));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const redirect_uris = parseUris(urisText);
    if (redirect_uris.length === 0) {
      setError('Add at least one redirect URI.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await patchClient(client.client_id, {
        client_name: name.trim(),
        logo_uri: logo.trim(),
        redirect_uris,
      });
      onSaved();
    } catch (err) {
      setError(String((err as Error)?.message ?? err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="form form--inset" onSubmit={onSubmit}>
      {client.status === 'approved' && (
        <p className="hint">
          This client is approved — saving these changes returns it to{' '}
          <strong>pending</strong> for admin re-review.
        </p>
      )}
      <label className="field">
        <span className="field-label">Client name</span>
        <input
          className="input"
          type="text"
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </label>
      <label className="field">
        <span className="field-label">Logo URI</span>
        <input
          className="input"
          type="url"
          placeholder="https://app.example.com/logo.svg"
          value={logo}
          onChange={(e) => setLogo(e.target.value)}
        />
        <span className="field-hint">Shown to users on the consent screen.</span>
      </label>
      <label className="field">
        <span className="field-label">Redirect URIs</span>
        <textarea
          className="input input--area"
          rows={3}
          value={urisText}
          onChange={(e) => setUrisText(e.target.value)}
        />
        <span className="field-hint">One per line — exact match.</span>
      </label>
      <ErrorLine message={error} />
      <div className="row-actions">
        <button className="btn" type="submit" disabled={busy || !name.trim()}>
          {busy ? 'Saving…' : 'Save changes'}
        </button>
        <button
          className="btn btn--ghost"
          type="button"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

/* ── one client card ────────────────────────────────────────────────────── */

function ClientCard({ client, onChanged }: { client: Client; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const [rotated, setRotated] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onRotate = async () => {
    setBusy(true);
    setError(null);
    try {
      setRotated(await rotateSecret(client.client_id));
    } catch (err) {
      setError(String((err as Error)?.message ?? err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <article className="client">
      <div className="client-head">
        <div className="client-title">
          <h3 className="client-name">{client.client_name}</h3>
          <code className="client-id">{client.client_id}</code>
        </div>
        <StatusBadge status={client.status} />
      </div>

      <dl className="client-meta">
        <div className="meta-row">
          <dt>Type</dt>
          <dd>{client.confidential ? 'Confidential' : 'Public (PKCE)'}</dd>
        </div>
        <div className="meta-row">
          <dt>Redirect URIs</dt>
          <dd>
            <ul className="uri-list">
              {client.redirect_uris.map((uri) => (
                <li key={uri}>
                  <code>{uri}</code>
                </li>
              ))}
            </ul>
          </dd>
        </div>
        {client.logo_uri && (
          <div className="meta-row">
            <dt>Logo URI</dt>
            <dd>
              <code>{client.logo_uri}</code>
            </dd>
          </div>
        )}
        {client.status === 'rejected' && client.rejection_reason && (
          <div className="meta-row">
            <dt>Rejection reason</dt>
            <dd className="reject-reason">{client.rejection_reason}</dd>
          </div>
        )}
      </dl>

      {rotated && <SecretReveal label="New client secret" secret={rotated} />}
      <ErrorLine message={error} />

      {editing ? (
        <EditClientForm
          client={client}
          onSaved={() => {
            setEditing(false);
            onChanged();
          }}
          onCancel={() => setEditing(false)}
        />
      ) : (
        <div className="row-actions">
          <button
            className="btn btn--ghost"
            onClick={() => setEditing(true)}
            disabled={busy}
          >
            Edit
          </button>
          {client.confidential && (
            <button className="btn btn--ghost" onClick={onRotate} disabled={busy}>
              {busy ? 'Rotating…' : 'Rotate secret'}
            </button>
          )}
        </div>
      )}
    </article>
  );
}

/* ── admin pending-approval panel ───────────────────────────────────────── */

function PendingCard({
  client,
  onResolved,
}: {
  client: PendingClient;
  onResolved: () => void;
}) {
  const [reason, setReason] = useState('');
  const [rejecting, setRejecting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      onResolved();
    } catch (err) {
      setError(String((err as Error)?.message ?? err));
      setBusy(false);
    }
  };

  return (
    <article className="client">
      <div className="client-head">
        <div className="client-title">
          <h3 className="client-name">{client.client_name}</h3>
          <code className="client-id">{client.client_id}</code>
        </div>
        <StatusBadge status="pending" />
      </div>

      <dl className="client-meta">
        <div className="meta-row">
          <dt>Operator</dt>
          <dd>{client.operator_email}</dd>
        </div>
        <div className="meta-row">
          <dt>Redirect URIs</dt>
          <dd>
            <ul className="uri-list">
              {client.redirect_uris.map((uri) => (
                <li key={uri}>
                  <code>{uri}</code>
                </li>
              ))}
            </ul>
          </dd>
        </div>
        {client.logo_uri && (
          <div className="meta-row">
            <dt>Logo URI</dt>
            <dd>
              <code>{client.logo_uri}</code>
            </dd>
          </div>
        )}
      </dl>

      <ErrorLine message={error} />

      {rejecting ? (
        <form
          className="form form--inset"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => adminReject(client.client_id, reason.trim()));
          }}
        >
          <label className="field">
            <span className="field-label">Rejection reason</span>
            <input
              className="input"
              type="text"
              required
              autoFocus
              placeholder="Why is this client rejected?"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <div className="row-actions">
            <button
              className="btn btn--danger"
              type="submit"
              disabled={busy || !reason.trim()}
            >
              {busy ? 'Rejecting…' : 'Confirm rejection'}
            </button>
            <button
              className="btn btn--ghost"
              type="button"
              onClick={() => setRejecting(false)}
              disabled={busy}
            >
              Cancel
            </button>
          </div>
        </form>
      ) : (
        <div className="row-actions">
          <button
            className="btn"
            onClick={() => void run(() => adminApprove(client.client_id))}
            disabled={busy}
          >
            {busy ? 'Working…' : 'Approve'}
          </button>
          <button
            className="btn btn--ghost"
            onClick={() => setRejecting(true)}
            disabled={busy}
          >
            Reject
          </button>
        </div>
      )}
    </article>
  );
}

/* ── committee status panel (v2) ────────────────────────────────────────── */

/** Render a short relative-time string for "last seen working: …". */
function formatRelative(unixSeconds: number, nowMs: number): string {
  const deltaMs = Math.max(0, nowMs - unixSeconds * 1000);
  const sec = Math.floor(deltaMs / 1000);
  if (sec < 5) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min} min ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} h ago`;
  const days = Math.floor(hr / 24);
  return `${days} d ago`;
}

/** "1.2 s", "340 ms" — for the per-node `last_seen_ms` last-heartbeat. */
function formatHeartbeat(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const min = Math.floor(ms / 60_000);
  return `${min} min`;
}

/** Coarse health verdict for the panel header — derived from per-node status. */
function committeeHealth(c: CommitteeStatus): 'healthy' | 'degraded' | 'down' {
  const [threshold] = c.committee_threshold;
  const online = c.ciphernodes.filter((n) => n.status === 'online').length;
  if (online === c.ciphernodes.length) return 'healthy';
  if (online >= threshold) return 'degraded';
  return 'down';
}

function CiphernodeRow({ node }: { node: Ciphernode }) {
  return (
    <li className={`ciphernode ciphernode--${node.status}`}>
      <div className="ciphernode-head">
        <code className="ciphernode-id">{node.id}</code>
        <span className={`badge badge--${node.status}`}>{node.status}</span>
      </div>
      <div className="ciphernode-meta">
        <code className="ciphernode-url">{node.url}</code>
        <span className="ciphernode-heartbeat">
          last heartbeat {formatHeartbeat(node.last_seen_ms)}
        </span>
      </div>
    </li>
  );
}

function CommitteeStatusPanel({ status }: { status: CommitteeStatus }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    // Tick the "last seen working" timestamp every 10 s — cheap, no fetch.
    const id = window.setInterval(() => setNow(Date.now()), 10_000);
    return () => window.clearInterval(id);
  }, []);

  const [threshold, total] = status.committee_threshold;
  const health = committeeHealth(status);

  return (
    <section className="panel">
      <h2 className="panel-title">
        Privacy committee
        <span className={`badge badge--${health}`}>{health}</span>
      </h2>
      <p className="muted">
        The FHE committee that re-blinds <code>tax_id_ciphertext</code> into a
        per-RP <code>pairwise_sub</code>. Threshold {threshold} of {total}.
      </p>

      <dl className="committee-meta">
        <div className="meta-row">
          <dt>Last successful round</dt>
          <dd>
            {status.last_successful_round_unix > 0
              ? formatRelative(status.last_successful_round_unix, now)
              : 'never'}
          </dd>
        </div>
        <div className="meta-row">
          <dt>Committee pubkey</dt>
          <dd>
            {status.committee_pubkey_fingerprint ? (
              <code>{status.committee_pubkey_fingerprint}</code>
            ) : (
              <span className="muted">not yet bound</span>
            )}
          </dd>
        </div>
      </dl>

      <ul className="ciphernode-list">
        {status.ciphernodes.map((node) => (
          <CiphernodeRow key={node.id} node={node} />
        ))}
      </ul>
    </section>
  );
}

/* ── signed-in console ──────────────────────────────────────────────────── */

function Section({
  title,
  count,
  children,
}: {
  title: string;
  count?: number;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <h2 className="panel-title">
        {title}
        {count !== undefined && <span className="panel-count">{count}</span>}
      </h2>
      {children}
    </section>
  );
}

function Console({ email }: { email: string }) {
  const [clients, setClients] = useState<Client[] | null>(null);
  const [pending, setPending] = useState<PendingClient[] | null>(null);
  const [committee, setCommittee] = useState<CommitteeStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setError(null);
    try {
      const [own, queue, committeeStatus] = await Promise.all([
        listClients(),
        adminPending(),
        adminCommitteeStatus(),
      ]);
      setClients(own);
      setPending(queue);
      setCommittee(committeeStatus);
    } catch (err) {
      setError(String((err as Error)?.message ?? err));
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  const onLogout = async () => {
    await logout();
    window.location.reload();
  };

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <span className="brand-name">Sign in with QES</span>
          <span className="brand-sub">Operator dashboard</span>
        </div>
        <div className="topbar-end">
          <span className="who">{email}</span>
          <button className="btn btn--ghost btn--sm" onClick={() => void onLogout()}>
            Sign out
          </button>
        </div>
      </header>

      <main className="console">
        <ErrorLine message={error} />

        <CreateClientForm onCreated={() => void reload()} />

        <Section title="Your clients" count={clients?.length}>
          {clients === null ? (
            <p className="muted">Loading…</p>
          ) : clients.length === 0 ? (
            <p className="muted">
              No clients yet — register one above to get started.
            </p>
          ) : (
            <div className="client-list">
              {clients.map((c) => (
                <ClientCard
                  key={c.client_id}
                  client={c}
                  onChanged={() => void reload()}
                />
              ))}
            </div>
          )}
        </Section>

        {pending !== null && (
          <Section title="Pending approval" count={pending.length}>
            <p className="muted">
              All clients across operators awaiting admin review.
            </p>
            {pending.length === 0 ? (
              <p className="muted">The approval queue is empty.</p>
            ) : (
              <div className="client-list">
                {pending.map((c) => (
                  <PendingCard
                    key={c.client_id}
                    client={c}
                    onResolved={() => void reload()}
                  />
                ))}
              </div>
            )}
          </Section>
        )}

        {committee !== null && <CommitteeStatusPanel status={committee} />}
      </main>
    </>
  );
}

/* ── app shell + auth gate ──────────────────────────────────────────────── */

type Auth =
  | { kind: 'loading' }
  | { kind: 'signed-out' }
  | { kind: 'signed-in'; email: string };

export function App() {
  const [auth, setAuth] = useState<Auth>({ kind: 'loading' });

  useEffect(() => {
    let live = true;
    whoami()
      .then((email) => {
        if (!live) return;
        setAuth(email ? { kind: 'signed-in', email } : { kind: 'signed-out' });
      })
      .catch(() => {
        if (live) setAuth({ kind: 'signed-out' });
      });
    return () => {
      live = false;
    };
  }, []);

  if (auth.kind === 'loading') {
    return (
      <div className="app app--center">
        <p className="muted">Loading…</p>
      </div>
    );
  }

  if (auth.kind === 'signed-out') {
    return (
      <div className="app app--center">
        <SignInScreen />
      </div>
    );
  }

  return (
    <div className="app">
      <Console email={auth.email} />
    </div>
  );
}
