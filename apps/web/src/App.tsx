import { useCallback, useMemo, useRef, useState, type DragEvent } from 'react';
import { useProver, type FlowStatus } from './useProver';
import { readOidcContext, type OidcContext } from './oidcContext';

/* ── formatting helpers ─────────────────────────────────────────────────── */

const fmtSecs = (ms: number): string => `${(ms / 1000).toFixed(1)}s`;

/* ── progress copy ──────────────────────────────────────────────────────── */

const PHASE: Partial<Record<FlowStatus, { title: string; note: string }>> = {
  preparing: {
    title: 'Preparing your sign-in',
    note: 'Requesting a fresh challenge and assembling the document for you to sign.',
  },
  'loading-wasm': {
    title: 'Starting the in-browser prover',
    note: 'Instantiating the zero-knowledge prover (WebAssembly).',
  },
  proving: {
    title: 'Generating your zero-knowledge proof',
    note: 'This runs entirely on your device and takes roughly 15–20 seconds. Your QES never leaves this browser.',
  },
  submitting: {
    title: 'Submitting your proof',
    note: 'Sending the proof and its public outputs to the identity provider — never your signature.',
  },
  committee: {
    title: 'Verifying with the privacy committee',
    note: 'This step takes roughly 2–3 seconds.',
  },
};

const STEPS = ['Prepare & sign', 'Prove in browser', 'Complete sign-in'] as const;

function stepIndex(status: FlowStatus): number {
  switch (status) {
    case 'idle':
    case 'preparing':
    case 'awaiting-signature':
      return 0;
    case 'loading-wasm':
    case 'proving':
      return 1;
    case 'submitting':
    case 'committee':
    case 'consent':
    case 'redirecting':
      return 2;
    case 'error':
      return 3;
  }
}

/* ── icons ──────────────────────────────────────────────────────────────── */

function ShieldMark() {
  return (
    <svg viewBox="0 0 32 32" className="brand-mark" aria-hidden="true">
      <path
        d="M16 2.5 27 7v8.2c0 7.6-4.7 12.4-11 14.3-6.3-1.9-11-6.7-11-14.3V7l11-4.5Z"
        fill="currentColor"
        opacity="0.14"
      />
      <path
        d="M16 2.5 27 7v8.2c0 7.6-4.7 12.4-11 14.3-6.3-1.9-11-6.7-11-14.3V7l11-4.5Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path
        d="m11 16 3.6 3.6L22 12"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/* ── sub-views ──────────────────────────────────────────────────────────── */

function Stepper({ status }: { status: FlowStatus }) {
  const active = stepIndex(status);
  return (
    <ol className="stepper" aria-label="Progress">
      {STEPS.map((label, i) => {
        const state = i < active ? 'done' : i === active ? 'current' : 'todo';
        return (
          <li key={label} className={`step step--${state}`}>
            <span className="step-dot">{state === 'done' ? '✓' : i + 1}</span>
            <span className="step-label">{label}</span>
          </li>
        );
      })}
    </ol>
  );
}

function StartPanel({
  clientName,
  onBegin,
}: {
  clientName: string;
  onBegin: () => void;
}) {
  return (
    <>
      <p className="lead">
        <strong>{clientName}</strong> uses Sign in with QES. Authenticate with
        your <strong>qualified electronic signature</strong>: we prepare a short
        document for you to sign in your national eID / QES application, and
        your browser builds a zero-knowledge proof locally. {clientName} receives
        only a pseudonymous identifier — never your identity.
      </p>
      <button className="btn" onClick={onBegin}>
        Begin sign-in
      </button>
    </>
  );
}

function SignaturePanel({
  onProvide,
  onCancel,
}: {
  onProvide: (file: File) => void;
  onCancel: () => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const takeFiles = useCallback(
    (list: FileList | null) => {
      const f = list?.[0];
      if (f) onProvide(f);
    },
    [onProvide],
  );

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    takeFiles(e.dataTransfer.files);
  };

  return (
    <div className="signature">
      <h2 className="signature-title">Sign your document</h2>
      <ol className="sign-steps">
        <li>
          We have downloaded <code>siwq-binding.json</code> to your device.
        </li>
        <li>Open and sign it in your national eID / QES application.</li>
        <li>
          Upload the signed <code>.p7s</code> file below to continue.
        </li>
      </ol>

      <div
        className={`dropzone${dragging ? ' dropzone--over' : ''}`}
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click();
        }}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".p7s,application/pkcs7-signature,application/pkcs7-mime"
          hidden
          onChange={(e) => takeFiles(e.target.files)}
        />
        <span className="dropzone-file">Drop your signed .p7s file here</span>
        <span className="dropzone-hint">or click to browse</span>
      </div>

      <button className="btn btn--ghost" onClick={onCancel}>
        Cancel
      </button>
    </div>
  );
}

function ProgressPanel({
  status,
  elapsedMs,
}: {
  status: FlowStatus;
  elapsedMs: number;
}) {
  // The committee round-trip is the dominant user-visible latency (2-3 s
  // p50) and gets its own panel so the explanatory copy can be longer.
  if (status === 'committee') {
    return <CommitteeProgressPanel elapsedMs={elapsedMs} />;
  }
  const phase = PHASE[status];
  const timed =
    status === 'loading-wasm' ||
    status === 'proving' ||
    status === 'submitting';
  return (
    <div className="progress">
      <div className="spinner" aria-hidden="true" />
      <h2 className="progress-title">{phase?.title ?? 'Working…'}</h2>
      <p className="progress-note">{phase?.note}</p>
      {timed && (
        <p className="progress-elapsed">
          <span className="mono">{fmtSecs(elapsedMs)}</span> elapsed
        </p>
      )}
    </div>
  );
}

/**
 * v2 — the FHE-committee round-trip step. The privacy committee
 * threshold-decrypts the encrypted `tax_id_commitment`, runs the FHE
 * uniqueness check, and threshold-re-blinds the per-RP `pairwise_sub`.
 * Latency is ~2-3 s p50 on the POC topology, the longest user-visible
 * step in the v2 flow. Explicit messaging here avoids the user assuming
 * a stuck spinner.
 */
function CommitteeProgressPanel({ elapsedMs }: { elapsedMs: number }) {
  return (
    <div className="progress committee-progress">
      <div className="spinner committee-spinner" aria-hidden="true" />
      <h2 className="progress-title">Verifying with the privacy committee</h2>
      <p className="progress-note">
        This takes roughly <strong>2–3 seconds</strong>.
      </p>
      <p className="committee-progress-sub">
        Your identity check runs across multiple independent servers, in
        threshold fully-homomorphic encryption — so no single party (including
        this identity provider) ever sees your QES details.
      </p>
      <p className="progress-elapsed">
        <span className="mono">{fmtSecs(elapsedMs)}</span> elapsed
      </p>
    </div>
  );
}

function RedirectingPanel({ clientName }: { clientName: string }) {
  return (
    <div className="progress">
      <div className="spinner" aria-hidden="true" />
      <h2 className="progress-title">Signing you in</h2>
      <p className="progress-note">Returning you to {clientName}…</p>
    </div>
  );
}

/**
 * First-login consent screen. Shown when `/authorize/verify` answers
 * `consent_required`; the decision is redeemed against the consent ticket.
 */
function ConsentPanel({
  clientName,
  logoUri,
  onDecide,
}: {
  clientName: string;
  logoUri: string | null;
  onDecide: (decision: 'allow' | 'deny') => void;
}) {
  const [busy, setBusy] = useState(false);

  const decide = (decision: 'allow' | 'deny') => {
    setBusy(true);
    onDecide(decision);
  };

  return (
    <div className="consent">
      {logoUri && (
        <img
          className="consent-logo"
          src={logoUri}
          alt=""
          // A broken logo URI must not break the consent screen.
          onError={(e) => {
            e.currentTarget.style.display = 'none';
          }}
        />
      )}
      <h2 className="consent-title">
        Allow <strong>{clientName}</strong> to sign you in?
      </h2>
      <p className="consent-note">
        {clientName} will receive an <strong>unlinkable pseudonym</strong> and
        confirmation that you hold a valid Qualified Electronic Signature — and
        nothing else. Your name, your identity, and any personal data stay with
        you.
      </p>
      <div className="consent-actions">
        <button
          className="btn"
          onClick={() => decide('allow')}
          disabled={busy}
        >
          {busy ? 'Working…' : 'Allow'}
        </button>
        <button
          className="btn btn--ghost"
          onClick={() => decide('deny')}
          disabled={busy}
        >
          Deny
        </button>
      </div>
    </div>
  );
}

function ErrorPanel({
  error,
  onReset,
}: {
  error: string;
  onReset: () => void;
}) {
  return (
    <div className="outcome outcome--bad">
      <div className="outcome-badge" aria-hidden="true">
        ✕
      </div>
      <h2 className="outcome-title">Something went wrong</h2>
      <p className="outcome-message mono">{error}</p>
      <button className="btn btn--ghost" onClick={onReset}>
        Try again
      </button>
    </div>
  );
}

/** Shown when the page was opened outside an RP's `/authorize` redirect. */
function NoContextPanel() {
  return (
    <div className="outcome outcome--warn">
      <div className="outcome-badge" aria-hidden="true">
        !
      </div>
      <h2 className="outcome-title">No sign-in request</h2>
      <p className="outcome-message">
        This is the Sign in with QES identity provider. Open it from a relying
        party's sign-in link to authenticate.
      </p>
    </div>
  );
}

/* ── the sign-in flow (mounted only with a valid OIDC context) ──────────── */

function SignInApp({ ctx }: { ctx: OidcContext }) {
  const prover = useProver(ctx);

  return (
    <main className="card">
      <h1 className="flow-title">Sign in to {ctx.client_name}</h1>
      <Stepper status={prover.status} />

      {prover.status === 'idle' && (
        <StartPanel
          clientName={ctx.client_name}
          onBegin={() => void prover.begin()}
        />
      )}
      {prover.awaitingSignature && (
        <SignaturePanel
          onProvide={(f) => void prover.provideSignedFile(f)}
          onCancel={prover.reset}
        />
      )}
      {prover.busy && (
        <ProgressPanel status={prover.status} elapsedMs={prover.elapsedMs} />
      )}
      {prover.status === 'consent' && prover.consent && (
        <ConsentPanel
          clientName={prover.consent.clientName}
          logoUri={prover.consent.logoUri}
          onDecide={(decision) => void prover.decideConsent(decision)}
        />
      )}
      {prover.status === 'redirecting' && (
        <RedirectingPanel clientName={ctx.client_name} />
      )}
      {prover.status === 'error' && (
        <ErrorPanel
          error={prover.error ?? 'Unknown error'}
          onReset={prover.reset}
        />
      )}
    </main>
  );
}

/* ── app shell ──────────────────────────────────────────────────────────── */

export function App() {
  // The OIDC context is fixed for the lifetime of the page load.
  const ctx = useMemo(() => readOidcContext(), []);

  return (
    <div className="app">
      <header className="brand">
        <span className="brand-icon">
          <ShieldMark />
        </span>
        <span className="brand-text">
          <strong>Sign in with QES</strong>
          <span className="brand-sub">Qualified Electronic Signature · eIDAS</span>
        </span>
      </header>

      {ctx ? (
        <SignInApp ctx={ctx} />
      ) : (
        <main className="card">
          <NoContextPanel />
        </main>
      )}

      <footer className="foot">
        Your QES never leaves this device. Proving runs client-side in a Web
        Worker; only the proof and its public outputs are sent to the identity
        provider.
      </footer>
    </div>
  );
}
