import { useCallback, useRef, useState, type DragEvent } from 'react';
import { useProver, type FlowStatus } from './useProver';
import type { ProveResult } from './types';
import type { VerifyResult } from './api';

/* ── formatting helpers ─────────────────────────────────────────────────── */

const fmtSecs = (ms: number): string => `${(ms / 1000).toFixed(1)}s`;
const fmtGiB = (bytes: number): string => `${(bytes / 2 ** 30).toFixed(2)} GiB`;
const fmtKiB = (bytes: number): string => `${(bytes / 1024).toFixed(1)} KiB`;

const shortHex = (hex: string): string =>
  hex.length > 24 ? `${hex.slice(0, 14)}…${hex.slice(-8)}` : hex;

/* ── progress copy ──────────────────────────────────────────────────────── */

const PHASE: Partial<Record<FlowStatus, { title: string; note: string }>> = {
  preparing: {
    title: 'Preparing your sign-in document',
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
  posting: {
    title: 'Verifying with the server',
    note: 'Sending the proof and its public outputs — never your signature.',
  },
};

const STEPS = ['Prepare & sign', 'Prove in browser', 'Verify with server'] as const;

function stepIndex(status: FlowStatus): number {
  switch (status) {
    case 'idle':
      return 0;
    case 'preparing':
    case 'awaiting-signature':
      return 0;
    case 'loading-wasm':
    case 'proving':
      return 1;
    case 'posting':
      return 2;
    case 'done':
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

function StartPanel({ onBegin }: { onBegin: () => void }) {
  return (
    <>
      <p className="lead">
        Authenticate with your <strong>qualified electronic signature</strong>.
        We prepare a short document for you to sign in your national eID / QES
        application; your browser then builds a zero-knowledge proof locally —
        the server learns only a pseudonymous enrollment identifier, never your
        identity.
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
  const phase = PHASE[status];
  const timed = status === 'loading-wasm' || status === 'proving' || status === 'posting';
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

function Readout({ prove }: { prove: ProveResult }) {
  return (
    <dl className="readout">
      <div>
        <dt>Proof size</dt>
        <dd className="mono">{fmtKiB(prove.proof.byteLength)}</dd>
      </div>
      <div>
        <dt>Prove time</dt>
        <dd className="mono">{fmtSecs(prove.proveMs)}</dd>
      </div>
      <div>
        <dt>Peak wasm memory</dt>
        <dd className="mono">{fmtGiB(prove.peakBytes)}</dd>
      </div>
      <div>
        <dt>Enrollment nullifier</dt>
        <dd className="mono">{shortHex(prove.enrollNullifier)}</dd>
      </div>
    </dl>
  );
}

function DonePanel({
  prove,
  api,
  apiOffline,
  onReset,
}: {
  prove: ProveResult;
  api: VerifyResult | null;
  apiOffline: string | null;
  onReset: () => void;
}) {
  let tone: 'ok' | 'warn' | 'bad' = 'ok';
  let title = 'Signed in';
  let message = '';

  if (api?.ok) {
    tone = 'ok';
    title = api.isNewAccount ? 'Welcome — account created' : 'Welcome back';
    message = `Signed in · session ${shortHex(api.sessionToken)}`;
  } else if (api && !api.ok) {
    tone = 'bad';
    title = api.status === 403 ? 'Issuer not trusted' : 'Proof rejected';
    message = api.reason;
  } else if (apiOffline) {
    tone = 'warn';
    title = 'Proof generated';
    message = `Backend unreachable — proof was not submitted (${apiOffline}).`;
  }

  return (
    <div className={`outcome outcome--${tone}`}>
      <div className="outcome-badge" aria-hidden="true">
        {tone === 'ok' ? '✓' : tone === 'warn' ? '!' : '✕'}
      </div>
      <h2 className="outcome-title">{title}</h2>
      <p className="outcome-message">{message}</p>
      <Readout prove={prove} />
      <button className="btn btn--ghost" onClick={onReset}>
        Sign in again
      </button>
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

/* ── app shell ──────────────────────────────────────────────────────────── */

export function App() {
  const prover = useProver();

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

      <main className="card">
        <Stepper status={prover.status} />

        {prover.status === 'idle' && (
          <StartPanel onBegin={() => void prover.begin()} />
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
        {prover.status === 'done' && prover.prove && (
          <DonePanel
            prove={prover.prove}
            api={prover.api}
            apiOffline={prover.apiOffline}
            onReset={prover.reset}
          />
        )}
        {prover.status === 'error' && (
          <ErrorPanel error={prover.error ?? 'Unknown error'} onReset={prover.reset} />
        )}
      </main>

      <footer className="foot">
        Your QES never leaves this device. Proving runs client-side in a Web
        Worker; only the proof and its public outputs are sent to the server.
      </footer>
    </div>
  );
}
