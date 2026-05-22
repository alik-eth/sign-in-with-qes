/**
 * QES signing handoff.
 *
 * The binding JSON the web app assembles each login must be signed with the
 * holder's Qualified Electronic Signature. A browser cannot drive a QSCD (the
 * secure signature-creation device) directly, so signing is always an
 * out-of-band ceremony. `QesSigningHandoff` is the pluggable seam for *how*
 * that handoff happens.
 *
 * Baseline: `DownloadUploadHandoff` — download the JSON, the holder signs it
 * in their national eID / QES application, then uploads the resulting `.p7s`.
 * The interface is kept swappable for a future deep-link / EUDI-wallet
 * handoff that completes autonomously.
 */

/** A strategy for getting the binding JSON QES-signed into a `.p7s`. */
export interface QesSigningHandoff {
  /** Stable id of this handoff strategy. */
  readonly id: string;
  /** Human-readable label for the UI. */
  readonly label: string;
  /**
   * Hand the binding JSON off to be QES-signed; resolve with the signed
   * `.p7s` (CAdES) bytes.
   *
   * For UI-driven handoffs (the download/upload baseline) the returned
   * promise stays pending until the App supplies the uploaded file via
   * `provideSignedP7s`. Autonomous handoffs (deep-link / wallet) resolve it
   * themselves.
   */
  sign(bindingJson: Uint8Array): Promise<Uint8Array>;
  /**
   * Complete a pending `sign()` with the holder's uploaded signed `.p7s`.
   * No-op for handoffs that resolve autonomously.
   */
  provideSignedP7s(p7s: Uint8Array): void;
  /** Abandon a pending `sign()` (e.g. the user cancelled). */
  cancel(): void;
}

/** Trigger a browser download of `bytes` as `filename`. */
function downloadBytes(bytes: Uint8Array, filename: string, mime: string): void {
  const blob = new Blob([bytes as BlobPart], { type: mime });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    // Revoke after a delay so the download has a chance to start.
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }
}

/**
 * Baseline handoff: download the binding JSON, the holder signs it in their
 * own eID / QES application, then uploads the signed `.p7s`.
 *
 * `sign()` triggers the download and returns a promise that the App resolves,
 * via `provideSignedP7s`, once the holder uploads the signed file.
 */
export class DownloadUploadHandoff implements QesSigningHandoff {
  readonly id = 'download-upload';
  readonly label = 'Download, sign with your eID app, upload';

  /** Filename suggested for the downloaded binding JSON. */
  static readonly JSON_FILENAME = 'siwq-binding.json';

  private pending: {
    resolve: (p7s: Uint8Array) => void;
    reject: (err: Error) => void;
  } | null = null;

  sign(bindingJson: Uint8Array): Promise<Uint8Array> {
    // A fresh sign() supersedes any still-pending one.
    this.cancel();
    downloadBytes(
      bindingJson,
      DownloadUploadHandoff.JSON_FILENAME,
      'application/json',
    );
    return new Promise<Uint8Array>((resolve, reject) => {
      this.pending = { resolve, reject };
    });
  }

  provideSignedP7s(p7s: Uint8Array): void {
    const p = this.pending;
    if (!p) return;
    this.pending = null;
    p.resolve(p7s);
  }

  cancel(): void {
    const p = this.pending;
    if (!p) return;
    this.pending = null;
    p.reject(new Error('QES signing handoff cancelled'));
  }
}

/**
 * The handoff the app uses. Swap this single binding for a deep-link /
 * EUDI-wallet handoff once one exists.
 */
export const qesSigningHandoff: QesSigningHandoff = new DownloadUploadHandoff();
