/**
 * Holder-seed providers.
 *
 * `holder_seed` is the 32-byte secret passed as the 3rd argument to
 * `p7s_prove`. It is seed-dependent and must be **stable per holder** — it
 * must NOT be regenerated per prove:
 *
 *  - `build_witness` hard-fails (`HolderSeedMismatch`) unless the seed
 *    matches the `holder_seed_commit` baked into the QES-signed binding JSON;
 *  - the per-app login pseudonym `SHA-256(0x01 ‖ holder_seed ‖ context_hash)`
 *    is seed-derived, so a changing seed makes the relying party see a new
 *    user on every login.
 *
 * (Registry-level Sybil resistance itself survives a bad seed — the
 * `enroll_nullifier` is tax-ID-bound — but proving and per-app login
 * continuity both break.)
 *
 * `HolderSeedProvider` is the seam for *where the stable seed comes from*:
 *
 *  - `PasskeyPrfSeedProvider` — production. Derives the seed from a WebAuthn
 *    passkey via the `prf` extension; syncs across devices via platform
 *    passkey sync, surviving device loss, with no wallet.
 *  - `IndexedDbHolderSeedProvider` — provisional fallback. Persists a random
 *    seed in IndexedDB; stable per browser profile only.
 */

/** Length of a `holder_seed` in bytes — the 3rd argument to `p7s_prove`. */
export const HOLDER_SEED_BYTES = 32;

/** Source of the holder's stable `holder_seed`. */
export interface HolderSeedProvider {
  /**
   * Return the holder's stable 32-byte seed, creating and persisting one on
   * first use. Subsequent calls return the same bytes.
   */
  getOrCreate(): Promise<Uint8Array>;
}

/* ── IndexedDB-backed provisional provider ──────────────────────────────── */

const DB_NAME = 'siwq-web';
const DB_VERSION = 1;
const STORE = 'holder';
const SEED_KEY = 'holder_seed';

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () =>
      reject(req.error ?? new Error('IndexedDB: open failed'));
  });
}

function readSeed(db: IDBDatabase): Promise<Uint8Array | null> {
  return new Promise((resolve, reject) => {
    const req = db
      .transaction(STORE, 'readonly')
      .objectStore(STORE)
      .get(SEED_KEY);
    req.onsuccess = () => {
      const v: unknown = req.result;
      if (v instanceof Uint8Array) resolve(v);
      else if (v instanceof ArrayBuffer) resolve(new Uint8Array(v));
      else resolve(null);
    };
    req.onerror = () =>
      reject(req.error ?? new Error('IndexedDB: read failed'));
  });
}

function writeSeed(db: IDBDatabase, seed: Uint8Array): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(seed, SEED_KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () =>
      reject(tx.error ?? new Error('IndexedDB: write failed'));
  });
}

/**
 * PROVISIONAL `HolderSeedProvider` — persists a random seed in IndexedDB.
 * Stable per browser profile only; does NOT survive cleared storage, a new
 * device, or device loss. Used as the fallback when the passkey `prf` route
 * is unavailable.
 */
export class IndexedDbHolderSeedProvider implements HolderSeedProvider {
  async getOrCreate(): Promise<Uint8Array> {
    if (typeof indexedDB === 'undefined') {
      throw new Error('holder_seed: IndexedDB is unavailable in this browser');
    }
    const db = await openDb();
    try {
      const existing = await readSeed(db);
      if (existing && existing.length === HOLDER_SEED_BYTES) return existing;

      const seed = crypto.getRandomValues(new Uint8Array(HOLDER_SEED_BYTES));
      await writeSeed(db, seed);
      return seed;
    } finally {
      db.close();
    }
  }
}

/* ── WebAuthn passkey PRF provider (production) ──────────────────────────── */

/**
 * Fixed app-domain PRF salt input. MUST stay constant forever — changing it
 * changes every holder's derived seed. The actual 32-byte salt fed to the
 * authenticator is its SHA-256 (see `prfSalt`).
 */
const PRF_SALT_DOMAIN = 'siwq:holder-seed:prf-salt:v1';

/** HKDF `info` — domain-separates the seed from the raw PRF output. */
const SEED_KDF_INFO = 'siwq:holder-seed:hkdf:v1';

/** localStorage key holding the (non-secret) passkey credential id, base64. */
const CRED_ID_LS_KEY = 'siwq:holder-seed:passkey-credential-id';

/**
 * Thrown when the passkey route is *structurally* unavailable (no `prf`
 * support). Triggers the fallback provider rather than surfacing an error —
 * unlike e.g. a user-cancelled prompt, which is a real error.
 */
class PrfUnsupportedError extends Error {}

/* Local WebAuthn `prf` extension typings — lib.dom.d.ts coverage of the
   extension varies across TypeScript versions, so we declare what we use and
   cast at the API boundary. */
interface PrfEvalInput {
  prf: { eval: { first: BufferSource } };
}
interface PrfExtensionOutput {
  prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
}

function bytesToBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/** Whether the WebAuthn API surface exists at all. */
function webAuthnAvailable(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof PublicKeyCredential !== 'undefined' &&
    !!navigator.credentials?.create &&
    !!navigator.credentials.get
  );
}

/** The fixed 32-byte PRF salt = SHA-256(PRF_SALT_DOMAIN). Memoised. */
let prfSaltCache: Uint8Array<ArrayBuffer> | null = null;
async function prfSalt(): Promise<Uint8Array<ArrayBuffer>> {
  if (!prfSaltCache) {
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(PRF_SALT_DOMAIN),
    );
    prfSaltCache = new Uint8Array(digest);
  }
  return prfSaltCache;
}

/** `holder_seed = HKDF-SHA256(ikm = PRF output, info = SEED_KDF_INFO)`. */
async function deriveSeed(
  prfOutput: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(SEED_KDF_INFO),
    },
    key,
    HOLDER_SEED_BYTES * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Production `HolderSeedProvider` — derives a stable `holder_seed` from a
 * WebAuthn passkey via the `prf` extension.
 *
 * `holder_seed = HKDF(passkey-PRF(fixed app salt))`. The PRF is deterministic
 * per (credential, salt), and the passkey syncs across the holder's devices
 * (iCloud Keychain / Google Password Manager) — so the same holder derives
 * the same seed everywhere, surviving device loss, with no wallet.
 *
 * The SAME derived seed must feed both the `holder_seed_commit` in the
 * QES-signed binding JSON and the 3rd argument to `p7s_prove`.
 *
 * When the passkey route is unavailable (no platform authenticator, or an
 * authenticator without the `prf` extension), the provider delegates to the
 * `fallback` provider if one was supplied. A user-cancelled prompt is NOT a
 * fallback case — it is surfaced as an error, since silently substituting a
 * different seed would break login continuity.
 */
export class PasskeyPrfSeedProvider implements HolderSeedProvider {
  constructor(private readonly fallback?: HolderSeedProvider) {}

  async getOrCreate(): Promise<Uint8Array> {
    if (!webAuthnAvailable()) {
      return this.delegateOrThrow('WebAuthn is unavailable in this browser');
    }

    // A false result cleanly separates "no authenticator at all" (→ fallback)
    // from a later `NotAllowedError` (→ a genuine user cancellation).
    let platformAvailable = false;
    try {
      platformAvailable =
        await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    } catch {
      platformAvailable = false;
    }
    if (!platformAvailable) {
      return this.delegateOrThrow('no platform authenticator available');
    }

    try {
      const credentialId = await this.ensureCredential();
      const prfOutput = await this.evaluatePrf(credentialId);
      if (!prfOutput) {
        throw new PrfUnsupportedError(
          'the authenticator returned no prf result',
        );
      }
      return await deriveSeed(prfOutput);
    } catch (err) {
      if (err instanceof PrfUnsupportedError) {
        return this.delegateOrThrow(err.message);
      }
      // Genuine failure (e.g. the user cancelled) — surface it. Do NOT
      // silently fall back: that would yield a different seed than the
      // holder's real passkey seed.
      throw err instanceof Error ? err : new Error(String(err));
    }
  }

  private delegateOrThrow(reason: string): Promise<Uint8Array> {
    if (!this.fallback) {
      throw new Error(`holder_seed: passkey unavailable — ${reason}`);
    }
    console.warn(
      `holder_seed: passkey PRF unavailable (${reason}); ` +
        'falling back to the provisional IndexedDB provider.',
    );
    return this.fallback.getOrCreate();
  }

  /** Return the passkey credential id, registering one on first use. */
  private async ensureCredential(): Promise<Uint8Array<ArrayBuffer>> {
    const stored = localStorage.getItem(CRED_ID_LS_KEY);
    if (stored) return base64ToBytes(stored);

    const created = (await navigator.credentials.create({
      publicKey: {
        rp: { name: 'Sign in with QES' },
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: 'siwq-holder',
          displayName: 'Sign in with QES',
        },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 }, // ES256
          { type: 'public-key', alg: -257 }, // RS256
        ],
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'preferred',
        },
        // Enable `prf`; it is evaluated per-login in `evaluatePrf`.
        extensions: { prf: {} } as unknown as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!created) {
      throw new Error('passkey registration returned no credential');
    }
    const ext = created.getClientExtensionResults() as unknown as
      PrfExtensionOutput;
    if (ext.prf?.enabled === false) {
      throw new PrfUnsupportedError(
        'the authenticator did not enable the prf extension',
      );
    }

    const id = new Uint8Array(created.rawId);
    localStorage.setItem(CRED_ID_LS_KEY, bytesToBase64(id));
    return id;
  }

  /** Evaluate the passkey PRF at the fixed app salt → raw PRF output. */
  private async evaluatePrf(
    credentialId: Uint8Array<ArrayBuffer>,
  ): Promise<Uint8Array<ArrayBuffer> | null> {
    const prfInput: PrfEvalInput = {
      prf: { eval: { first: await prfSalt() } },
    };
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: 'public-key', id: credentialId }],
        userVerification: 'preferred',
        extensions: prfInput as unknown as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!assertion) return null;
    const ext = assertion.getClientExtensionResults() as unknown as
      PrfExtensionOutput;
    const first = ext.prf?.results?.first;
    return first ? new Uint8Array(first) : null;
  }
}

/* ── the provider the app uses ──────────────────────────────────────────── */

/**
 * Whether the app is on the dev/fixture seed path — the URL carries
 * `?holderSeed=indexeddb`. On that path the IndexedDB provider is used
 * directly (see `selectHolderSeedProvider`) and fixture-only diagnostics are
 * enabled (the worker logs the raw `holder_seed`).
 */
export function isForcedIndexedDbSeed(): boolean {
  return (
    typeof location !== 'undefined' &&
    new URLSearchParams(location.search).get('holderSeed') === 'indexeddb'
  );
}

/**
 * Select the holder-seed provider.
 *
 * Production: a passkey PRF-derived seed, with the provisional IndexedDB
 * provider as a graceful fallback for browsers/authenticators without the
 * `prf` extension or any platform authenticator.
 *
 * Dev / fixture / harness path (`?holderSeed=indexeddb`): use the IndexedDB
 * provider **directly**, bypassing the passkey route entirely. The fixture
 * path must DETERMINISTICALLY prove with the fixture's pinned seed
 * (`[0x42; 32]`, pre-seeded into IndexedDB). Relying on the passkey provider
 * to "fail and fall back" is not deterministic — a platform or CDP virtual
 * authenticator present in the run would instead derive a real PRF seed,
 * which fails proving with `HolderSeedMismatch`.
 */
function selectHolderSeedProvider(): HolderSeedProvider {
  const indexedDb = new IndexedDbHolderSeedProvider();
  if (isForcedIndexedDbSeed()) {
    console.warn(
      'holder_seed: ?holderSeed=indexeddb — forcing the IndexedDB provider ' +
        '(dev/fixture path; passkey PRF route bypassed).',
    );
    return indexedDb;
  }
  return new PasskeyPrfSeedProvider(indexedDb);
}

/**
 * The provider the app uses. Swap `selectHolderSeedProvider` to change the
 * strategy app-wide.
 */
export const holderSeedProvider: HolderSeedProvider = selectHolderSeedProvider();
