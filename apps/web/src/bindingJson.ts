/**
 * Binding-JSON assembly.
 *
 * Each login the web app assembles this 5-field JSON; the holder QES-signs it
 * out-of-band (producing the `.p7s`), and `p7s_prove` then proves over it.
 * Field formats follow prover-dev's v15 binding-JSON contract:
 *
 *   { "nonce":"0x<64hex>", "context":"<text>",
 *     "holder_seed_commit":"0x<64hex>", "declaration":"<phrase>",
 *     "timestamp":<integer> }
 *
 * `pk` was removed from the signed document entirely in v15 (it was a vestigial
 * field). `declaration` is the v15 Terms-of-Service / Privacy-Policy acceptance
 * statement — circuit-enforced byte-exact (see `DECLARATION_PHRASE`).
 */
import type { Challenge } from './types';

/**
 * The fixed phrase embedded in every binding JSON's `declaration` field —
 * circuit-enforced byte-exact (invariant 10; `build_witness` asserts it).
 *
 * CANONICAL v15 value, published by prover-dev (tasks #13 / #16) and pinned
 * byte-for-byte against the Rust `DECLARATION_PHRASE`. All-ASCII, single-byte:
 * UTF-8 length == 473 bytes. Note "enrolment" is the one-L British spelling —
 * copy exactly; the guards below reject any drift.
 */
export const DECLARATION_PHRASE =
  'I, the Holder of the qualified electronic signature applied to this statement, confirm that I have read, understood, and accept the Sign in with QES Terms of Service and Privacy Policy in force at the time of this statement; that I consent to the processing of my personal data solely as described in that Privacy Policy, for the sole purposes of authenticating me and preventing duplicate enrolment; and that this acceptance is given freely and is legally binding upon me.';

/** Pinned UTF-8 byte length of `DECLARATION_PHRASE`. */
const DECLARATION_PHRASE_LEN = 473;

/**
 * Pinned SHA-256 of the UTF-8 phrase bytes — identical to the hash the Rust
 * side pins, so the two stay byte-identical.
 */
const DECLARATION_PHRASE_SHA256 =
  'ec12e6778a1345ac6d71a6eaedd8bf3c870a582ee02a737c770ecdfdd3f1c485';

/** The declaration phrase's UTF-8 bytes, encoded once at module load. */
const DECLARATION_PHRASE_BYTES = new TextEncoder().encode(DECLARATION_PHRASE);

// Module-load length guard. A drifted phrase must fail loudly here — not as an
// opaque `build_witness` assertion deep inside the prover after a ~16 s prove.
if (DECLARATION_PHRASE_BYTES.length !== DECLARATION_PHRASE_LEN) {
  throw new Error(
    `bindingJson: DECLARATION_PHRASE is ${DECLARATION_PHRASE_BYTES.length} ` +
      `bytes, expected ${DECLARATION_PHRASE_LEN} — the v15 phrase drifted.`,
  );
}

/** Lowercase hex with a `0x` prefix — the binding-JSON encoding for byte fields. */
function hex0x(bytes: Uint8Array): string {
  let s = '0x';
  for (let i = 0; i < bytes.length; i += 1) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

/** Decode a standard-alphabet base64 string to bytes. */
export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/** `holder_seed_commit = SHA-256(0x03 ‖ holder_seed)`. */
async function holderSeedCommit(
  holderSeed: Uint8Array,
): Promise<Uint8Array> {
  const input = new Uint8Array(1 + holderSeed.length);
  input[0] = 0x03;
  input.set(holderSeed, 1);
  const digest = await crypto.subtle.digest('SHA-256', input);
  return new Uint8Array(digest);
}

/** Memoised SHA-256 self-check of `DECLARATION_PHRASE` against its pin. */
let declarationCheck: Promise<void> | null = null;

/**
 * Verify the declaration phrase still hashes to its pinned SHA-256 before a
 * binding JSON is emitted — so a drifted phrase fails fast and clearly rather
 * than producing a proof the circuit silently rejects. Runs once, memoised.
 */
function assertDeclarationPhrase(): Promise<void> {
  if (declarationCheck === null) {
    declarationCheck = (async () => {
      const digest = await crypto.subtle.digest(
        'SHA-256',
        DECLARATION_PHRASE_BYTES,
      );
      const hex = hex0x(new Uint8Array(digest)).slice(2);
      if (hex !== DECLARATION_PHRASE_SHA256) {
        throw new Error(
          `bindingJson: DECLARATION_PHRASE SHA-256 ${hex} ≠ pinned ` +
            `${DECLARATION_PHRASE_SHA256} — the v15 phrase drifted.`,
        );
      }
    })();
  }
  return declarationCheck;
}

/** The assembled binding JSON — the object the holder QES-signs. */
export interface BindingJson {
  /** Freshness nonce from the challenge — `0x` + 64 hex. */
  nonce: string;
  /** Verifier/app context scope (per-app nullifier scoping). */
  context: string;
  /** `SHA-256(0x03 ‖ holder_seed)` — pins the holder's Sybil identity. */
  holder_seed_commit: string;
  /** Fixed consent phrase — see `DECLARATION_PHRASE`. */
  declaration: string;
  /** Unix-seconds anti-replay timestamp. */
  timestamp: number;
}

export interface BindingJsonInputs {
  /** The fresh challenge from `POST /auth/challenge`. */
  challenge: Challenge;
  /** The holder's stable 32-byte seed (from the `HolderSeedProvider`). */
  holderSeed: Uint8Array;
}

/**
 * Assemble the binding JSON for one login. `nonce` is the challenge nonce
 * (base64 from the API, re-encoded as `0x`-hex here); `timestamp` is now.
 *
 * Returns both the structured object (for display) and the UTF-8 bytes
 * (handed off for QES signing — those exact bytes are what gets signed).
 */
export async function buildBindingJson(
  inp: BindingJsonInputs,
): Promise<{ json: BindingJson; bytes: Uint8Array }> {
  // Fail fast if the declaration phrase drifted from its circuit-pinned value.
  await assertDeclarationPhrase();

  const json: BindingJson = {
    nonce: hex0x(base64ToBytes(inp.challenge.nonce)),
    context: inp.challenge.context,
    holder_seed_commit: hex0x(await holderSeedCommit(inp.holderSeed)),
    declaration: DECLARATION_PHRASE,
    timestamp: Math.floor(Date.now() / 1000),
  };
  const bytes = new TextEncoder().encode(JSON.stringify(json));
  return { json, bytes };
}
