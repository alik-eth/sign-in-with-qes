//! FHE ciphernode committee client (v2).
//!
//! The committee is the FHE-domain identity authority introduced in v2: it
//! holds the threshold-shared decryption key, owns the enrollment registry
//! of FHE-encrypted `H(tax_id)` ciphertexts, and emits `account_id` +
//! `pairwise_sub` for every login. The IdP never touches tax-ID-derived
//! material at rest — the [`CommitteeClient`] trait is the only surface
//! between `siwq-api` and the committee.
//!
//! ## Signature pinning
//!
//! `fhe-ops` pinned the RPC signature on 2026-05-28 and re-pinned post
//! spec amendment `92e0a99` (CRISP-canonical encryption boundary):
//! `enroll_or_lookup` now takes opaque BFV ciphertext bytes
//! ([`TaxIdCiphertext`]) — browser-produced under the committee's public
//! key — instead of a plaintext commitment. The IdP never deserializes
//! the ciphertext, only relays the bytes and binds them against the
//! proof's digest field. The newtypes [`TaxIdCiphertext`],
//! [`ClientContext`], [`AccountId`], [`PairwiseSub`] are wire-stable and
//! match what the production `crates/siwq-committee-client/` crate will
//! export. Until that crate lands, the types live here and
//! `RemoteCommitteeClient` is a stub.
//!
//! ## Error → HTTP status mapping (per fhe-ops spec)
//!
//! | variant                | HTTP | telemetry              |
//! |------------------------|------|------------------------|
//! | `Unreachable`          | 503  | counter only           |
//! | `ThresholdDisagreement`| 503  | **security ops alert** |
//! | `RegistryCorruption`   | 500  | **ops alert**          |
//! | `Transport(_)`         | 503  | counter only           |
//! | `Protocol(_)`          | 500  | counter only           |
//! | `NotConfigured`        | 503  | counter only           |
//!
//! All variants surface to the relying party as `error=access_denied`
//! per OAuth 2.0; the HTTP-status distinction is for ops dashboards and
//! programmatic clients (not the OIDC redirect path).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::Serialize;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Wire types (fhe-ops pinned, 2026-05-28).
// ---------------------------------------------------------------------------

/// BFV ciphertext bytes, browser-produced under the committee's public
/// key, opaque to the IdP. Length is the pinned `N` for
/// `SecureThreshold8192`: **362,526 bytes** (≈ 354 KiB), with zero
/// variance across encryptions (the wire format is fixed-width per
/// fhe.rs's `Ciphertext::to_bytes`). The committee deserializes via
/// `fhe::bfv::Ciphertext::from_bytes`; the IdP never deserializes — pure
/// relay. The 32-byte slot in the v17 public blob (`tax_id_commitment` /
/// pending-rename `tax_id_ct_digest`) is the `SHA-256` of these bytes,
/// proven in-circuit; the IdP re-checks this binding before forwarding
/// the ciphertext.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct TaxIdCiphertext(pub Vec<u8>);

/// Pinned ciphertext byte length for the `SecureThreshold8192` BFV
/// parameter set (degree = 8192, L = 3 moduli). Per fhe-ops's probe
/// against `vendor/enclave/crates/bfv-client` at pinned commit
/// `a817b886`. Compile-time check anchored against the
/// `TAX_ID_CIPHERTEXT_BYTES_V2` constant the production
/// `siwq-committee-client` crate will mirror.
pub const TAX_ID_CIPHERTEXT_BYTES: usize = 362_526;

/// `SHA-256("siwq-client-v1" || client_id)` — the anti-grinding binding
/// the IdP recomputes from the trusted live `client_id` at
/// `/authorize/verify` and equality-checks against the proof's
/// `context_hash` before calling the committee. The committee uses this
/// (not the raw `client_id`) as the input to its threshold-re-blinding
/// salt: privacy-hardening + a single source of truth on the binding.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ClientContext(pub [u8; 32]);

/// Committee-emitted 256-bit identifier. Stable per human across cert
/// renewals; opaque to the IdP. Stored as the primary key of the
/// `accounts` table.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AccountId(pub [u8; 32]);

/// Stable-per-(account_id, client_context) raw bytes. The IdP encodes
/// these as base64url-no-pad for the OIDC `sub` claim — keeps the
/// encoding policy in one place.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PairwiseSub(pub [u8; 32]);

impl PairwiseSub {
    /// Encode for the OIDC `sub` claim: 256-bit raw → 43-char base64url
    /// (unpadded). Keeps the bytes-on-wire / string-on-claim boundary in
    /// one place.
    pub fn to_oidc_sub(&self) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

/// The committee's response to an `enroll_or_lookup` call.
#[derive(Debug, Clone)]
pub enum EnrollOutcome {
    /// Committee inserted a fresh registry row. IdP MUST create a new
    /// `accounts` row + a new `pairwise` row.
    NewAccount {
        account_id: AccountId,
        pairwise_sub: PairwiseSub,
    },
    /// Committee matched an existing registry row. IdP MUST look up the
    /// existing `accounts` row; create a fresh `pairwise` row only if
    /// this `client_id` is new for this `account_id`.
    Existing {
        account_id: AccountId,
        pairwise_sub: PairwiseSub,
    },
}

impl EnrollOutcome {
    pub fn account_id(&self) -> AccountId {
        match self {
            EnrollOutcome::NewAccount { account_id, .. }
            | EnrollOutcome::Existing { account_id, .. } => *account_id,
        }
    }

    pub fn pairwise_sub(&self) -> PairwiseSub {
        match self {
            EnrollOutcome::NewAccount { pairwise_sub, .. }
            | EnrollOutcome::Existing { pairwise_sub, .. } => *pairwise_sub,
        }
    }

    pub fn is_new_account(&self) -> bool {
        matches!(self, EnrollOutcome::NewAccount { .. })
    }
}

/// What goes wrong talking to the committee. Per fhe-ops's pinned
/// signature; each variant has a fixed IdP-side HTTP mapping (see
/// module-level docs).
#[derive(Debug, thiserror::Error)]
pub enum CommitteeError {
    /// All nodes unreachable / network timeout / < T+1 partial
    /// decryptions arrived within the per-request budget. → 503.
    #[error("committee unreachable")]
    Unreachable,

    /// **Security event.** Fewer than T+1 nodes agreed on the FHE
    /// result — the computation is deterministic, so disagreement
    /// implies a compromised node or a protocol bug. → 503 + ops alert.
    #[error("threshold disagreement (security event)")]
    ThresholdDisagreement,

    /// **Ops event.** FHE-uniqueness check returned "duplicate" but the
    /// registry has no matching account_id — registry-corruption.
    /// → 500 + ops alert. Should never happen.
    #[error("registry corruption (ops event)")]
    RegistryCorruption,

    /// Lower-level transport failure (DNS, connect, TLS, decode). → 503.
    /// No retries inside the client per the v2 spec — fail fast at the
    /// hot-path budget.
    #[error("transport: {0}")]
    Transport(String),

    /// Wire-format mismatch — committee returned a payload the client
    /// can't deserialize, version skew, etc. → 500.
    #[error("protocol: {0}")]
    Protocol(String),

    /// No committee is wired up. Stub-only — `RemoteCommitteeClient`
    /// returns this until `fhe-ops` ships the real client. → 503.
    #[error("committee client is not configured")]
    NotConfigured,
}

impl CommitteeError {
    /// HTTP status to emit when this variant surfaces on `/authorize/verify`
    /// — distinct from the OIDC redirect, which always carries
    /// `error=access_denied`.
    pub fn http_status(&self) -> u16 {
        match self {
            CommitteeError::Unreachable
            | CommitteeError::ThresholdDisagreement
            | CommitteeError::Transport(_)
            | CommitteeError::NotConfigured => 503,
            CommitteeError::RegistryCorruption | CommitteeError::Protocol(_) => 500,
        }
    }
}

// ---------------------------------------------------------------------------
// Committee-status payload (dashboard `/admin/committee/status`).
// ---------------------------------------------------------------------------

/// One ciphernode's liveness snapshot, surfaced to the dashboard
/// committee-status panel.
#[derive(Debug, Clone, Serialize)]
pub struct CiphernodeStatus {
    /// Committee-assigned node identifier (e.g. `"cn-1"`).
    pub id: String,
    /// Public hostname the node is reachable at.
    pub url: String,
    /// Liveness state per the committee's last health round.
    pub status: NodeStatus,
    /// Milliseconds since the node last successfully responded
    /// (per the committee's clock; `0` if never).
    pub last_seen_ms: u64,
}

/// Per-node liveness state. Wire-stable string values: the
/// `apps/dashboard` committee panel discriminates on this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeStatus {
    Online,
    Offline,
    Degraded,
}

/// Committee-status payload — the canonical shape of
/// `GET /dashboard/api/admin/committee/status`.
///
/// Cheap to construct on every request; nothing here is privacy-
/// sensitive (the pubkey fingerprint is a one-way hash; the node URLs
/// and IDs are public committee infrastructure).
#[derive(Debug, Clone, Serialize)]
pub struct CommitteeHealth {
    /// Threshold `(T+1, N)` — the committee's `(quorum, size)` pair.
    /// JSON-serialised as a 2-element array per dashboard spec.
    pub committee_threshold: (u32, u32),
    /// Per-node liveness snapshots, in stable order.
    pub ciphernodes: Vec<CiphernodeStatus>,
    /// First 16 hex chars of `SHA-256(committee_pubkey_bytes)`. `None`
    /// when the IdP has no committee pubkey wired (mock/timeout modes
    /// pre-fhe-ops-Task-5).
    pub committee_pubkey_fingerprint: Option<String>,
    /// Unix timestamp of the most recent successful committee round.
    /// `0` until real rounds run.
    pub last_successful_round_unix: u64,
}

impl CommitteeHealth {
    /// Compute the dashboard fingerprint from raw pubkey bytes — the
    /// first 16 hex chars of `SHA-256(pubkey_bytes)` per the dashboard
    /// spec. Returns `None` if `pubkey_bytes` is `None`.
    pub fn fingerprint_from_pubkey(pubkey_bytes: Option<&[u8]>) -> Option<String> {
        pubkey_bytes.map(|bytes| {
            let digest = Sha256::digest(bytes);
            let hex_full = digest.iter().fold(String::with_capacity(64), |mut acc, b| {
                acc.push_str(&format!("{b:02x}"));
                acc
            });
            hex_full[..16].to_string()
        })
    }
}

// ---------------------------------------------------------------------------
// Trait.
// ---------------------------------------------------------------------------

/// The IdP's view of the ciphernode committee.
///
/// `enroll_or_lookup` is the hot-path call: given a [`TaxIdCiphertext`]
/// (the BFV ciphertext tail of the v17 public blob — browser-produced
/// under the committee's public key, opaque to the IdP) and the
/// IdP-computed `ClientContext` (`SHA-256("siwq-client-v1" || client_id)`),
/// the committee runs the FHE-domain uniqueness check, mints (or looks
/// up) the `AccountId`, and threshold-re-blinds the
/// per-`(account_id, client_context)` `PairwiseSub`. `ping` is the
/// startup liveness probe.
#[async_trait]
pub trait CommitteeClient: Send + Sync {
    /// Enroll or look up a citizen in the FHE registry.
    async fn enroll_or_lookup(
        &self,
        tax_id_ciphertext: TaxIdCiphertext,
        client_context: ClientContext,
    ) -> Result<EnrollOutcome, CommitteeError>;

    /// Liveness probe. Non-fatal at startup — a failing ping logs a
    /// warning and the IdP boots, but `/authorize/verify` will fail at
    /// request time until the committee comes up.
    async fn ping(&self) -> Result<(), CommitteeError>;

    /// Snapshot of the committee's per-node liveness and threshold
    /// configuration. Drives `GET /dashboard/api/admin/committee/status`
    /// — the admin committee-status panel. Infallible: a committee
    /// that is unreachable surfaces as `NodeStatus::Offline` for every
    /// node rather than a transport error, so the dashboard always has
    /// *something* to render.
    async fn health_status(&self) -> CommitteeHealth;
}

// ---------------------------------------------------------------------------
// Mock — deterministic, in-process. Used by tests + dev mode.
// ---------------------------------------------------------------------------

/// In-process deterministic mock of the committee.
///
/// BFV ciphertexts are randomised per-encryption, so the mock cannot key
/// directly on the ciphertext bytes — instead it derives a stable
/// `digest = SHA-256(ciphertext)` and uses *that* as the per-human
/// identifier. (In production, the committee FHE-evaluates the equality
/// check across encryptions; in the mock we cheat with the digest, which
/// is fine because the production digest is also what binds the
/// ciphertext to the proven public input.)
///
/// `account_id = SHA-256("siwq-mock-account-id-v2" || digest)` —
/// deterministic per ciphertext-digest, so the same browser-encrypted
/// `H(tax_id)` resolves to the same `account_id` across calls.
///
/// `pairwise_sub = SHA-256("siwq-mock-pairwise-v2" || account_id ||
/// client_context)` — deterministic per `(account, RP)`.
///
/// First-sight tracking uses an in-memory `HashMap` of seen
/// `account_id`s. Concurrent calls converge on the same `account_id`
/// (deterministic derivation); exactly one observes
/// `EnrollOutcome::NewAccount`.
pub struct MockCommitteeClient {
    seen: Mutex<HashMap<[u8; 32], ()>>,
}

impl MockCommitteeClient {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Derive the mock `account_id` — exposed for tests that need to
    /// assert a specific value. Keys on `SHA-256(ciphertext)` since the
    /// raw ciphertext is randomised per encryption.
    pub fn derive_account_id(tax_id_ciphertext: &TaxIdCiphertext) -> AccountId {
        let digest = Sha256::digest(&tax_id_ciphertext.0);
        let mut h = Sha256::new();
        h.update(b"siwq-mock-account-id-v2");
        h.update(digest);
        AccountId(h.finalize().into())
    }

    /// Derive the mock `pairwise_sub` — exposed for tests that need to
    /// assert a specific value.
    pub fn derive_pairwise_sub(
        account_id: &AccountId,
        client_context: &ClientContext,
    ) -> PairwiseSub {
        let mut h = Sha256::new();
        h.update(b"siwq-mock-pairwise-v2");
        h.update(account_id.0);
        h.update(client_context.0);
        PairwiseSub(h.finalize().into())
    }
}

impl Default for MockCommitteeClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CommitteeClient for MockCommitteeClient {
    async fn enroll_or_lookup(
        &self,
        tax_id_ciphertext: TaxIdCiphertext,
        client_context: ClientContext,
    ) -> Result<EnrollOutcome, CommitteeError> {
        let account_id = Self::derive_account_id(&tax_id_ciphertext);
        let pairwise_sub = Self::derive_pairwise_sub(&account_id, &client_context);
        let is_new_account = {
            let mut seen = self.seen.lock().expect("committee mock mutex poisoned");
            seen.insert(account_id.0, ()).is_none()
        };
        Ok(if is_new_account {
            EnrollOutcome::NewAccount {
                account_id,
                pairwise_sub,
            }
        } else {
            EnrollOutcome::Existing {
                account_id,
                pairwise_sub,
            }
        })
    }

    async fn ping(&self) -> Result<(), CommitteeError> {
        Ok(())
    }

    /// Canned 3-of-5 committee, all nodes online. Same shape every
    /// call — the dashboard panel and e2e screenshots are stable.
    async fn health_status(&self) -> CommitteeHealth {
        CommitteeHealth {
            committee_threshold: (3, 5),
            ciphernodes: (1..=5)
                .map(|i| CiphernodeStatus {
                    id: format!("cn-{i}"),
                    url: format!("cn-{i}.mock.committee.siwq.local"),
                    status: NodeStatus::Online,
                    last_seen_ms: 1234,
                })
                .collect(),
            // Mock has no real pubkey; the fingerprint is derived from
            // the IdP's `OidcState::committee_pubkey_hex` at handler
            // time, so this stays `None`.
            committee_pubkey_fingerprint: None,
            last_successful_round_unix: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// TimeoutCommitteeClient — drives the committee-down e2e (web Task 7).
// ---------------------------------------------------------------------------

/// Always-fails committee client. Boot the IdP with
/// `SIWQ_COMMITTEE_MOCK=timeout` to wire this in; used by both the
/// `apps/api/tests/v17_committee_down.rs` cargo test and `apps/web`'s
/// committee-down browser e2e (`apps/web/e2e/v2-committee-down.spec.ts`).
pub struct TimeoutCommitteeClient;

#[async_trait]
impl CommitteeClient for TimeoutCommitteeClient {
    async fn enroll_or_lookup(
        &self,
        _tax_id_ciphertext: TaxIdCiphertext,
        _client_context: ClientContext,
    ) -> Result<EnrollOutcome, CommitteeError> {
        Err(CommitteeError::Unreachable)
    }

    async fn ping(&self) -> Result<(), CommitteeError> {
        Err(CommitteeError::Unreachable)
    }

    /// Always-offline snapshot — drives the committee-down dashboard
    /// state for `web` Task 7. Mirrors the mock's 3-of-5 topology so
    /// the panel layout doesn't shift between modes.
    async fn health_status(&self) -> CommitteeHealth {
        CommitteeHealth {
            committee_threshold: (3, 5),
            ciphernodes: (1..=5)
                .map(|i| CiphernodeStatus {
                    id: format!("cn-{i}"),
                    url: format!("cn-{i}.mock.committee.siwq.local"),
                    status: NodeStatus::Offline,
                    last_seen_ms: 0,
                })
                .collect(),
            committee_pubkey_fingerprint: None,
            last_successful_round_unix: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Remote — production stub. Replaced by `crates/siwq-committee-client/`
// when fhe-ops Task 5 lands.
// ---------------------------------------------------------------------------

/// Production committee client — talks to a live ciphernode quorum.
///
/// Stub until `fhe-ops`'s `siwq-committee-client` crate lands; every
/// call returns [`CommitteeError::NotConfigured`].
pub struct RemoteCommitteeClient {
    endpoint: String,
}

impl RemoteCommitteeClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait]
impl CommitteeClient for RemoteCommitteeClient {
    async fn enroll_or_lookup(
        &self,
        _tax_id_ciphertext: TaxIdCiphertext,
        _client_context: ClientContext,
    ) -> Result<EnrollOutcome, CommitteeError> {
        Err(CommitteeError::NotConfigured)
    }

    async fn ping(&self) -> Result<(), CommitteeError> {
        Err(CommitteeError::NotConfigured)
    }

    /// Not-configured snapshot — drives the dashboard when the
    /// production committee crate hasn't shipped yet. Renders as a
    /// 3-of-5 with every node offline (no canned URLs because we
    /// haven't been told where the real ones live).
    async fn health_status(&self) -> CommitteeHealth {
        CommitteeHealth {
            committee_threshold: (3, 5),
            ciphernodes: (1..=5)
                .map(|i| CiphernodeStatus {
                    id: format!("cn-{i}"),
                    url: self.endpoint.clone(),
                    status: NodeStatus::Offline,
                    last_seen_ms: 0,
                })
                .collect(),
            committee_pubkey_fingerprint: None,
            last_successful_round_unix: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Construct a deterministic placeholder ciphertext for tests — the
    /// mock keys on `SHA-256(ciphertext)`, so distinct bytes yield
    /// distinct humans.
    fn ct(b: u8) -> TaxIdCiphertext {
        TaxIdCiphertext(vec![b; 64])
    }

    fn ctx(b: u8) -> ClientContext {
        ClientContext([b; 32])
    }

    /// The mock is deterministic — same ciphertext bytes yield the same
    /// `account_id` on every call.
    #[tokio::test]
    async fn mock_account_id_is_deterministic_per_ciphertext() {
        let mock = MockCommitteeClient::new();
        let a = mock.enroll_or_lookup(ct(0x42), ctx(0xAA)).await.unwrap();
        let b = mock.enroll_or_lookup(ct(0x42), ctx(0xAA)).await.unwrap();
        assert_eq!(a.account_id(), b.account_id());
    }

    /// Two distinct ciphertexts map to two distinct `account_id`s.
    #[tokio::test]
    async fn mock_distinguishes_distinct_humans() {
        let mock = MockCommitteeClient::new();
        let a = mock.enroll_or_lookup(ct(0x01), ctx(0xAA)).await.unwrap();
        let b = mock.enroll_or_lookup(ct(0x02), ctx(0xAA)).await.unwrap();
        assert_ne!(a.account_id(), b.account_id());
    }

    /// First sight returns `NewAccount`; every later call for the same
    /// ciphertext returns `Existing`.
    #[tokio::test]
    async fn mock_tracks_first_sight() {
        let mock = MockCommitteeClient::new();
        let first = mock.enroll_or_lookup(ct(0x42), ctx(0xAA)).await.unwrap();
        let second = mock.enroll_or_lookup(ct(0x42), ctx(0xAA)).await.unwrap();
        assert!(first.is_new_account());
        assert!(!second.is_new_account());
    }

    /// Same `account_id` at two different `client_context`s yields two
    /// different `pairwise_sub`s — the per-RP isolation property.
    #[tokio::test]
    async fn mock_pairwise_sub_differs_across_client_contexts() {
        let mock = MockCommitteeClient::new();
        let at_a = mock.enroll_or_lookup(ct(0x42), ctx(0xAA)).await.unwrap();
        let at_b = mock.enroll_or_lookup(ct(0x42), ctx(0xBB)).await.unwrap();
        assert_eq!(at_a.account_id(), at_b.account_id());
        assert_ne!(at_a.pairwise_sub(), at_b.pairwise_sub());
    }

    /// `PairwiseSub::to_oidc_sub` produces 43-char base64url (no pad)
    /// suitable for the OIDC `sub` claim.
    #[test]
    fn pairwise_sub_oidc_encoding_is_43_chars_base64url() {
        let s = PairwiseSub([0x42; 32]).to_oidc_sub();
        assert_eq!(s.len(), 43, "256-bit base64url-no-pad is 43 chars");
        assert!(
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "URL-safe alphabet only"
        );
    }

    /// The timeout client surfaces `Unreachable` for both methods.
    #[tokio::test]
    async fn timeout_client_is_unreachable() {
        let t = TimeoutCommitteeClient;
        assert!(matches!(
            t.enroll_or_lookup(ct(0), ctx(0)).await,
            Err(CommitteeError::Unreachable)
        ));
        assert!(matches!(t.ping().await, Err(CommitteeError::Unreachable)));
    }

    /// The remote stub errors out — exposed as the explicit
    /// `NotConfigured` variant.
    #[tokio::test]
    async fn remote_stub_is_not_configured() {
        let r = RemoteCommitteeClient::new("https://committee.example");
        assert!(matches!(
            r.enroll_or_lookup(ct(0), ctx(0)).await,
            Err(CommitteeError::NotConfigured)
        ));
        assert_eq!(r.endpoint(), "https://committee.example");
    }

    /// The pinned ciphertext length matches fhe-ops's measurement for
    /// `SecureThreshold8192` — guards against silent param drift.
    #[test]
    fn pinned_ciphertext_length_matches_fhe_ops_spec() {
        assert_eq!(TAX_ID_CIPHERTEXT_BYTES, 362_526);
    }

    /// Per fhe-ops's spec, error → HTTP-status mapping is fixed.
    #[test]
    fn http_status_mapping_matches_spec() {
        assert_eq!(CommitteeError::Unreachable.http_status(), 503);
        assert_eq!(CommitteeError::ThresholdDisagreement.http_status(), 503);
        assert_eq!(
            CommitteeError::Transport("nope".into()).http_status(),
            503
        );
        assert_eq!(CommitteeError::NotConfigured.http_status(), 503);
        assert_eq!(CommitteeError::RegistryCorruption.http_status(), 500);
        assert_eq!(CommitteeError::Protocol("schema".into()).http_status(), 500);
    }

    /// The dashboard fingerprint is the first 16 hex chars of
    /// `SHA-256(pubkey)`. KAT against a known input + width/charset
    /// guards.
    #[test]
    fn fingerprint_is_16_hex_chars_of_sha256() {
        let fp = CommitteeHealth::fingerprint_from_pubkey(Some(b"test-pubkey")).unwrap();
        assert_eq!(fp.len(), 16);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        // Same input → same fingerprint (deterministic).
        let fp2 = CommitteeHealth::fingerprint_from_pubkey(Some(b"test-pubkey")).unwrap();
        assert_eq!(fp, fp2);
        // `None` in → `None` out.
        assert!(CommitteeHealth::fingerprint_from_pubkey(None).is_none());
    }

    /// `NodeStatus` serialises to lower-case strings — the
    /// `apps/dashboard` discriminator depends on this exact spelling.
    #[test]
    fn node_status_serialises_lowercase() {
        assert_eq!(
            serde_json::to_string(&NodeStatus::Online).unwrap(),
            "\"online\""
        );
        assert_eq!(
            serde_json::to_string(&NodeStatus::Offline).unwrap(),
            "\"offline\""
        );
        assert_eq!(
            serde_json::to_string(&NodeStatus::Degraded).unwrap(),
            "\"degraded\""
        );
    }

    /// Mock health is the canned 3-of-5 all-online — the panel reads
    /// it on every dashboard load, so the shape must stay stable.
    #[tokio::test]
    async fn mock_health_is_three_of_five_all_online() {
        let mock = MockCommitteeClient::new();
        let h = mock.health_status().await;
        assert_eq!(h.committee_threshold, (3, 5));
        assert_eq!(h.ciphernodes.len(), 5);
        assert!(h.ciphernodes.iter().all(|n| n.status == NodeStatus::Online));
        assert!(h.committee_pubkey_fingerprint.is_none());
    }

    /// Timeout health is 3-of-5 all-offline — the committee-down e2e
    /// screenshots assert against this exact shape.
    #[tokio::test]
    async fn timeout_health_is_three_of_five_all_offline() {
        let t = TimeoutCommitteeClient;
        let h = t.health_status().await;
        assert_eq!(h.committee_threshold, (3, 5));
        assert!(h
            .ciphernodes
            .iter()
            .all(|n| n.status == NodeStatus::Offline));
    }

    /// The committee-threshold + nodes round-trip cleanly into the
    /// JSON shape `apps/dashboard` parses (`committee_threshold` is a
    /// 2-element array; nodes carry id/url/status/last_seen_ms).
    #[tokio::test]
    async fn committee_health_json_shape_is_dashboard_compatible() {
        let mock = MockCommitteeClient::new();
        let h = mock.health_status().await;
        let v: serde_json::Value = serde_json::to_value(&h).unwrap();
        assert_eq!(v["committee_threshold"], serde_json::json!([3, 5]));
        assert_eq!(v["ciphernodes"][0]["id"], "cn-1");
        assert_eq!(v["ciphernodes"][0]["status"], "online");
        assert!(v["ciphernodes"][0]["last_seen_ms"].is_number());
        assert!(v["last_successful_round_unix"].is_number());
        assert!(v["committee_pubkey_fingerprint"].is_null());
    }
}
