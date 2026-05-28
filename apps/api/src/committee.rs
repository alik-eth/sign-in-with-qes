//! FHE ciphernode committee client (v2).
//!
//! The committee is the FHE-domain identity authority introduced in v2: it
//! holds the threshold-shared decryption key, owns the enrollment registry
//! of FHE-encrypted `H(tax_id)` ciphertexts, and emits `account_id` +
//! `pairwise_sub` for every login. The IdP never touches tax-ID-derived
//! material at rest — the [`CommitteeClient`] trait is the only surface
//! between `siwq-api` and the committee.
//!
//! Production wiring (`RemoteCommitteeClient`) sits in front of the typed
//! RPC the `fhe-ops` worker is shipping (`crates/siwq-committee-client/`).
//! Until that crate lands, [`RemoteCommitteeClient`] errors at call time
//! and the IdP startup health check logs a warning — the IdP still boots,
//! but `/authorize/verify` cannot succeed without a live committee.
//!
//! For tests, [`MockCommitteeClient`] is the deterministic in-process
//! stand-in: it derives `account_id` from `tax_id_commitment` via a fixed
//! domain-separated hash, deterministically re-blinds `pairwise_sub` per
//! `(account_id, client_id)`, and tracks whether each commitment is a
//! first-sight enrollment or a returning login.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

/// The committee's response to an `enroll_or_lookup` call.
#[derive(Debug, Clone)]
pub struct CommitteeOutcome {
    /// 256-bit committee-emitted identifier — the v2 "1 human = 1 account"
    /// keystone. Stable for the same human across logins.
    pub account_id: [u8; 32],
    /// Deterministically re-blinded subject for `(account_id, client_id)`.
    /// Stable per-(account, RP) by default in v2; per-login fresh re-blind
    /// is deferred to v2.5.
    pub pairwise_sub: String,
    /// Whether this is the first sight of `tax_id_commitment` (a new
    /// `account_id` was minted) or a returning login.
    pub is_new_account: bool,
}

/// What goes wrong talking to the committee.
#[derive(Debug, thiserror::Error)]
pub enum CommitteeError {
    /// The RPC did not return inside the timeout window.
    #[error("committee request timed out")]
    Timeout,
    /// Transport-layer failure (DNS, TLS, connection refused, …).
    #[error("committee transport error: {0}")]
    Transport(String),
    /// The committee rejected the request or returned an unparseable body.
    #[error("committee protocol error: {0}")]
    Protocol(String),
    /// No committee is wired up — production stub that fhe-ops has not
    /// yet replaced with the real client.
    #[error("committee client is not configured")]
    NotConfigured,
}

/// The IdP's view of the ciphernode committee.
///
/// `enroll_or_lookup` is the hot-path call: given a `tax_id_commitment`
/// (the 32-byte v17 public-input commitment) and the RP's `client_id`,
/// the committee runs the FHE-domain uniqueness check, mints (or looks up)
/// the `account_id`, and threshold-re-blinds the per-(account, RP)
/// `pairwise_sub`. `ping` is the startup liveness probe.
#[async_trait]
pub trait CommitteeClient: Send + Sync {
    /// Enroll or look up a citizen in the FHE registry. Returns the
    /// committee-emitted `account_id` and the per-RP stable
    /// `pairwise_sub`.
    async fn enroll_or_lookup(
        &self,
        tax_id_commitment: [u8; 32],
        client_id: &str,
    ) -> Result<CommitteeOutcome, CommitteeError>;

    /// Liveness probe. Non-fatal at startup — a failing ping logs a
    /// warning and the IdP boots, but `/authorize/verify` will fail at
    /// request time until the committee comes up.
    async fn ping(&self) -> Result<(), CommitteeError>;
}

// ---------------------------------------------------------------------------
// Mock — deterministic, in-process. Used by tests + dev mode.
// ---------------------------------------------------------------------------

/// In-process deterministic mock of the committee.
///
/// `account_id = SHA-256("siwq-mock-account-id-v2" || tax_id_commitment)`
/// — deterministic per tax-id commitment, so the same human resolves to
/// the same `account_id` across calls.
///
/// `pairwise_sub = lowercase-hex(SHA-256("siwq-mock-pairwise-v2" ||
/// account_id || client_id))` — deterministic per `(account, RP)`.
///
/// First-sight tracking uses an in-memory `HashSet` of seen `account_id`s,
/// keyed by the literal bytes. Concurrent calls converge on the same
/// `account_id` (deterministic derivation); exactly one observes
/// `is_new_account = true`.
pub struct MockCommitteeClient {
    /// Set of `account_id`s observed so far — `Mutex` not `RwLock` because
    /// every call mutates.
    seen: Mutex<HashMap<[u8; 32], ()>>,
}

impl MockCommitteeClient {
    /// A fresh mock with no prior enrollments.
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Derive the mock `account_id` from `tax_id_commitment` — exposed for
    /// tests that need to assert a specific value.
    pub fn derive_account_id(tax_id_commitment: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"siwq-mock-account-id-v2");
        h.update(tax_id_commitment);
        h.finalize().into()
    }

    /// Derive the mock `pairwise_sub` from `(account_id, client_id)` —
    /// exposed for tests that need to assert a specific value.
    pub fn derive_pairwise_sub(account_id: &[u8; 32], client_id: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"siwq-mock-pairwise-v2");
        h.update(account_id);
        h.update(client_id.as_bytes());
        hex::encode(h.finalize())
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
        tax_id_commitment: [u8; 32],
        client_id: &str,
    ) -> Result<CommitteeOutcome, CommitteeError> {
        let account_id = Self::derive_account_id(&tax_id_commitment);
        let pairwise_sub = Self::derive_pairwise_sub(&account_id, client_id);
        let is_new_account = {
            let mut seen = self.seen.lock().expect("committee mock mutex poisoned");
            seen.insert(account_id, ()).is_none()
        };
        Ok(CommitteeOutcome {
            account_id,
            pairwise_sub,
            is_new_account,
        })
    }

    async fn ping(&self) -> Result<(), CommitteeError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Remote — production stub. Replaced by `crates/siwq-committee-client/`
// when fhe-ops Task 5 lands.
// ---------------------------------------------------------------------------

/// Production committee client — talks to a live ciphernode quorum.
///
/// This is a stub until `fhe-ops`'s `siwq-committee-client` crate lands;
/// every call returns [`CommitteeError::NotConfigured`]. Keeping the type
/// in place lets the IdP wire `OidcState::committee` at startup against a
/// configured `SIWQ_COMMITTEE_ENDPOINT` and surface the missing wiring as
/// a clear runtime error rather than a panic or `unimplemented!()`.
pub struct RemoteCommitteeClient {
    endpoint: String,
}

impl RemoteCommitteeClient {
    /// Construct against a committee RPC endpoint URL.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }

    /// The configured endpoint, for diagnostics.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait]
impl CommitteeClient for RemoteCommitteeClient {
    async fn enroll_or_lookup(
        &self,
        _tax_id_commitment: [u8; 32],
        _client_id: &str,
    ) -> Result<CommitteeOutcome, CommitteeError> {
        Err(CommitteeError::NotConfigured)
    }

    async fn ping(&self) -> Result<(), CommitteeError> {
        Err(CommitteeError::NotConfigured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mock is deterministic — the same `tax_id_commitment` yields the
    /// same `account_id` on every call.
    #[tokio::test]
    async fn mock_account_id_is_deterministic_per_tax_id() {
        let mock = MockCommitteeClient::new();
        let tax = [0x42u8; 32];
        let a = mock.enroll_or_lookup(tax, "client-a").await.unwrap();
        let b = mock.enroll_or_lookup(tax, "client-a").await.unwrap();
        assert_eq!(a.account_id, b.account_id);
    }

    /// Two distinct `tax_id_commitment`s map to two distinct `account_id`s.
    #[tokio::test]
    async fn mock_distinguishes_distinct_humans() {
        let mock = MockCommitteeClient::new();
        let a = mock
            .enroll_or_lookup([0x01; 32], "client-a")
            .await
            .unwrap();
        let b = mock
            .enroll_or_lookup([0x02; 32], "client-a")
            .await
            .unwrap();
        assert_ne!(a.account_id, b.account_id);
    }

    /// `is_new_account` is true on first sight and false on every later
    /// call for the same commitment.
    #[tokio::test]
    async fn mock_tracks_first_sight() {
        let mock = MockCommitteeClient::new();
        let tax = [0x42u8; 32];
        let first = mock.enroll_or_lookup(tax, "rp").await.unwrap();
        let second = mock.enroll_or_lookup(tax, "rp").await.unwrap();
        assert!(first.is_new_account);
        assert!(!second.is_new_account);
    }

    /// The same `account_id` at two different `client_id`s yields two
    /// different `pairwise_sub`s — the per-RP isolation property.
    #[tokio::test]
    async fn mock_pairwise_sub_differs_across_relying_parties() {
        let mock = MockCommitteeClient::new();
        let tax = [0x42u8; 32];
        let at_a = mock.enroll_or_lookup(tax, "client-a").await.unwrap();
        let at_b = mock.enroll_or_lookup(tax, "client-b").await.unwrap();
        assert_eq!(at_a.account_id, at_b.account_id);
        assert_ne!(at_a.pairwise_sub, at_b.pairwise_sub);
    }

    /// The remote stub errors out — exposed as the explicit
    /// `NotConfigured` variant.
    #[tokio::test]
    async fn remote_stub_is_not_configured() {
        let r = RemoteCommitteeClient::new("https://committee.example");
        let err = r
            .enroll_or_lookup([0u8; 32], "client-a")
            .await
            .expect_err("remote stub must error");
        assert!(matches!(err, CommitteeError::NotConfigured));
    }
}
