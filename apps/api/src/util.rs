//! Small shared helpers: time, randomness, hashing, base64, logging.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::ApiError;

/// Current Unix time in whole seconds.
pub fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The current UTC calendar date as a `YYYYMMDD u32` (e.g. `2026-05-23 →
/// 20260523`). The 3b Proof-of-Adulthood `reference_date` — pinned at
/// challenge-issue time, stashed on the `challenges` row, and re-checked
/// against the blob's `reference_date` at `POST /authorize/verify`.
///
/// The cross-midnight UTC race is a known benign edge case — a login that
/// starts at 23:59:59 UTC and reaches `/auth/challenge` at 00:00:00 UTC
/// may see two different dates between `GET /authorize`'s island and the
/// stash; the user retries and the next attempt is self-consistent.
pub fn reference_date_today_utc() -> u32 {
    let now = time::OffsetDateTime::now_utc();
    let date = now.date();
    (date.year() as u32) * 10000 + (u8::from(date.month()) as u32) * 100 + (date.day() as u32)
}

/// `n` cryptographically-random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rng().fill_bytes(&mut buf);
    buf
}

/// Lowercase-hex string of `n` random bytes.
pub fn random_hex(n: usize) -> String {
    hex::encode(random_bytes(n))
}

/// SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Standard-alphabet base64 encode.
pub fn b64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Standard-alphabet base64 decode, surfacing failures as `400 Bad Request`.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, ApiError> {
    STANDARD
        .decode(s.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid base64: {e}")))
}

/// Initialise tracing once; safe to call repeatedly (tests).
pub fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,siwq_api=debug"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}
