//! Ed25519 signature verification for Discord interaction webhooks.
//!
//! Discord signs every interaction POST with the application's private key.
//! The signed message is `timestamp || raw_body`. Headers carry the hex-encoded
//! signature and the unix-seconds timestamp. We verify against the application's
//! public key (DISCORD_PUBLIC_KEY env var).

#![allow(dead_code)]

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

#[derive(Debug, thiserror::Error)]
pub enum SigError {
    #[error("malformed public key hex")]
    BadKeyHex,
    #[error("invalid public key bytes")]
    BadKeyBytes,
    #[error("malformed signature hex")]
    BadSigHex,
    #[error("invalid signature bytes")]
    BadSigBytes,
    #[error("signature verification failed")]
    VerifyFailed,
}

/// Parse `DISCORD_PUBLIC_KEY` (hex-encoded 32 bytes) into a `VerifyingKey`.
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, SigError> {
    let bytes = hex::decode(hex_key).map_err(|_| SigError::BadKeyHex)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| SigError::BadKeyBytes)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| SigError::BadKeyBytes)
}

/// Verify a Discord interaction signature. `sig_hex` is the X-Signature-Ed25519
/// header value (128 hex chars = 64 bytes). `timestamp` is X-Signature-Timestamp
/// (unix seconds, as the raw string from the header). `body` is the raw POST body bytes.
pub fn verify(
    key: &VerifyingKey,
    sig_hex: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<(), SigError> {
    let sig_bytes = hex::decode(sig_hex).map_err(|_| SigError::BadSigHex)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| SigError::BadSigBytes)?;
    let signature = Signature::from_bytes(&sig_arr);

    let mut msg = Vec::with_capacity(timestamp.len() + body.len());
    msg.extend_from_slice(timestamp.as_bytes());
    msg.extend_from_slice(body);

    key.verify(&msg, &signature).map_err(|_| SigError::VerifyFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    fn fixture_keys() -> (SigningKey, VerifyingKey) {
        let mut csprng = OsRng;
        let sk = SigningKey::generate(&mut csprng);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn sign(sk: &SigningKey, timestamp: &str, body: &[u8]) -> String {
        let mut msg = timestamp.as_bytes().to_vec();
        msg.extend_from_slice(body);
        hex::encode(sk.sign(&msg).to_bytes())
    }

    #[test]
    fn parse_public_key_roundtrips_hex_encoded_key() {
        let (_, vk) = fixture_keys();
        let hex_key = hex::encode(vk.to_bytes());
        let parsed = parse_public_key(&hex_key).unwrap();
        assert_eq!(parsed.to_bytes(), vk.to_bytes());
    }

    #[test]
    fn parse_public_key_rejects_malformed_hex() {
        assert!(matches!(parse_public_key("not-hex"), Err(SigError::BadKeyHex)));
    }

    #[test]
    fn parse_public_key_rejects_wrong_length() {
        let too_short = hex::encode([0u8; 16]);
        assert!(matches!(parse_public_key(&too_short), Err(SigError::BadKeyBytes)));
    }

    #[test]
    fn verify_accepts_valid_signature() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        verify(&vk, &sig, ts, body).unwrap();
    }

    #[test]
    fn verify_rejects_wrong_signature() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        let mut bad = sig.clone();
        // Flip one nibble.
        let mid = bad.len() / 2;
        let ch = bad.as_bytes()[mid];
        let new_ch = if ch == b'0' { '1' } else { '0' };
        bad.replace_range(mid..=mid, &new_ch.to_string());
        assert!(matches!(verify(&vk, &bad, ts, body), Err(SigError::VerifyFailed)));
    }

    #[test]
    fn verify_rejects_tampered_body() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        let tampered = b"{\"type\":2}";
        assert!(matches!(verify(&vk, &sig, ts, tampered), Err(SigError::VerifyFailed)));
    }

    #[test]
    fn verify_rejects_tampered_timestamp() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        assert!(matches!(verify(&vk, &sig, "1700000001", body), Err(SigError::VerifyFailed)));
    }

    #[test]
    fn verify_rejects_malformed_sig_hex() {
        let (_, vk) = fixture_keys();
        assert!(matches!(verify(&vk, "not-hex", "1700000000", b""), Err(SigError::BadSigHex)));
    }
}
