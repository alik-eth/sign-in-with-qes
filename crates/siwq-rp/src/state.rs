//! HMAC-signed state-token envelope, single-use lookup key.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("bad encoding")]
    BadEncoding,
    #[error("bad signature")]
    BadSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateBody {
    pub install_id: i64,
    pub chat_user_id: String,
    pub nonce_b64: String,
    pub issued_at: i64,
}

const VERSION: u8 = 1;
type HmacSha256 = Hmac<Sha256>;

pub fn mint(key: &[u8; 32], body: &StateBody) -> String {
    use base64::Engine;
    let json = serde_json::to_vec(body).expect("state body serialize");
    let mut signed = Vec::with_capacity(1 + json.len() + 16);
    signed.push(VERSION);
    signed.extend_from_slice(&json);
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(&signed);
    let tag = mac.finalize().into_bytes();
    signed.extend_from_slice(&tag[..16]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signed)
}

pub fn verify(key: &[u8; 32], token: &str) -> Result<StateBody, StateError> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| StateError::BadEncoding)?;
    if bytes.len() < 1 + 16 || bytes[0] != VERSION {
        return Err(StateError::BadEncoding);
    }
    let (signed, tag) = bytes.split_at(bytes.len() - 16);
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| StateError::BadSignature)?;
    mac.update(signed);
    let computed = mac.finalize().into_bytes();
    // constant-time compare on the 16-byte truncation
    if computed[..16].ct_eq(tag).unwrap_u8() == 0 {
        return Err(StateError::BadSignature);
    }
    let json = &signed[1..];
    serde_json::from_slice(json).map_err(|_| StateError::BadEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> StateBody {
        StateBody {
            install_id: 42,
            chat_user_id: "user-1".into(),
            nonce_b64: "AAAAAAAA".into(),
            issued_at: 1_700_000_000,
        }
    }

    #[test]
    fn mint_then_verify_round_trips() {
        let k = [9u8; 32];
        let tok = mint(&k, &body());
        let out = verify(&k, &tok).unwrap();
        assert_eq!(out, body());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let k1 = [9u8; 32];
        let k2 = [10u8; 32];
        let tok = mint(&k1, &body());
        assert!(matches!(verify(&k2, &tok), Err(StateError::BadSignature)));
    }

    #[test]
    fn verify_rejects_tampered_body() {
        let k = [9u8; 32];
        let tok = mint(&k, &body());
        let mut bad = tok.clone();
        // flip a payload character
        let mid = bad.len() / 2;
        let ch = bad.as_bytes()[mid];
        let new_ch = if ch == b'A' { 'B' } else { 'A' };
        bad.replace_range(mid..=mid, &new_ch.to_string());
        assert!(matches!(
            verify(&k, &bad),
            Err(StateError::BadSignature) | Err(StateError::BadEncoding)
        ));
    }

    #[test]
    fn verify_rejects_garbage() {
        let k = [9u8; 32];
        assert!(verify(&k, "not-a-token").is_err());
    }
}
