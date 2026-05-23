//! ES256 ID-token minting and JWKS serialization.
//!
//! ID tokens are ES256-signed JWTs over the P-256 key configured by
//! `SIWQ_OIDC_SIGNING_KEY`. The matching public key is published as a JWK at
//! `/.well-known/jwks.json`, so relying parties verify tokens with no shared
//! secret. The `kid` is the RFC 7638 JWK thumbprint of that public key —
//! stable across restarts, and the join key for future key rotation.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::ApiError;
use crate::util;

/// ID-token lifetime, in seconds (1 hour).
const ID_TOKEN_TTL_SECS: i64 = 3600;

/// The claim set of a Sign-in-with-QES ID token.
///
/// `acr` is `eidas-qes` (regular mode — uniqueness / account) or
/// `eidas-qes-personhood` (3a privacy mode — personhood only); `amr =
/// ["qes", "zkp"]` advertises that the subject authenticated with a
/// Qualified Electronic Signature, proven in zero knowledge — never a
/// password, never a recoverable identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer — the OIDC `iss`.
    pub iss: String,
    /// Subject — the relying-party-specific pairwise pseudonym.
    pub sub: String,
    /// Audience — the relying party's `client_id`.
    pub aud: String,
    /// Issued-at, Unix seconds.
    pub iat: i64,
    /// Expiry, Unix seconds (`iat + 3600`).
    pub exp: i64,
    /// Echo of the relying party's `/authorize` `nonce`; omitted if absent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub nonce: Option<String>,
    /// Authentication context class — `eidas-qes` or `eidas-qes-personhood`.
    pub acr: String,
    /// Authentication methods — always `["qes", "zkp"]`.
    pub amr: Vec<String>,
    /// 3b — `true` when the relying party required Proof of Adulthood and
    /// the in-circuit `dob + 18y <= reference_date` check passed. Always
    /// `true` when present; omitted entirely otherwise (only an adulthood
    /// client emits it, and a non-adult proof fails to verify).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub age_over_18: Option<bool>,
}

/// The loaded ES256 signing key and everything derived from it.
pub struct OidcKeys {
    /// The OIDC issuer — the `iss` claim of every minted token.
    issuer: String,
    /// `jsonwebtoken` signing handle.
    encoding: EncodingKey,
    /// The public half — published as a JWK, verifies minted tokens.
    public: p256::PublicKey,
    /// RFC 7638 JWK thumbprint of `public` — the `kid`.
    kid: String,
    /// Public-key affine `x`, base64url (unpadded).
    jwk_x: String,
    /// Public-key affine `y`, base64url (unpadded).
    jwk_y: String,
}

impl OidcKeys {
    /// Load the ES256 signing key from a PEM file (PKCS#8 EC P-256 private
    /// key) and bind it to `issuer`.
    pub fn from_pem_file(path: &str, issuer: &str) -> Result<Self, ApiError> {
        let pem = std::fs::read_to_string(path).map_err(|e| {
            ApiError::Internal(format!("OIDC signing key '{path}' is unreadable: {e}"))
        })?;
        Self::from_pem(&pem, issuer)
    }

    /// Load the ES256 signing key from PEM text (PKCS#8 EC P-256 private key)
    /// and bind it to `issuer`.
    pub fn from_pem(pem: &str, issuer: &str) -> Result<Self, ApiError> {
        let secret = p256::SecretKey::from_pkcs8_pem(pem).map_err(|e| {
            ApiError::Internal(format!(
                "OIDC signing key is not a PKCS#8 EC P-256 private key: {e}"
            ))
        })?;
        let encoding = EncodingKey::from_ec_pem(pem.as_bytes()).map_err(|e| {
            ApiError::Internal(format!("OIDC signing key rejected by the JWT layer: {e}"))
        })?;

        let public = secret.public_key();

        // The uncompressed SEC1 point is `0x04 || x(32) || y(32)`.
        let point = public.to_encoded_point(false);
        let jwk_x = URL_SAFE_NO_PAD.encode(point.x().expect("P-256 point has an x coordinate"));
        let jwk_y =
            URL_SAFE_NO_PAD.encode(point.y().expect("an uncompressed point has a y coordinate"));

        // kid — the RFC 7638 JWK thumbprint: base64url(SHA-256(canonical
        // JWK)). Canonical form: members lexicographically ordered, no
        // whitespace — exactly `crv`, `kty`, `x`, `y`.
        let thumbprint_input =
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{jwk_x}","y":"{jwk_y}"}}"#);
        let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(thumbprint_input.as_bytes()));

        Ok(Self {
            issuer: issuer.to_string(),
            encoding,
            public,
            kid,
            jwk_x,
            jwk_y,
        })
    }

    /// The key id — the RFC 7638 thumbprint stamped into every token header
    /// and the published JWK.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The signing key's public half.
    pub fn public_key(&self) -> p256::PublicKey {
        self.public
    }

    /// Mint a signed ES256 ID token for `(client_id, pairwise_sub)`,
    /// optionally echoing the relying party's `nonce`. `acr` is the
    /// authentication context class — `eidas-qes` or `eidas-qes-personhood`.
    /// `age_over_18` is the 3b Proof-of-Adulthood claim — `Some(true)` to
    /// emit it (only an adulthood client should pass `Some(true)`), `None`
    /// to omit it entirely.
    pub fn mint_id_token(
        &self,
        client_id: &str,
        pairwise_sub: &str,
        nonce: Option<&str>,
        acr: &str,
        age_over_18: Option<bool>,
    ) -> Result<String, ApiError> {
        let iat = util::now_unix();
        let claims = IdTokenClaims {
            iss: self.issuer.clone(),
            sub: pairwise_sub.to_string(),
            aud: client_id.to_string(),
            iat,
            exp: iat + ID_TOKEN_TTL_SECS,
            nonce: nonce.map(str::to_string),
            acr: acr.to_string(),
            amr: vec!["qes".to_string(), "zkp".to_string()],
            age_over_18,
        };
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, &claims, &self.encoding)
            .map_err(|e| ApiError::Internal(format!("ID-token signing failed: {e}")))
    }

    /// The public key as a single JWK — one entry of the JWK Set.
    pub fn public_jwk(&self) -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": self.kid,
            "x": self.jwk_x,
            "y": self.jwk_y,
        })
    }

    /// The JWK Set served at `/.well-known/jwks.json`.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.public_jwk()] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    /// A fixed P-256 PKCS#8 private key (`openssl genpkey`) — test-only.
    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJxo55xYN1fYH6ErV
p+LsWVo9VmRo8ugfjU0SP4yXdCuhRANCAAS1/QeXQ6kZ1r01TxbHYqdt6T1p+56v
DDwlnfm4jf74sZ3Vr/wTiUb3EIr4ozRJcLhNH/VgH9f9paXTVAZ9cta5
-----END PRIVATE KEY-----
";

    const TEST_ISSUER: &str = "https://idp.example";

    fn test_keys() -> OidcKeys {
        OidcKeys::from_pem(TEST_KEY_PEM, TEST_ISSUER).expect("load the test signing key")
    }

    /// `mint_id_token` produces a JWT whose signature verifies under the
    /// ES256 public key and whose payload decodes to the exact claim set.
    #[test]
    fn mint_id_token_verifies_under_es256_and_carries_the_claims() {
        let keys = test_keys();
        let before = util::now_unix();
        let token = keys
            .mint_id_token(
                "client-xyz",
                "pairwise-abc",
                Some("n-0S6_WzA2Mj"),
                "eidas-qes",
                None,
            )
            .expect("mint an ID token");

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "a JWT is header.payload.signature");

        // Header — ES256, the stable kid, typ JWT.
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], keys.kid());

        // Signature — verifies against the ES256 public key (raw `r || s`).
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
            .expect("an ES256 signature is 64 raw bytes");
        p256::ecdsa::VerifyingKey::from(keys.public_key())
            .verify(signing_input.as_bytes(), &sig)
            .expect("the ID token must verify against the ES256 public key");

        // Claims — the exact set the spec pins.
        let claims: IdTokenClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims.iss, TEST_ISSUER);
        assert_eq!(claims.sub, "pairwise-abc");
        assert_eq!(claims.aud, "client-xyz");
        assert_eq!(claims.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
        assert_eq!(claims.acr, "eidas-qes");
        assert_eq!(claims.amr, ["qes", "zkp"]);
        assert!(claims.iat >= before, "iat is no earlier than mint time");
        assert_eq!(claims.exp, claims.iat + 3600, "exp is iat + 1 hour");
    }

    /// An absent `nonce` is omitted from the token entirely — never
    /// serialized as `null`.
    #[test]
    fn mint_id_token_omits_an_absent_nonce() {
        let keys = test_keys();
        let token = keys
            .mint_id_token("client-xyz", "pairwise-abc", None, "eidas-qes", None)
            .expect("mint an ID token");
        let payload = token.split('.').nth(1).expect("a payload segment");
        let v: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert!(v.get("nonce").is_none(), "an absent nonce must be omitted");
    }

    /// The `acr` is exactly what the caller passes — `eidas-qes-personhood`
    /// for a 3a privacy-mode login.
    #[test]
    fn mint_id_token_carries_the_personhood_acr() {
        let keys = test_keys();
        let token = keys
            .mint_id_token("client-xyz", "rand-sub", None, "eidas-qes-personhood", None)
            .expect("mint an ID token");
        let claims: IdTokenClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token.split('.').nth(1).unwrap()).unwrap())
                .unwrap();
        assert_eq!(claims.acr, "eidas-qes-personhood");
    }

    /// The `age_over_18` claim is emitted only when explicitly set
    /// (`Some(true)` for an adulthood client). A non-adulthood mint passes
    /// `None` and the field is omitted entirely from the token JSON.
    #[test]
    fn mint_id_token_emits_age_over_18_only_for_an_adulthood_client() {
        let keys = test_keys();
        // Non-adulthood mint — claim absent.
        let plain = keys
            .mint_id_token("client-xyz", "pairwise-abc", None, "eidas-qes", None)
            .expect("mint a plain ID token");
        let plain_json: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(plain.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(
            plain_json.get("age_over_18").is_none(),
            "non-adulthood mint must omit age_over_18 entirely",
        );

        // Adulthood mint — claim present as `true`.
        let adult = keys
            .mint_id_token(
                "client-xyz",
                "pairwise-abc",
                None,
                "eidas-qes",
                Some(true),
            )
            .expect("mint an adulthood ID token");
        let adult_json: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(adult.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(adult_json["age_over_18"], true);
    }

    /// The JWKS is a one-key set carrying a well-formed P-256 signing JWK.
    #[test]
    fn jwks_is_a_valid_single_key_set() {
        let keys = test_keys();
        let jwks = keys.jwks();
        let set = jwks["keys"].as_array().expect("a keys array");
        assert_eq!(set.len(), 1, "exactly one signing key");

        let jwk = &set[0];
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["kid"], keys.kid());

        // x and y are 32-byte base64url (unpadded) affine coordinates.
        for coord in ["x", "y"] {
            let s = jwk[coord].as_str().expect("a coordinate string");
            let bytes = URL_SAFE_NO_PAD
                .decode(s)
                .expect("the coordinate is base64url");
            assert_eq!(bytes.len(), 32, "a P-256 {coord} coordinate is 32 bytes");
        }
    }

    /// The `kid` is the RFC 7638 thumbprint — deterministic from the key.
    #[test]
    fn kid_is_the_stable_rfc7638_thumbprint() {
        let a = test_keys();
        let b = test_keys();
        assert_eq!(a.kid(), b.kid(), "the kid is deterministic from the key");
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(a.kid())
                .expect("the kid is base64url")
                .len(),
            32,
            "an RFC 7638 thumbprint is a 32-byte SHA-256 digest"
        );
    }
}
