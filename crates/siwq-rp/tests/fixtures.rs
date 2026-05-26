//! Test-only ES256 keypair fixtures for mock IdP integration tests.
//!
//! Regenerate with:
//!   openssl ecparam -name prime256v1 -genkey -noout -out priv_sec1.pem
//!   openssl pkcs8 -topk8 -nocrypt -in priv_sec1.pem -out priv_pkcs8.pem
//!   openssl ec -in priv_sec1.pem -pubout -text -noout
//!   # Take the 65-byte uncompressed pub block, drop leading 04,
//!   # split X (32) || Y (32), base64url-no-pad each.
//!
//! The `kid` MUST stay "k1" — the mock IdP's `/token` route sets
//! `header.kid = Some("k1".into())` when signing.

pub const ES256_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfE20/5NQVnlkVEd6\noVYdoszsYZY8YDAKvA8l59uL/LGhRANCAARr5os0xmSwSvJSVz9AbVPiCJxQMcS6\nXS7W9nIPryxdy/7/Mh1gFeMDfJVqIIUX968IHIqVqA3Swdwpmn0Fede+\n-----END PRIVATE KEY-----\n";

pub const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"a-aLNMZksEryUlc_QG1T4gicUDHEul0u1vZyD68sXcs","y":"_v8yHWAV4wN8lWoghRf3rwgcipWoDdLB3CmafQV5174","kid":"k1","alg":"ES256","use":"sig"}]}"#;
