//! Credential and invite code generation plus SHA-256 constant-time verification.
//!
//! Secrets are shown exactly once. Only their lowercase hex SHA-256 digest is
//! persisted, and verification uses a constant-time comparison so callers never
//! leak how much of a presented secret matched.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::secret::Secret;

/// Number of cryptographically random bytes behind every minted secret.
pub const SECRET_BYTES: usize = 32;

/// Length of a minted secret in lowercase hex characters.
pub const SECRET_HEX_LEN: usize = SECRET_BYTES * 2;

/// Length of a SHA-256 digest in lowercase hex characters.
pub const HASH_HEX_LEN: usize = 32 * 2;

/// Mint a fresh 32-byte secret encoded as lowercase 64-character hex.
pub fn mint_secret() -> Secret {
    let mut buf = [0_u8; SECRET_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut buf);
    Secret::new(hex::encode(buf))
}

/// Compute the lowercase hex SHA-256 digest of a secret.
pub fn hash_secret(secret: &Secret) -> String {
    let digest = Sha256::digest(secret.expose().as_bytes());
    hex::encode(digest)
}

/// Verify a presented secret against a stored SHA-256 hex digest.
///
/// Returns `false` for malformed digests (bad hex or the wrong length) and for
/// any mismatch. Comparisons are constant time with respect to the digest
/// contents.
pub fn verify_secret(presented: &Secret, expected_hash_hex: &str) -> bool {
    let Ok(expected) = hex::decode(expected_hash_hex) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }

    let actual = Sha256::digest(presented.expose().as_bytes());
    actual.as_slice().ct_eq(expected.as_slice()).into()
}

/// Mint a single-use invite code.
pub fn mint_invite_code() -> Secret {
    mint_secret()
}

/// Mint a device-code secret together with its precomputed storage hash.
///
/// The returned `Secret` is the user code shown once during the device flow;
/// the `String` is the SHA-256 hex digest that should be persisted.
pub fn mint_device_code() -> (Secret, String) {
    let user_code = mint_secret();
    let hash = hash_secret(&user_code);
    (user_code, hash)
}

/// Mint a single-use authorization exchange code together with its SHA-256 hash.
///
/// The raw code is 64 lowercase hex characters (URL-safe) and only its hash
/// is stored on disk.
pub fn mint_auth_code() -> (Secret, String) {
    let code = mint_secret();
    let hash = hash_secret(&code);
    (code, hash)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn is_lowercase_hex(value: &str) -> bool {
        value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[test]
    fn minted_secret_is_64_lowercase_hex_chars() {
        let secret = mint_secret();

        assert_eq!(secret.expose().len(), SECRET_HEX_LEN);
        assert_eq!(secret.expose().len(), 64);
        assert!(is_lowercase_hex(secret.expose()));
    }

    #[test]
    fn minted_secrets_are_distinct() {
        let mut seen = HashSet::new();
        for _ in 0..32 {
            let secret = mint_secret();
            assert!(seen.insert(secret.expose().to_string()));
        }
    }

    #[test]
    fn hash_matches_known_sha256_vector() {
        let secret = Secret::new("abc");

        assert_eq!(
            hash_secret(&secret),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn verify_accepts_matching_secret() {
        let secret = mint_secret();
        let hash = hash_secret(&secret);

        assert!(verify_secret(&secret, &hash));
    }

    #[test]
    fn verify_rejects_mismatched_secret() {
        let secret = mint_secret();
        let other = mint_secret();
        let hash = hash_secret(&secret);

        assert!(!verify_secret(&other, &hash));
    }

    #[test]
    fn verify_rejects_malformed_hashes() {
        let secret = mint_secret();

        assert!(!verify_secret(&secret, ""));
        assert!(!verify_secret(&secret, "abc"));
        assert!(!verify_secret(&secret, &"0".repeat(63)));
        assert!(!verify_secret(&secret, &"0".repeat(65)));
        assert!(!verify_secret(&secret, &"z".repeat(64)));
        assert!(!verify_secret(
            &secret,
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015ADzz"
        ));
    }

    #[test]
    fn invite_codes_are_fresh_secrets() {
        let first = mint_invite_code();
        let second = mint_invite_code();

        assert_eq!(first.expose().len(), 64);
        assert!(is_lowercase_hex(first.expose()));
        assert_ne!(first, second);
        assert!(verify_secret(&first, &hash_secret(&first)));
    }

    #[test]
    fn device_code_returns_verifiable_hash() {
        let (user_code, hash) = mint_device_code();

        assert_eq!(user_code.expose().len(), 64);
        assert_eq!(hash.len(), HASH_HEX_LEN);
        assert_eq!(hash.len(), 64);
        assert!(is_lowercase_hex(&hash));
        assert!(verify_secret(&user_code, &hash));
        assert!(!verify_secret(&mint_secret(), &hash));
    }
}
