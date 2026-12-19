//! Registered owner passkeys plus single-use WebAuthn challenges.
//!
//! Public keys are registered out of band (owner key environment/file) and
//! assertions are verified with [`ring::signature`]. Challenges are minted by
//! the server, bounded by [`PASSKEY_CHALLENGE_TTL_MS`], and consumed exactly
//! once, before the signature is checked, so a failed attempt cannot be used
//! to brute force the same challenge.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::error::Refusal;

/// Maximum lifetime of a server-issued passkey challenge.
pub const PASSKEY_CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;

/// Number of random bytes in a server-issued challenge.
const CHALLENGE_BYTES: usize = 32;

/// Bound on live, unconsumed challenges.
const MAX_PENDING_CHALLENGES: usize = 256;

/// Bound on registered owner credentials.
const MAX_REGISTERED_CREDENTIALS: usize = 16;

/// Supported owner passkey signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
}

/// One registered owner public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub algorithm: PasskeyAlgorithm,
    #[serde(rename = "public_key")]
    pub public_key_hex: String,
}

impl PasskeyCredential {
    /// Parse a credential from the JSON accepted by the owner key env/file.
    pub fn from_json(raw: &str) -> Result<Self, Refusal> {
        serde_json::from_str(raw).map_err(|_| {
            Refusal::new(
                "invalid_passkey_credential",
                "owner passkey credential must be a JSON object",
                "supply credential_id, algorithm, and public_key",
            )
        })
    }
}

#[derive(Debug, Clone)]
struct StoredCredential {
    algorithm: PasskeyAlgorithm,
    public_key: Vec<u8>,
}

#[derive(Debug, Default)]
struct StoreState {
    credentials: HashMap<String, StoredCredential>,
    challenges: HashMap<String, i64>,
}

/// In-memory registered owner keys and pending single-use challenges.
#[derive(Clone, Default)]
pub struct PasskeyStore {
    state: Arc<Mutex<StoreState>>,
}

impl fmt::Debug for PasskeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyStore(<redacted>)")
    }
}

impl PasskeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, StoreState>, Refusal> {
        self.state.lock().map_err(|_| {
            Refusal::new(
                "passkey_store_unavailable",
                "the owner passkey store is unavailable",
                "restart the badge server and retry the ceremony",
            )
        })
    }

    /// Register one owner public key. Re-registering a credential replaces it.
    pub fn register_owner_key(&self, credential: &PasskeyCredential) -> Result<(), Refusal> {
        let credential_id = credential.credential_id.trim();
        if credential_id.is_empty() || credential_id.len() > 512 {
            return Err(invalid_credential("credential_id must be 1..=512 bytes"));
        }
        let public_key = decode_public_key(&credential.algorithm, &credential.public_key_hex)?;
        let stored = StoredCredential {
            algorithm: credential.algorithm,
            public_key,
        };
        let mut state = self.lock()?;
        if !state.credentials.contains_key(credential_id)
            && state.credentials.len() >= MAX_REGISTERED_CREDENTIALS
        {
            return Err(invalid_credential("too many registered owner credentials"));
        }
        state.credentials.insert(credential_id.to_string(), stored);
        Ok(())
    }

    /// Whether at least one owner public key is registered.
    pub fn has_credentials(&self) -> bool {
        self.lock().is_ok_and(|state| !state.credentials.is_empty())
    }

    /// Mint a fresh single-use challenge with a bounded TTL.
    pub fn issue_challenge(&self, now_ms: i64) -> Result<String, Refusal> {
        let mut state = self.lock()?;
        state
            .challenges
            .retain(|_, expires_at| *expires_at >= now_ms);
        if state.challenges.len() >= MAX_PENDING_CHALLENGES {
            return Err(Refusal::new(
                "passkey_challenge_exhausted",
                "too many pending passkey challenges",
                "retry after the outstanding challenges expire",
            ));
        }
        let rng = SystemRandom::new();
        let mut bytes = [0_u8; CHALLENGE_BYTES];
        rng.fill(&mut bytes)
            .map_err(|_| challenge_generation_failed())?;
        let challenge = hex::encode(bytes);
        let expires_at = now_ms.saturating_add(PASSKEY_CHALLENGE_TTL_MS);
        state.challenges.insert(challenge.clone(), expires_at);
        Ok(challenge)
    }

    /// Verify an assertion against a registered key and consume its challenge.
    ///
    /// The challenge is removed before signature verification so every
    /// presented challenge is single use, even when verification fails.
    pub fn verify_assertion(
        &self,
        credential_id: &str,
        challenge: &str,
        signature_hex: &str,
        now_ms: i64,
    ) -> Result<(), Refusal> {
        let credential_id = credential_id.trim();
        let challenge = challenge.trim();
        let signature_hex = signature_hex.trim();
        if credential_id.is_empty() || challenge.is_empty() || signature_hex.is_empty() {
            return Err(assertion_required());
        }
        let signature = hex::decode(signature_hex).map_err(|_| signature_invalid())?;
        if signature.is_empty() {
            return Err(signature_invalid());
        }
        self.consume_challenge(challenge, now_ms)?;
        let credential = self.registered_credential(credential_id)?;
        verify_signature(&credential, challenge.as_bytes(), &signature)
    }

    fn consume_challenge(&self, challenge: &str, now_ms: i64) -> Result<(), Refusal> {
        let mut state = self.lock()?;
        let expires_at = state.challenges.remove(challenge).ok_or_else(|| {
            Refusal::new(
                "passkey_challenge_invalid",
                "the passkey challenge is unknown or has already been used",
                "request a fresh challenge and complete the ceremony again",
            )
        })?;
        if expires_at < now_ms {
            return Err(Refusal::new(
                "passkey_challenge_expired",
                "the passkey challenge has expired",
                "request a fresh challenge and retry promptly",
            ));
        }
        Ok(())
    }

    fn registered_credential(&self, credential_id: &str) -> Result<StoredCredential, Refusal> {
        let state = self.lock()?;
        state
            .credentials
            .get(credential_id)
            .cloned()
            .ok_or_else(|| {
                Refusal::new(
                    "passkey_credential_unknown",
                    "the passkey credential is not registered for the owner",
                    "register the owner's public key before the ceremony",
                )
            })
    }
}

fn decode_public_key(algorithm: &PasskeyAlgorithm, raw: &str) -> Result<Vec<u8>, Refusal> {
    let key = hex::decode(raw.trim())
        .map_err(|_| invalid_credential("public_key must be lowercase or uppercase hex"))?;
    let expected = match algorithm {
        PasskeyAlgorithm::Ed25519 => 32,
        PasskeyAlgorithm::EcdsaP256Sha256 => 65,
    };
    if key.len() != expected {
        return Err(invalid_credential("public_key has the wrong length"));
    }
    Ok(key)
}

fn verify_signature(
    credential: &StoredCredential,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    let parameters: &'static dyn signature::VerificationAlgorithm = match credential.algorithm {
        PasskeyAlgorithm::Ed25519 => &signature::ED25519,
        PasskeyAlgorithm::EcdsaP256Sha256 => &signature::ECDSA_P256_SHA256_ASN1,
    };
    UnparsedPublicKey::new(parameters, &credential.public_key)
        .verify(message, signature)
        .map_err(|_| signature_invalid())
}

fn invalid_credential(cause: &str) -> Refusal {
    Refusal::new(
        "invalid_passkey_credential",
        cause.to_string(),
        "supply a registered owner public key with a supported algorithm",
    )
}

fn assertion_required() -> Refusal {
    Refusal::new(
        "passkey_assertion_required",
        "a complete passkey assertion is required for the owner ceremony",
        "complete the passkey ceremony and retry with a signed assertion",
    )
}

fn signature_invalid() -> Refusal {
    Refusal::new(
        "passkey_signature_invalid",
        "the passkey assertion signature is not valid for the challenge",
        "sign the server-issued challenge with the registered owner key and retry",
    )
}

fn challenge_generation_failed() -> Refusal {
    Refusal::new(
        "passkey_challenge_unavailable",
        "the badge server could not mint a passkey challenge",
        "retry the ceremony; if it persists, restart the badge server",
    )
}
