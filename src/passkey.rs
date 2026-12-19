//! Owner passkey ceremony bound to the owner's tailnet login
//! (ADR-0054 & Finding #10).
//!
//! Owner web/CLI sessions open only via a passkey ceremony on the owner's own
//! device. [`TailnetPasskeyVerifier`] is the fail-closed gate for that
//! ceremony: a peer is accepted as the owner device only when *all* of the
//! following hold, checked in this order:
//!
//! 1. **Network** — the remote IP is loopback, or on the owner's tailnet: the
//!    Tailscale CGNAT range `100.64.0.0/10` for IPv4, or the Tailscale IPv6
//!    range `fd7a:115c:a1e0::/48`.
//! 2. **Login** — the peer's tailnet login is non-empty and exactly matches
//!    the expected owner login after trimming.
//! 3. **Assertion** — when required, the assertion must carry a credential id
//!    registered for the owner, a server-issued single-use challenge that has
//!    not expired, and a signature over that challenge that verifies with
//!    `ring::signature` (`ED25519` or `ECDSA_P256_SHA256_ASN1`).
//!
//! Challenges are minted by [`PasskeyVerifier::issue_challenge`], given a
//! bounded TTL, and consumed before their signature is checked, so replay and
//! brute-force attempts fail closed. [`StaticPasskeyVerifier`] exists only
//! under `#[cfg(test)]`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Refusal;
use crate::passkey_store::PasskeyStore;

/// Header carrying the authenticated tailnet identity, as injected by
/// a Tailscale Serve / reverse-proxy hop.
pub const TAILNET_USER_LOGIN_HEADER: &str = "Tailscale-User-Login";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerContext {
    pub remote_ip: IpAddr,
    pub tailnet_login: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    pub credential_id: String,
    pub challenge: String,
    pub signature: String,
}

/// Extract an assertion from a JSON payload.
///
/// Supports a nested `passkey_assertion`/`assertion` object (or JSON string)
/// and flat `credential_id`, `challenge`, and `signature` fields.
pub fn assertion_from_value(body: &Value) -> Option<PasskeyAssertion> {
    if let Some(value) = body
        .get("passkey_assertion")
        .or_else(|| body.get("assertion"))
    {
        if let Ok(assertion) = serde_json::from_value::<PasskeyAssertion>(value.clone()) {
            return Some(assertion);
        }
        if let Some(text) = value.as_str() {
            if let Ok(assertion) = serde_json::from_str::<PasskeyAssertion>(text) {
                return Some(assertion);
            }
        }
    }
    let field = |key: &str| body.get(key).and_then(Value::as_str);
    match (
        field("credential_id"),
        field("challenge"),
        field("signature"),
    ) {
        (Some(credential_id), Some(challenge), Some(signature)) => Some(PasskeyAssertion {
            credential_id: credential_id.to_string(),
            challenge: challenge.to_string(),
            signature: signature.to_string(),
        }),
        _ => None,
    }
}

pub trait PasskeyVerifier: Send + Sync {
    /// Mint a single-use challenge for a WebAuthn ceremony.
    fn issue_challenge(&self, _now_ms: i64) -> Result<String, Refusal> {
        Err(Refusal::new(
            "passkey_challenge_unsupported",
            "this passkey verifier cannot issue challenges",
            "use the tailnet passkey verifier",
        ))
    }

    fn verify_owner_device(
        &self,
        peer: &PeerContext,
        assertion: Option<&PasskeyAssertion>,
        now_ms: i64,
    ) -> Result<(), Refusal>;

    /// Verify a signed assertion; unlike [`Self::verify_owner_device`] this
    /// always requires a cryptographic assertion.
    fn verify_owner_assertion(
        &self,
        peer: &PeerContext,
        assertion: &PasskeyAssertion,
        now_ms: i64,
    ) -> Result<(), Refusal> {
        self.verify_owner_device(peer, Some(assertion), now_ms)
    }

    fn verify_owner_peer(&self, peer: &PeerContext, now_ms: i64) -> Result<(), Refusal> {
        self.verify_owner_device(peer, None, now_ms)
    }
}

/// Build a [`PeerContext`] from request-header-like inputs.
pub fn peer_from_headers(
    remote_ip: IpAddr,
    tailnet_user_header: Option<&str>,
    user_agent: Option<&str>,
) -> PeerContext {
    PeerContext {
        remote_ip,
        tailnet_login: normalized_header_value(tailnet_user_header),
        user_agent: normalized_header_value(user_agent),
    }
}

fn normalized_header_value(value: Option<&str>) -> Option<String> {
    match value {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => None,
    }
}

/// Whether `ip` is in the Tailscale CGNAT range `100.64.0.0/10`.
pub fn is_tailnet_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

/// Whether `ip` is in the Tailscale IPv6 range `fd7a:115c:a1e0::/48`.
pub fn is_tailnet_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
}

/// Whether `ip` is a Tailscale tailnet address of either family.
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_tailnet_ipv4(ip),
        IpAddr::V6(ip) => is_tailnet_ipv6(ip),
    }
}

/// The owner-device verifier: loopback-or-tailnet network binding plus an
/// exact tailnet-login match plus a cryptographically verified assertion
/// against registered owner public keys.
#[derive(Debug, Clone)]
pub struct TailnetPasskeyVerifier {
    pub expected_owner_login: String,
    pub require_assertion: bool,
    store: PasskeyStore,
}

impl TailnetPasskeyVerifier {
    pub fn new(expected_owner_login: impl Into<String>, require_assertion: bool) -> Self {
        Self::with_store(expected_owner_login, require_assertion, PasskeyStore::new())
    }

    pub fn with_store(
        expected_owner_login: impl Into<String>,
        require_assertion: bool,
        store: PasskeyStore,
    ) -> Self {
        Self {
            expected_owner_login: expected_owner_login.into().trim().to_owned(),
            require_assertion,
            store,
        }
    }

    pub fn passkey_store(&self) -> &PasskeyStore {
        &self.store
    }

    /// Verify that `peer` (with `assertion`) is the owner's device.
    pub fn verify_owner_device(
        &self,
        peer: &PeerContext,
        assertion: Option<&PasskeyAssertion>,
        now_ms: i64,
    ) -> Result<(), Refusal> {
        verify_tailnet_owner_device(
            &self.expected_owner_login,
            self.require_assertion,
            &self.store,
            peer,
            assertion,
            now_ms,
        )
    }
}

fn verify_tailnet_owner_device(
    expected_owner_login: &str,
    require_assertion: bool,
    store: &PasskeyStore,
    peer: &PeerContext,
    assertion: Option<&PasskeyAssertion>,
    now_ms: i64,
) -> Result<(), Refusal> {
    verify_owner_network(peer)?;
    verify_owner_login(expected_owner_login, peer)?;
    verify_owner_assertion_policy(require_assertion, store, assertion, now_ms)
}

fn verify_owner_network(peer: &PeerContext) -> Result<(), Refusal> {
    if peer.remote_ip.is_loopback() || is_tailnet_ip(peer.remote_ip) {
        return Ok(());
    }
    Err(Refusal::new(
        "owner_device_network_denied",
        format!(
            "remote IP {} is neither loopback nor on the owner's tailnet",
            peer.remote_ip
        ),
        "connect over loopback or the owner's tailnet and retry the passkey ceremony",
    ))
}

fn verify_owner_login(expected_owner_login: &str, peer: &PeerContext) -> Result<(), Refusal> {
    let expected = expected_owner_login.trim();
    let actual = peer.tailnet_login.as_deref().map(str::trim);
    let matches = match actual {
        Some(actual) => !expected.is_empty() && !actual.is_empty() && actual == expected,
        None => false,
    };
    if matches {
        return Ok(());
    }
    Err(Refusal::new(
        "owner_login_mismatch",
        "tailnet login does not match the expected owner login",
        "sign in to the tailnet as the owner and retry the passkey ceremony",
    ))
}

fn verify_owner_assertion_policy(
    require_assertion: bool,
    store: &PasskeyStore,
    assertion: Option<&PasskeyAssertion>,
    now_ms: i64,
) -> Result<(), Refusal> {
    match assertion {
        Some(assertion) => store.verify_assertion(
            &assertion.credential_id,
            &assertion.challenge,
            &assertion.signature,
            now_ms,
        ),
        None if require_assertion => Err(Refusal::new(
            "passkey_assertion_required",
            "a signed passkey assertion is required for the owner device ceremony",
            "complete the passkey ceremony and retry with a signed assertion",
        )),
        None => Ok(()),
    }
}

impl PasskeyVerifier for TailnetPasskeyVerifier {
    fn issue_challenge(&self, now_ms: i64) -> Result<String, Refusal> {
        self.store.issue_challenge(now_ms)
    }

    fn verify_owner_device(
        &self,
        peer: &PeerContext,
        assertion: Option<&PasskeyAssertion>,
        now_ms: i64,
    ) -> Result<(), Refusal> {
        verify_tailnet_owner_device(
            &self.expected_owner_login,
            self.require_assertion,
            &self.store,
            peer,
            assertion,
            now_ms,
        )
    }

    fn verify_owner_assertion(
        &self,
        peer: &PeerContext,
        assertion: &PasskeyAssertion,
        now_ms: i64,
    ) -> Result<(), Refusal> {
        verify_tailnet_owner_device(
            &self.expected_owner_login,
            true,
            &self.store,
            peer,
            Some(assertion),
            now_ms,
        )
    }

    fn verify_owner_peer(&self, peer: &PeerContext, now_ms: i64) -> Result<(), Refusal> {
        verify_tailnet_owner_device(
            &self.expected_owner_login,
            false,
            &self.store,
            peer,
            None,
            now_ms,
        )
    }
}

/// Deterministic [`PasskeyVerifier`] for unit/e2e tests only.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticPasskeyVerifier {
    pub allow_owner_device: bool,
}

#[cfg(test)]
impl StaticPasskeyVerifier {
    pub fn new(allow_owner_device: bool) -> Self {
        Self { allow_owner_device }
    }
}

#[cfg(test)]
impl PasskeyVerifier for StaticPasskeyVerifier {
    fn verify_owner_device(
        &self,
        _peer: &PeerContext,
        _assertion: Option<&PasskeyAssertion>,
        _now_ms: i64,
    ) -> Result<(), Refusal> {
        verify_static_owner_device(self.allow_owner_device)
    }

    fn verify_owner_peer(&self, _peer: &PeerContext, _now_ms: i64) -> Result<(), Refusal> {
        verify_static_owner_device(self.allow_owner_device)
    }
}

#[cfg(test)]
fn verify_static_owner_device(allow_owner_device: bool) -> Result<(), Refusal> {
    if allow_owner_device {
        Ok(())
    } else {
        Err(Refusal::new(
            "owner_device_denied",
            "this device is not allowed as the owner device",
            "complete the passkey ceremony on the owner's tailnet device",
        ))
    }
}

#[cfg(test)]
#[path = "passkey_tests.rs"]
mod tests;
