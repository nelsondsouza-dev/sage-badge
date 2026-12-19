use super::{
    is_tailnet_ip, is_tailnet_ipv4, is_tailnet_ipv6, peer_from_headers, PasskeyAssertion,
    PasskeyVerifier, PeerContext, StaticPasskeyVerifier, TailnetPasskeyVerifier,
    TAILNET_USER_LOGIN_HEADER,
};
use crate::passkey_store::{PasskeyAlgorithm, PasskeyCredential, PasskeyStore};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const OWNER: &str = "owner@example.com";
const CREDENTIAL_ID: &str = "credential-owner";
const NOW: i64 = 1_800_000_000_000;

fn loopback_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn cgnat_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))
}

fn public_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
}

fn tailnet_ipv6_ip() -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1))
}

fn peer(ip: IpAddr, login: Option<&str>) -> PeerContext {
    PeerContext {
        remote_ip: ip,
        tailnet_login: login.map(ToOwned::to_owned),
        user_agent: None,
    }
}

fn registered_store() -> (PasskeyStore, Ed25519KeyPair) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 key generation");
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 key parses");
    let store = PasskeyStore::new();
    store
        .register_owner_key(&PasskeyCredential {
            credential_id: CREDENTIAL_ID.to_owned(),
            algorithm: PasskeyAlgorithm::Ed25519,
            public_key_hex: hex::encode(key.public_key().as_ref()),
        })
        .expect("owner key registers");
    (store, key)
}

fn signed_assertion(verifier: &dyn PasskeyVerifier, key: &Ed25519KeyPair) -> PasskeyAssertion {
    let challenge = verifier.issue_challenge(NOW).expect("challenge issues");
    let signature = key.sign(challenge.as_bytes());
    PasskeyAssertion {
        credential_id: CREDENTIAL_ID.to_owned(),
        challenge,
        signature: hex::encode(signature.as_ref()),
    }
}

fn stub_assertion() -> PasskeyAssertion {
    PasskeyAssertion {
        credential_id: CREDENTIAL_ID.to_owned(),
        challenge: "challenge-123456".to_owned(),
        signature: "signature-123456".to_owned(),
    }
}

fn strict_verifier() -> (TailnetPasskeyVerifier, Ed25519KeyPair) {
    let (store, key) = registered_store();
    (TailnetPasskeyVerifier::with_store(OWNER, true, store), key)
}

fn refusal_code(result: Result<(), crate::error::Refusal>) -> String {
    match result {
        Ok(()) => "<ok>".to_string(),
        Err(refusal) => refusal.code,
    }
}

fn assert_ok(result: &Result<(), crate::error::Refusal>) {
    assert!(result.is_ok(), "expected Ok(()), got {result:?}");
}

#[test]
fn loopback_matching_login_and_valid_assertion_is_allowed() {
    let (verifier, key) = strict_verifier();
    let peer = peer(loopback_ip(), Some(OWNER));
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
}

#[test]
fn loopback_ipv6_matching_login_and_valid_assertion_is_allowed() {
    let (verifier, key) = strict_verifier();
    let peer = peer(IpAddr::V6(Ipv6Addr::LOCALHOST), Some(OWNER));
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
}

#[test]
fn tailnet_cgnat_ip_with_matching_login_is_allowed() {
    let (verifier, key) = strict_verifier();
    let peer = peer(cgnat_ip(), Some(OWNER));
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
}

#[test]
fn tailnet_ipv6_with_matching_login_is_allowed() {
    let (verifier, key) = strict_verifier();
    let peer = peer(tailnet_ipv6_ip(), Some(OWNER));
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
}

#[test]
fn public_ip_is_refused_even_with_matching_login_and_valid_assertion() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(public_ip(), Some(OWNER));
    let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
    assert_eq!(refusal_code(result), "owner_device_network_denied");
}

#[test]
fn non_tailnet_non_loopback_ips_are_refused() {
    let (verifier, _key) = strict_verifier();
    let refused_ips = [
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    ];
    for ip in refused_ips {
        let peer = peer(ip, Some(OWNER));
        let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
        assert_eq!(
            refusal_code(result),
            "owner_device_network_denied",
            "ip {ip} should be refused at the network check"
        );
    }
}

#[test]
fn cgnat_range_boundaries_are_enforced() {
    let (verifier, key) = strict_verifier();
    for octets in [[100, 64, 0, 0], [100, 64, 1, 2], [100, 127, 255, 255]] {
        let peer = peer(IpAddr::V4(Ipv4Addr::from(octets)), Some(OWNER));
        let assertion = signed_assertion(&verifier, &key);
        assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
    }
    for octets in [
        [100, 63, 255, 255],
        [100, 128, 0, 0],
        [99, 64, 0, 1],
        [101, 64, 0, 1],
    ] {
        let peer = peer(IpAddr::V4(Ipv4Addr::from(octets)), Some(OWNER));
        let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
        assert_eq!(
            refusal_code(result),
            "owner_device_network_denied",
            "ip {octets:?} should be outside 100.64.0.0/10"
        );
    }
}

#[test]
fn mismatched_tailnet_login_is_refused() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(cgnat_ip(), Some("mallory@example.com"));
    let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
    assert_eq!(refusal_code(result), "owner_login_mismatch");
}

#[test]
fn missing_tailnet_login_is_refused() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(loopback_ip(), None);
    let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
    assert_eq!(refusal_code(result), "owner_login_mismatch");
}

#[test]
fn empty_or_blank_tailnet_login_is_refused() {
    let (verifier, _key) = strict_verifier();
    for login in ["", "   ", "\t\n"] {
        let peer = peer(loopback_ip(), Some(login));
        let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
        assert_eq!(
            refusal_code(result),
            "owner_login_mismatch",
            "blank login {login:?} should be refused"
        );
    }
}

#[test]
fn empty_expected_login_never_matches() {
    let verifier = TailnetPasskeyVerifier::new("", true);
    for login in [Some(""), None, Some(OWNER)] {
        let peer = peer(loopback_ip(), login);
        let result = verifier.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
        assert_eq!(refusal_code(result), "owner_login_mismatch");
    }
}

#[test]
fn login_match_is_trimmed_but_case_sensitive() {
    let (store, key) = registered_store();
    let verifier = TailnetPasskeyVerifier::with_store("  owner@example.com  ", true, store);
    assert_eq!(verifier.expected_owner_login, OWNER);

    let padded = peer(loopback_ip(), Some("  owner@example.com\t"));
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&padded, Some(&assertion), NOW));

    let wrong_case = peer(loopback_ip(), Some("Owner@example.com"));
    let result = verifier.verify_owner_device(&wrong_case, Some(&stub_assertion()), NOW);
    assert_eq!(refusal_code(result), "owner_login_mismatch");
}

#[test]
fn struct_literal_expected_login_is_trimmed_at_verify_time() {
    let (store, key) = registered_store();
    let verifier = TailnetPasskeyVerifier {
        expected_owner_login: " owner@example.com ".to_owned(),
        require_assertion: true,
        store,
    };
    let peer = peer(loopback_ip(), Some(OWNER));
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
}

#[test]
fn missing_assertion_is_refused_when_required() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(loopback_ip(), Some(OWNER));
    let result = verifier.verify_owner_device(&peer, None, NOW);
    assert_eq!(refusal_code(result), "passkey_assertion_required");
}

#[test]
fn empty_assertion_fields_are_refused_when_required() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(loopback_ip(), Some(OWNER));
    let base = stub_assertion();
    let variants = [
        PasskeyAssertion {
            credential_id: String::new(),
            ..base.clone()
        },
        PasskeyAssertion {
            challenge: String::new(),
            ..base.clone()
        },
        PasskeyAssertion {
            signature: String::new(),
            ..base
        },
    ];
    for assertion in &variants {
        let result = verifier.verify_owner_device(&peer, Some(assertion), NOW);
        assert_eq!(refusal_code(result), "passkey_assertion_required");
    }
}

#[test]
fn forged_and_replayed_assertions_are_refused() {
    let (verifier, key) = strict_verifier();
    let peer = peer(loopback_ip(), Some(OWNER));

    let challenge = verifier.issue_challenge(NOW).expect("challenge issues");
    let forged = PasskeyAssertion {
        credential_id: CREDENTIAL_ID.to_owned(),
        challenge,
        signature: "00".repeat(64),
    };
    let result = verifier.verify_owner_device(&peer, Some(&forged), NOW);
    assert_eq!(refusal_code(result), "passkey_signature_invalid");

    // Consumed challenge cannot be replayed even with a real signature.
    let valid = signed_assertion(&verifier, &key);
    let padded = PasskeyAssertion {
        credential_id: format!(" {} ", valid.credential_id),
        challenge: format!(" {} ", valid.challenge),
        signature: format!(" {} ", valid.signature),
    };
    assert_ok(&verifier.verify_owner_device(&peer, Some(&padded), NOW));

    let replay = verifier.verify_owner_device(&peer, Some(&valid), NOW);
    assert_eq!(refusal_code(replay), "passkey_challenge_invalid");
}

#[test]
fn assertion_is_not_required_when_require_assertion_is_false() {
    let verifier = TailnetPasskeyVerifier::new(OWNER, false);
    let peer = peer(cgnat_ip(), Some(OWNER));
    assert_ok(&verifier.verify_owner_device(&peer, None, NOW));

    let empty = PasskeyAssertion {
        credential_id: String::new(),
        challenge: String::new(),
        signature: String::new(),
    };
    let result = verifier.verify_owner_device(&peer, Some(&empty), NOW);
    assert_eq!(refusal_code(result), "passkey_assertion_required");
}

#[test]
fn network_check_precedes_login_and_assertion_checks() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(public_ip(), Some("mallory@example.com"));
    let result = verifier.verify_owner_device(&peer, None, NOW);
    assert_eq!(refusal_code(result), "owner_device_network_denied");
}

#[test]
fn login_check_precedes_assertion_check() {
    let (verifier, _key) = strict_verifier();
    let peer = peer(cgnat_ip(), Some("mallory@example.com"));
    let result = verifier.verify_owner_device(&peer, None, NOW);
    assert_eq!(refusal_code(result), "owner_login_mismatch");
}

#[test]
fn tailnet_verifier_works_through_the_trait() {
    let (concrete, key) = strict_verifier();
    let verifier: &dyn PasskeyVerifier = &concrete;
    let peer = peer(loopback_ip(), Some(OWNER));
    let assertion = signed_assertion(verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
    assert_eq!(
        refusal_code(verifier.verify_owner_device(&peer, None, NOW)),
        "passkey_assertion_required"
    );
}

#[test]
fn static_verifier_allows_only_when_flag_is_set() {
    let peer = peer(public_ip(), None);

    let allowing = StaticPasskeyVerifier {
        allow_owner_device: true,
    };
    assert_ok(&allowing.verify_owner_device(&peer, None, NOW));

    let denying = StaticPasskeyVerifier::new(false);
    let result = denying.verify_owner_device(&peer, Some(&stub_assertion()), NOW);
    assert_eq!(refusal_code(result), "owner_device_denied");

    let denying_dyn: &dyn PasskeyVerifier = &denying;
    assert!(denying_dyn.verify_owner_device(&peer, None, NOW).is_err());
}

#[test]
fn is_tailnet_ipv4_covers_exactly_the_cgnat_slash_10() {
    assert!(is_tailnet_ipv4(Ipv4Addr::new(100, 64, 0, 0)));
    assert!(is_tailnet_ipv4(Ipv4Addr::new(100, 127, 255, 255)));
    assert!(!is_tailnet_ipv4(Ipv4Addr::new(100, 63, 255, 255)));
    assert!(!is_tailnet_ipv4(Ipv4Addr::new(100, 128, 0, 0)));
    assert!(!is_tailnet_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(!is_tailnet_ipv4(Ipv4Addr::LOCALHOST));
}

#[test]
fn is_tailnet_ipv6_covers_exactly_the_tailscale_slash_48() {
    assert!(is_tailnet_ipv6(Ipv6Addr::new(
        0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1
    )));
    assert!(is_tailnet_ipv6(Ipv6Addr::new(
        0xfd7a, 0x115c, 0xa1e0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
    )));
    assert!(!is_tailnet_ipv6(Ipv6Addr::new(
        0xfd7a, 0x115c, 0xa1e1, 0, 0, 0, 0, 1
    )));
    assert!(!is_tailnet_ipv6(Ipv6Addr::LOCALHOST));
}

#[test]
fn is_tailnet_ip_dispatches_on_address_family() {
    assert!(is_tailnet_ip(cgnat_ip()));
    assert!(is_tailnet_ip(tailnet_ipv6_ip()));
    assert!(!is_tailnet_ip(public_ip()));
    assert!(!is_tailnet_ip(loopback_ip()));
}

#[test]
fn peer_from_headers_trims_and_maps_values() {
    let peer = peer_from_headers(
        cgnat_ip(),
        Some("  owner@example.com  "),
        Some("  sage-badge-test/1.0  "),
    );
    assert_eq!(peer.remote_ip, cgnat_ip());
    assert_eq!(peer.tailnet_login.as_deref(), Some(OWNER));
    assert_eq!(peer.user_agent.as_deref(), Some("sage-badge-test/1.0"));
    assert_eq!(TAILNET_USER_LOGIN_HEADER, "Tailscale-User-Login");

    // A peer built from headers passes the full ceremony.
    let (verifier, key) = strict_verifier();
    let assertion = signed_assertion(&verifier, &key);
    assert_ok(&verifier.verify_owner_device(&peer, Some(&assertion), NOW));
}

#[test]
fn peer_from_headers_blank_and_missing_values_become_none() {
    let peer = peer_from_headers(loopback_ip(), None, None);
    assert_eq!(peer.tailnet_login, None);
    assert_eq!(peer.user_agent, None);

    let peer = peer_from_headers(loopback_ip(), Some("   "), Some(""));
    assert_eq!(peer.tailnet_login, None);
    assert_eq!(peer.user_agent, None);
}
