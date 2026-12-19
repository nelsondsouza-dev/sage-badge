use std::net::IpAddr;

use serde_json::{json, Value};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::{handle_jsonrpc, tools_for_caller};
use crate::ops::{self, CallerAuth, OpAccess};
use crate::passkey::{PasskeyVerifier, PeerContext, StaticPasskeyVerifier, TailnetPasskeyVerifier};
use crate::passkey_store::{PasskeyAlgorithm, PasskeyCredential, PasskeyStore};
use crate::secret::Secret;
use crate::setup::SetupGate;
use crate::store::{BadgeStore, IssueBadgeReq};
use crate::types::{Bearer, Fingerprint, Kind, Limits, SessionVia, Term};

const NOW_MS: i64 = 1_800_000_000_000;

struct Fixture {
    store: BadgeStore,
    passkey: StaticPasskeyVerifier,
    member_auth: CallerAuth,
    member_id: String,
    owner_auth: CallerAuth,
    owner_id: String,
}

fn fingerprint(session: &str) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some(session.to_string()),
        host: "tailnet-host".to_string(),
        cwd: "/var/cache/sage-test/work".to_string(),
        pid: 4242,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn loopback_peer() -> PeerContext {
    PeerContext {
        remote_ip: IpAddr::from([127, 0, 0, 1]),
        tailnet_login: Some("owner@example.com".to_string()),
        user_agent: Some("sage-badge-mcp-test".to_string()),
    }
}

fn auth_with(secret: Secret, fingerprint: Fingerprint) -> CallerAuth {
    CallerAuth {
        session_secret: Some(secret),
        launcher_secret: None,
        fingerprint,
        peer: Some(loopback_peer()),
        passkey_assertion: None,
        init_setup_token: None,
    }
}

fn fixture() -> Fixture {
    let store = BadgeStore::open_in_memory().expect("in-memory store opens");
    let owner = store
        .init_owner("officeowner", "Office Owner", NOW_MS, None)
        .expect("owner initializes");
    let owner_fp = fingerprint("owner-mcp-session");
    let (_owner_session, owner_secret) = store
        .open_session(
            owner.id,
            SessionVia::Passkey,
            owner_fp.clone(),
            3_600_000,
            true,
            None,
            NOW_MS,
        )
        .expect("owner passkey session opens");
    let member = store
        .issue_badge(
            owner.id,
            IssueBadgeReq {
                handle: Some("memberone".to_string()),
                name: Some("Member One".to_string()),
                note: Some("test member".to_string()),
                kind: Kind::Member,
                bearer: Bearer::Person,
                audience: crate::types::Audience::InHouse,
                project: None,
                manager: None,
                harness: "opencode".to_string(),
                model: None,
                term: Term::Standing,
                limits: Limits {
                    crew_limit: 0,
                    max_sessions: 1,
                    max_web_sessions: 1,
                },
                doors: Vec::new(),
            },
            NOW_MS,
            None,
        )
        .expect("member badge issues");
    let member_fp = fingerprint("member-mcp-session");
    let (_member_session, member_secret) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            member_fp.clone(),
            3_600_000,
            false,
            None,
            NOW_MS,
        )
        .expect("member invite session opens");
    Fixture {
        member_id: member.id.0.to_string(),
        owner_id: owner.id.0.to_string(),
        member_auth: auth_with(member_secret, member_fp),
        owner_auth: auth_with(owner_secret, owner_fp),
        store,
        passkey: StaticPasskeyVerifier {
            allow_owner_device: true,
        },
    }
}

fn tool_names(fixture: &Fixture, auth: &CallerAuth) -> Vec<String> {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {},
    });
    let gate = SetupGate::default();
    let response = handle_jsonrpc(
        &fixture.store,
        &fixture.passkey,
        &gate,
        auth,
        &request,
        NOW_MS,
    )
    .expect("tools/list responds");
    response["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(ToString::to_string))
        .collect()
}

#[test]
fn member_tools_exclude_admin_and_launcher_ops() {
    let fixture = fixture();
    let names = tool_names(&fixture, &fixture.member_auth);
    assert!(names.contains(&"whoami".to_string()), "got {names:?}");
    assert!(
        !names.contains(&"badge-issue".to_string()),
        "member must not see badge-issue: {names:?}"
    );
    assert!(
        !names.contains(&"badge-suspend".to_string()),
        "member must not see badge-suspend: {names:?}"
    );
    assert!(
        !names.contains(&"session-open".to_string()),
        "launcher ops are excluded from MCP tools: {names:?}"
    );
    // Parity: every listed tool is a real op, and every session/public
    // op is listed for a valid session caller.
    for spec in ops::op_specs() {
        let expected = matches!(spec.access, OpAccess::Public | OpAccess::Session);
        assert_eq!(
            names.iter().any(|name| name == spec.name),
            expected,
            "parity mismatch for {}",
            spec.name
        );
    }
}

#[test]
fn owner_tools_include_all_session_and_admin_ops() {
    let fixture = fixture();
    let names = tool_names(&fixture, &fixture.owner_auth);
    for admin in ["badge-issue", "badge-suspend", "invite-mint", "audit"] {
        assert!(
            names.contains(&admin.to_string()),
            "owner must see {admin}: {names:?}"
        );
    }
    for spec in ops::op_specs() {
        let expected = !matches!(spec.access, OpAccess::Launcher);
        assert_eq!(
            names.iter().any(|name| name == spec.name),
            expected,
            "owner parity mismatch for {}",
            spec.name
        );
    }
    let direct = tools_for_caller(
        &fixture.store,
        &fixture.passkey,
        &fixture.owner_auth,
        NOW_MS,
    )
    .expect("owner tools resolve");
    assert_eq!(direct.len(), names.len());
}

#[test]
fn anonymous_tools_are_public_only() {
    let fixture = fixture();
    let anonymous = CallerAuth {
        session_secret: None,
        launcher_secret: None,
        fingerprint: fingerprint("anon-session"),
        peer: None,
        passkey_assertion: None,
        init_setup_token: None,
    };
    let names = tool_names(&fixture, &anonymous);
    assert!(names.contains(&"join".to_string()));
    assert!(!names.contains(&"whoami".to_string()));
    assert!(!names.contains(&"badge-issue".to_string()));
    for spec in ops::op_specs() {
        assert_eq!(
            names.iter().any(|name| name == spec.name),
            matches!(spec.access, OpAccess::Public),
            "anonymous parity mismatch for {}",
            spec.name
        );
    }
}

#[test]
fn invalid_session_does_not_gain_session_tools() {
    let fixture = fixture();
    let bogus = CallerAuth {
        session_secret: Some(Secret::new(
            "0000000000000000000000000000000000000000000000000000000000000000",
        )),
        ..fixture.member_auth.clone()
    };
    let names = tool_names(&fixture, &bogus);
    assert!(!names.contains(&"whoami".to_string()), "got {names:?}");
    assert!(names.contains(&"join".to_string()));
}

#[test]
fn initialize_and_initialized_notification() {
    let fixture = fixture();
    let request = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        },
    });
    let response = handle_jsonrpc(
        &fixture.store,
        &fixture.passkey,
        &SetupGate::default(),
        &fixture.member_auth,
        &request,
        NOW_MS,
    )
    .expect("initialize responds");
    assert_eq!(response["id"], json!(7));
    assert_eq!(response["result"]["protocolVersion"], json!("2024-11-05"));
    assert_eq!(
        response["result"]["serverInfo"]["name"],
        json!("sage-badge")
    );
    assert!(response["result"]["capabilities"]["tools"].is_object());

    let notification_request = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    });
    let notification: Option<Value> = handle_jsonrpc(
        &fixture.store,
        &fixture.passkey,
        &SetupGate::default(),
        &fixture.member_auth,
        &notification_request,
        NOW_MS,
    );
    assert!(notification.is_none());
}

#[test]
fn tools_call_whoami_returns_structured_result() {
    let fixture = fixture();
    let request = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "whoami", "arguments": {} },
    });
    let response = handle_jsonrpc(
        &fixture.store,
        &fixture.passkey,
        &SetupGate::default(),
        &fixture.member_auth,
        &request,
        NOW_MS,
    )
    .expect("tools/call responds");
    let result = &response["result"];
    assert_eq!(result["isError"], json!(false));
    assert_eq!(
        result["structuredContent"]["badge"]["handle"],
        json!("memberone")
    );
    let text = result["content"][0]["text"].as_str().expect("text content");
    let parsed: Value = serde_json::from_str(text).expect("text is JSON");
    assert_eq!(parsed["badge"]["handle"], json!("memberone"));
}

#[test]
fn tools_call_admin_op_by_member_is_structured_refusal() {
    let fixture = fixture();
    let request = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "badge-suspend",
            "arguments": { "badge_id": fixture.member_id },
        },
    });
    let response = handle_jsonrpc(
        &fixture.store,
        &fixture.passkey,
        &SetupGate::default(),
        &fixture.member_auth,
        &request,
        NOW_MS,
    )
    .expect("tools/call responds");
    let result = &response["result"];
    assert_eq!(result["isError"], json!(true));
    assert_eq!(result["structuredContent"]["code"], json!("admin_required"));
    assert!(!result["structuredContent"]["cause"]
        .as_str()
        .expect("cause text")
        .is_empty());
    assert!(!result["structuredContent"]["fix"]
        .as_str()
        .expect("fix text")
        .is_empty());
    let text = result["content"][0]["text"].as_str().expect("text content");
    let parsed: Value = serde_json::from_str(text).expect("text is JSON");
    assert_eq!(parsed, result["structuredContent"]);
    let _ = &fixture.owner_id;
}

fn owner_signing_key() -> (Ed25519KeyPair, PasskeyStore) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 key generation");
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 key parses");
    let store = PasskeyStore::new();
    store
        .register_owner_key(&PasskeyCredential {
            credential_id: "mcp-owner-credential".to_string(),
            algorithm: PasskeyAlgorithm::Ed25519,
            public_key_hex: hex::encode(key.public_key().as_ref()),
        })
        .expect("owner key registers");
    (key, store)
}

fn assertion(key: &Ed25519KeyPair, challenge: &str) -> Value {
    let signature = key.sign(challenge.as_bytes());
    json!({
        "credential_id": "mcp-owner-credential",
        "challenge": challenge,
        "signature": hex::encode(signature.as_ref()),
    })
}

#[test]
fn mcp_device_approve_requires_a_valid_passkey_signature() {
    let fixture = fixture();
    let (key, passkey_store) = owner_signing_key();
    let verifier = TailnetPasskeyVerifier::with_store("owner@example.com", true, passkey_store);
    let (_device_id, user_code, _expires) = fixture
        .store
        .start_device_code(fingerprint("mcp-device"), NOW_MS)
        .expect("device code starts");
    let gate = SetupGate::default();

    let unsigned = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "device-approve",
            "arguments": { "user_code": user_code.expose() },
        },
    });
    let response = handle_jsonrpc(
        &fixture.store,
        &verifier,
        &gate,
        &fixture.owner_auth,
        &unsigned,
        NOW_MS,
    )
    .expect("unsigned approval responds");
    assert_eq!(response["result"]["isError"], json!(true));
    assert_eq!(
        response["result"]["structuredContent"]["code"],
        json!("passkey_assertion_required")
    );

    let challenge = verifier
        .issue_challenge(NOW_MS)
        .expect("challenge issues for the MCP ceremony");
    let signed = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "device-approve",
            "arguments": {
                "user_code": user_code.expose(),
                "passkey_assertion": assertion(&key, &challenge),
            },
        },
    });
    let response = handle_jsonrpc(
        &fixture.store,
        &verifier,
        &gate,
        &fixture.owner_auth,
        &signed,
        NOW_MS,
    )
    .expect("signed approval responds");
    assert_eq!(response["result"]["isError"], json!(false));
    assert_eq!(
        response["result"]["structuredContent"]["approved"],
        json!(true)
    );

    let reused = json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {
            "name": "device-approve",
            "arguments": {
                "user_code": user_code.expose(),
                "passkey_assertion": assertion(&key, &challenge),
            },
        },
    });
    let replay = handle_jsonrpc(
        &fixture.store,
        &verifier,
        &gate,
        &fixture.owner_auth,
        &reused,
        NOW_MS,
    )
    .expect("replayed approval responds");
    assert_eq!(replay["result"]["isError"], json!(true));
    assert_eq!(
        replay["result"]["structuredContent"]["code"],
        json!("passkey_challenge_invalid")
    );
}

#[test]
fn unknown_method_is_jsonrpc_error() {
    let fixture = fixture();
    let request = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "resources/list",
        "params": {},
    });
    let response = handle_jsonrpc(
        &fixture.store,
        &fixture.passkey,
        &SetupGate::default(),
        &fixture.member_auth,
        &request,
        NOW_MS,
    )
    .expect("error response");
    assert_eq!(response["error"]["code"], json!(-32601));
    assert_eq!(response["id"], json!(9));
}
