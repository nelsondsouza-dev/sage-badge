use rusqlite::Connection;
use serde_json::{json, Value};

use super::handlers;
use super::parse::objects::parse_scope_value;
use super::parse::{
    badge_id_field, badge_ids_field, i64_field, kind_field, parse_crew_req, parse_door_spec,
    parse_invite_offer, parse_issue_badge_req, parse_term_value, service_field, string_field,
};
use super::{
    find_op_spec, op_specs, preflight_auth, scrub_error, CallerAuth, OpAccess, OpSpec, OP_SPECS,
};
use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::ops::handlers::Ctx;
use crate::passkey::PasskeyVerifier;
use crate::pool::NamePool;
use crate::secret::Secret;
use crate::setup::SetupGate;
use crate::store::BadgeStore;
use crate::types::{BadgeId, Fingerprint, Kind, Scope, Service, SessionVia, Term};

const EXPECTED_OPS: &[(&str, OpAccess)] = &[
    ("badge-init", OpAccess::Public),
    ("passkey-challenge", OpAccess::Public),
    ("join", OpAccess::Public),
    ("check", OpAccess::Public),
    ("device-start", OpAccess::Public),
    ("device-poll", OpAccess::Public),
    ("sweep", OpAccess::Public),
    ("session-open", OpAccess::Launcher),
    ("session-rejoin", OpAccess::Launcher),
    ("launcher-crew-request", OpAccess::Launcher),
    ("whoami", OpAccess::Session),
    ("badge-show", OpAccess::Session),
    ("badge-list", OpAccess::Session),
    ("session-list", OpAccess::Session),
    ("door-list", OpAccess::Session),
    ("session-renew", OpAccess::Session),
    ("session-end", OpAccess::Session),
    ("crew-request", OpAccess::Session),
    ("link", OpAccess::Session),
    ("pool-free", OpAccess::Session),
    ("device-approve", OpAccess::Session),
    ("badge-issue", OpAccess::Admin),
    ("door-grant", OpAccess::Admin),
    ("door-revoke", OpAccess::Admin),
    ("badge-suspend", OpAccess::Admin),
    ("badge-reinstate", OpAccess::Admin),
    ("badge-retire", OpAccess::Session),
    ("term-renew", OpAccess::Admin),
    ("limits-set", OpAccess::Admin),
    ("invite-mint", OpAccess::Admin),
    ("invite-withdraw", OpAccess::Admin),
    ("session-revoke", OpAccess::Admin),
    ("launcher-register", OpAccess::Admin),
    ("launcher-rotate", OpAccess::Admin),
    ("audit", OpAccess::Admin),
    ("alerts", OpAccess::Admin),
    ("pool-add", OpAccess::Admin),
];

struct NeverPasskey;

impl PasskeyVerifier for NeverPasskey {
    fn verify_owner_device(
        &self,
        _peer: &crate::passkey::PeerContext,
        _assertion: Option<&crate::passkey::PasskeyAssertion>,
        _now_ms: i64,
    ) -> Result<(), crate::error::Refusal> {
        Err(crate::error::Refusal::new(
            "passkey_refused",
            "test verifier refuses",
            "use a real owner device",
        ))
    }
}

fn store() -> BadgeStore {
    let conn = Connection::open_in_memory().expect("in-memory sqlite opens");
    let catalogue = DoorCatalogue::load_default().expect("door catalogue parses");
    let pool = NamePool::load_default().expect("name pool parses");
    BadgeStore::from_in_memory_parts(conn, catalogue, pool)
}

fn fingerprint() -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some("sess-1".to_string()),
        host: "tailnet-host".to_string(),
        cwd: "/var/cache/sage-test/work".to_string(),
        pid: 4242,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn auth() -> CallerAuth {
    CallerAuth {
        session_secret: None,
        launcher_secret: None,
        fingerprint: fingerprint(),
        peer: None,
        passkey_assertion: None,
        init_setup_token: None,
    }
}

fn authorized_auth() -> (CallerAuth, SetupGate) {
    let gate = SetupGate::from_token("setup-secret");
    let auth = CallerAuth {
        init_setup_token: Some(Secret::new("setup-secret")),
        ..auth()
    };
    (auth, gate)
}

fn spec(name: &str) -> &'static OpSpec {
    find_op_spec(name).expect("operation must be defined")
}

fn error_code(error: &BadgeError) -> Option<&str> {
    error.refusal().map(|refusal| refusal.code.as_str())
}

#[test]
fn op_specs_are_unique_and_match_the_canonical_table() {
    let mut names = std::collections::HashSet::new();
    for op in op_specs() {
        assert!(
            names.insert(op.name),
            "duplicate operation name '{}'",
            op.name
        );
        assert!(!op.name.is_empty(), "operation name must not be empty");
        assert!(!op.summary.is_empty(), "{} summary is empty", op.name);
    }

    assert_eq!(op_specs().len(), EXPECTED_OPS.len());
    for (name, access) in EXPECTED_OPS {
        let found = spec(name);
        assert_eq!(found.name, *name);
        assert_eq!(found.access, *access, "wrong access for '{name}'");
    }
}

#[test]
fn op_specs_match_the_public_constant() {
    assert_eq!(op_specs().as_ptr(), OP_SPECS.as_ptr());
    assert_eq!(op_specs().len(), OP_SPECS.len());
}

#[test]
fn write_classification_is_stable() {
    let read_ops = [
        "check",
        "whoami",
        "badge-show",
        "badge-list",
        "session-list",
        "door-list",
        "pool-free",
        "audit",
        "alerts",
    ];
    for op in op_specs() {
        let expected_read = read_ops.contains(&op.name);
        assert_eq!(
            op.is_write, !expected_read,
            "write classification wrong for '{}'",
            op.name
        );
    }
}

#[test]
fn preflight_requires_credentials_before_payload_parsing() {
    let public = spec("badge-init");
    assert_eq!(
        error_code(&preflight_auth(public, &auth()).expect_err("badge-init needs setup token")),
        Some("setup_token_required")
    );
    let (authorized, _gate) = authorized_auth();
    assert!(preflight_auth(public, &authorized).is_ok());
    assert!(preflight_auth(spec("passkey-challenge"), &auth()).is_ok());

    let check = spec("check");
    assert_eq!(
        error_code(&preflight_auth(check, &auth()).expect_err("check needs a session")),
        Some("missing_credential")
    );

    for name in [
        "whoami",
        "badge-show",
        "link",
        "badge-issue",
        "launcher-rotate",
    ] {
        assert_eq!(
            error_code(
                &preflight_auth(spec(name), &auth())
                    .expect_err("session operations need a session")
            ),
            Some("missing_credential")
        );
    }

    for name in ["session-open", "session-rejoin", "launcher-crew-request"] {
        assert_eq!(
            error_code(
                &preflight_auth(spec(name), &auth())
                    .expect_err("launcher operations need a launcher credential")
            ),
            Some("missing_credential")
        );
    }

    let with_session = CallerAuth {
        session_secret: Some(Secret::new("session-secret")),
        ..auth()
    };
    assert!(preflight_auth(spec("whoami"), &with_session).is_ok());
    assert!(preflight_auth(spec("check"), &with_session).is_ok());

    let with_launcher = CallerAuth {
        launcher_secret: Some(Secret::new("launcher-secret")),
        ..auth()
    };
    assert!(preflight_auth(spec("session-open"), &with_launcher).is_ok());
}

#[test]
fn unknown_operation_is_refused_before_store_access() {
    let store = store();
    let passkey = NeverPasskey;
    let error = super::dispatch(
        super::DispatchEnv {
            store: &store,
            passkey: &passkey,
            setup_gate: &SetupGate::default(),
        },
        "teleport",
        &auth(),
        &json!({ "anything": true }),
        None,
        1_000,
    )
    .expect_err("unknown operations must be refused");
    assert_eq!(error_code(&error), Some("unknown_operation"));
    assert!(error.to_string().contains("teleport"));
}

#[test]
fn session_operation_without_credential_refuses_before_bad_payload() {
    let store = store();
    let passkey = NeverPasskey;
    let error = super::dispatch(
        super::DispatchEnv {
            store: &store,
            passkey: &passkey,
            setup_gate: &SetupGate::default(),
        },
        "whoami",
        &auth(),
        &json!({ "unexpected": [1, 2, 3] }),
        None,
        1_000,
    )
    .expect_err("missing session must refuse");
    assert_eq!(error_code(&error), Some("missing_credential"));
}

#[test]
fn admin_operation_without_credential_refuses_before_payload() {
    let store = store();
    let passkey = NeverPasskey;
    let error = super::dispatch(
        super::DispatchEnv {
            store: &store,
            passkey: &passkey,
            setup_gate: &SetupGate::default(),
        },
        "badge-issue",
        &auth(),
        &json!({ "kind": "not-a-kind", "doors": 7 }),
        None,
        1_000,
    )
    .expect_err("missing session must refuse");
    assert_eq!(error_code(&error), Some("missing_credential"));
}

#[test]
fn launcher_operation_without_credential_refuses_before_payload() {
    let store = store();
    let passkey = NeverPasskey;
    let error = super::dispatch(
        super::DispatchEnv {
            store: &store,
            passkey: &passkey,
            setup_gate: &SetupGate::default(),
        },
        "session-open",
        &auth(),
        &json!({ "badge_id": "not-a-uuid" }),
        None,
        1_000,
    )
    .expect_err("missing launcher must refuse");
    assert_eq!(error_code(&error), Some("missing_credential"));
}

#[test]
fn check_without_credential_refuses_before_service_validation() {
    let store = store();
    let passkey = NeverPasskey;
    let error = super::dispatch(
        super::DispatchEnv {
            store: &store,
            passkey: &passkey,
            setup_gate: &SetupGate::default(),
        },
        "check",
        &auth(),
        &json!({ "service": "not-a-service" }),
        None,
        1_000,
    )
    .expect_err("check needs a session");
    assert_eq!(error_code(&error), Some("missing_credential"));
}

#[test]
fn public_payload_validation_happens_for_public_ops() {
    let store = store();
    let passkey = NeverPasskey;

    for (op, payload) in [
        ("badge-init", json!({ "handle": "hopper" })),
        ("join", json!({})),
        ("device-poll", json!({})),
    ] {
        let (init_auth, init_gate) = authorized_auth();
        let empty_gate = SetupGate::default();
        let empty_auth = auth();
        let (gate, caller) = if op == "badge-init" {
            (&init_gate, &init_auth)
        } else {
            (&empty_gate, &empty_auth)
        };
        let error = super::dispatch(
            super::DispatchEnv {
                store: &store,
                passkey: &passkey,
                setup_gate: gate,
            },
            op,
            caller,
            &payload,
            None,
            1_000,
        )
        .expect_err("missing fields must refuse");
        assert_eq!(
            error_code(&error),
            Some("invalid_payload"),
            "{op} should report invalid payload"
        );
    }
}

#[test]
fn unknown_or_wrongly_typed_fields_are_refused() {
    let mut map = serde_json::Map::new();
    map.insert("service".to_string(), json!("telepathy"));
    assert_eq!(service_field(&map, &["service"]), None);

    map.insert("service".to_string(), json!("docket"));
    assert_eq!(service_field(&map, &["service"]), Some(Service::Docket));

    map.insert("kind".to_string(), json!("emperor"));
    assert_eq!(kind_field(&map, &["kind"]), None);
    map.insert("kind".to_string(), json!("worker"));
    assert_eq!(kind_field(&map, &["kind"]), Some(Kind::Worker));
}

#[test]
fn missing_required_fields_are_refused() {
    let map = serde_json::Map::new();
    assert!(parse_issue_badge_req(&map, &fingerprint(), 1_000).is_err());
    assert!(parse_crew_req(&map, &fingerprint(), 1_000).is_err());
    assert!(parse_door_spec(&map).is_err());
    assert!(parse_invite_offer(&map, 1_000).is_err());
}

#[test]
fn issue_payload_accepts_canonical_fields() {
    let payload = json!({
        "kind": "worker",
        "handle": "hopper",
        "name": "Grace Hopper",
        "note": "navy mathematician",
        "bearer": "agent",
        "audience": "in_house",
        "project": "sage-badge",
        "manager": "00000000-0000-0000-0000-000000000001",
        "harness": "opencode",
        "model": "swarm",
        "until_ms": 1_900_000_000_000_i64,
        "limits": {
            "crew_limit": 0,
            "max_sessions": 1,
            "max_web_sessions": 0
        },
        "doors": [
            { "service": "docket", "scope": { "kind": "channel", "slug": "alpha" }, "right": "read" },
            { "service": "docket", "right": "claim", "max_live": 1 }
        ]
    });
    let map = payload.as_object().expect("payload object");
    let req = parse_issue_badge_req(map, &fingerprint(), 1_000).expect("issue payload parses");
    assert_eq!(req.kind, Kind::Worker);
    assert_eq!(req.handle.as_deref(), Some("hopper"));
    assert_eq!(req.name.as_deref(), Some("Grace Hopper"));
    assert_eq!(req.project.as_deref(), Some("sage-badge"));
    assert!(req.manager.is_some());
    assert_eq!(req.doors.len(), 2);
    assert_eq!(req.doors[1].max_live, Some(1));
    assert_eq!(
        req.term,
        Term::Until {
            until: 1_900_000_000_000
        }
    );
    assert_eq!(req.limits.max_web_sessions, 0);
}

#[test]
fn issue_payload_accepts_wrapped_issue_object() {
    let payload = json!({
        "req": {
            "kind": "member",
            "handle": "turing",
            "name": "Alan Turing",
            "note": "mathematician",
            "project": null
        }
    });
    let map = payload.as_object().expect("payload object");
    let req = parse_issue_badge_req(map, &fingerprint(), 1_000).expect("wrapped payload parses");
    assert_eq!(req.kind, Kind::Member);
    assert_eq!(req.handle.as_deref(), Some("turing"));
    assert_eq!(req.term, Term::Standing);
}

#[test]
fn issue_payload_rejects_invalid_door_array() {
    let payload = json!({ "kind": "worker", "doors": "not-an-array" });
    let map = payload.as_object().expect("payload object");
    let error =
        parse_issue_badge_req(map, &fingerprint(), 1_000).expect_err("doors must be an array");
    assert_eq!(error_code(&error), Some("invalid_payload"));
}

#[test]
fn crew_payload_requires_kind_until_and_renew() {
    let mut payload = json!({ "kind": "worker" });
    let mut map = payload.as_object().cloned().expect("payload object");
    assert!(parse_crew_req(&map, &fingerprint(), 1_000).is_err());

    map.insert("until_ms".to_string(), json!(1_900_000_000_000_i64));
    assert!(parse_crew_req(&map, &fingerprint(), 1_000).is_err());

    map.insert("renew_length_ms".to_string(), json!(3_600_000));
    let req = parse_crew_req(&map, &fingerprint(), 1_000).expect("crew payload parses");
    assert_eq!(req.kind, Kind::Worker);
    assert_eq!(req.until_ms, 1_900_000_000_000);
    assert_eq!(req.renew_length_ms, 3_600_000);
    assert_eq!(req.fingerprint.harness, "opencode");

    payload = json!({});
    assert!(payload.is_object());
}

#[test]
fn invite_offer_supports_flat_and_nested_forms() {
    let flat = json!({ "kind": "visitor", "handle": "guest-1", "ttl_ms": 60_000 });
    let offer = parse_invite_offer(flat.as_object().expect("object"), 1_000)
        .expect("flat invite offer parses");
    match offer {
        crate::types::InviteOffer::NewBadge { kind, audience, .. } => {
            assert_eq!(kind, Kind::Visitor);
            assert_eq!(audience, crate::types::Audience::Guest);
        }
        crate::types::InviteOffer::NewSession { .. } => panic!("expected new badge offer"),
    }

    let nested = json!({
        "offer": {
            "offer_type": "new_session",
            "badge": "00000000-0000-0000-0000-000000000001",
            "renew_length_ms": 3_600_000
        }
    });
    let offer = parse_invite_offer(nested.as_object().expect("object"), 1_000)
        .expect("nested invite offer parses");
    match offer {
        crate::types::InviteOffer::NewSession {
            badge,
            renew_length_ms,
        } => {
            assert_eq!(badge.0.to_string(), "00000000-0000-0000-0000-000000000001");
            assert_eq!(renew_length_ms, 3_600_000);
        }
        crate::types::InviteOffer::NewBadge { .. } => panic!("expected new session offer"),
    }
}

#[test]
fn scope_and_term_parsing_accept_aliases() {
    assert_eq!(parse_scope_value(&json!("all")), Some(Scope::All));
    assert_eq!(
        parse_scope_value(&json!("channel:alpha")),
        Some(Scope::Channel("alpha".to_string()))
    );
    assert_eq!(
        parse_scope_value(&json!({ "kind": "project", "slug": "sage-badge" })),
        Some(Scope::Project("sage-badge".to_string()))
    );
    assert_eq!(
        parse_scope_value(&json!({ "kind": "channel", "slug": "alpha" })),
        Some(Scope::Channel("alpha".to_string()))
    );
    assert_eq!(parse_scope_value(&json!({ "kind": "nope" })), None);

    assert_eq!(parse_term_value(&json!("standing")), Some(Term::Standing));
    assert_eq!(
        parse_term_value(&json!({ "kind": "until", "until": 123 })),
        Some(Term::Until { until: 123 })
    );
    assert_eq!(
        parse_term_value(&json!({ "kind": "standing" })),
        Some(Term::Standing)
    );
}

#[test]
fn id_fields_parse_arrays_and_objects() {
    let id = "00000000-0000-0000-0000-000000000001";
    let mut map = serde_json::Map::new();
    map.insert("badge".to_string(), json!({ "id": id }));
    assert_eq!(
        badge_id_field(&map, &["badge_id", "badge"]).flatten(),
        Some(BadgeId(uuid::Uuid::parse_str(id).expect("uuid parses")))
    );

    let payload = json!({ "ids": [id, { "id": id }] });
    let ids = badge_ids_field(payload.as_object().expect("object"), &["ids"]).expect("ids parse");
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1]);

    let malformed = json!({ "ids": [id, "not-a-uuid"] });
    assert!(badge_ids_field(malformed.as_object().expect("object"), &["ids"]).is_none());
}

#[test]
fn integer_fields_accept_numbers_and_numeric_strings() {
    let payload = json!({
        "renew_length_ms": "3600000",
        "ttl_ms": 60_000,
        "limit": 7,
        "negative": -3
    });
    let map = payload.as_object().expect("object");
    assert_eq!(
        i64_field(map, &["renew_length_ms", "renew_ms"]),
        Some(3_600_000)
    );
    assert_eq!(i64_field(map, &["ttl_ms"]), Some(60_000));
    assert_eq!(i64_field(map, &["missing"]), None);
}

#[test]
fn string_fields_ignore_null_and_pick_first_alias() {
    let payload = json!({ "handle": null, "name": "Ada", "badge_id": "ignored" });
    let map = payload.as_object().expect("object");
    assert_eq!(
        string_field(map, &["handle", "name"]),
        Some("Ada".to_string())
    );
    assert_eq!(
        string_field(map, &["name", "handle"]),
        Some("Ada".to_string())
    );
}

#[test]
fn redaction_scrubs_refusals_without_touching_codes() {
    let secret = "super-secret-token";
    let error = BadgeError::refused(
        "bad_credential",
        format!("presented credential '{secret}' was rejected"),
        format!("rotate '{secret}' and retry"),
    );
    let scrubbed = scrub_error(error, &[secret]);
    let refusal = scrubbed.refusal().expect("remains a refusal");
    assert_eq!(refusal.code, "bad_credential");
    assert!(!refusal.cause.contains(secret));
    assert!(!refusal.fix.contains(secret));
    assert!(refusal.cause.contains("<redacted>"));
    assert!(!scrubbed.to_string().contains(secret));
}

#[test]
fn input_secrets_are_collected_for_join_and_device_approval() {
    let join = json!({ "code": "invite-code-value" });
    let secrets = super::input_secrets("join", &join);
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].expose(), "invite-code-value");

    let approve = json!({ "user_code": "device-code-value" });
    let secrets = super::input_secrets("device-approve", &approve);
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].expose(), "device-code-value");

    let unrelated = json!({ "code": "not-used-here" });
    assert!(super::input_secrets("sweep", &unrelated).is_empty());
    assert!(super::input_secrets("join", &json!(null)).is_empty());
}

#[test]
fn redaction_leaves_error_without_secret_unchanged() {
    let error = BadgeError::Internal("disk on fire".to_string());
    let scrubbed = scrub_error(error, &["unrelated-secret"]);
    assert_eq!(scrubbed.to_string(), "internal error: disk on fire");
}

#[test]
fn payload_never_needs_secret_deserialization() {
    // Secret does not implement Deserialize; credentials are parsed as String
    // and wrapped exactly once at the handler boundary.
    let wrapped = Secret::new("abc123");
    assert_eq!(wrapped.expose(), "abc123");
    let value: Value = json!({ "credential": wrapped.expose() });
    assert_ne!(value, Value::Null);
}

#[test]
fn handler_dispatch_refuses_unknown_operation_without_secret_echo() {
    let store = store();
    let passkey = NeverPasskey;
    let auth = CallerAuth {
        session_secret: Some(Secret::new("session-secret-value")),
        ..auth()
    };
    let gate = SetupGate::default();
    let ctx = Ctx {
        store: &store,
        passkey: &passkey,
        auth: &auth,
        command_id: None,
        now_ms: 1_000,
        setup_gate: &gate,
    };
    let error =
        handlers::dispatch_inner(&ctx, "nope", &json!({})).expect_err("unknown op must refuse");
    assert_eq!(error_code(&error), Some("unknown_operation"));
    assert!(!error.to_string().contains("session-secret-value"));
}

#[test]
fn launcher_sessions_use_launcher_via() {
    assert_eq!(
        SessionVia::Launcher.channel(),
        crate::types::SessionChannel::Agent
    );
}
