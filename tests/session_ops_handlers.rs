//! Integration tests for session-authenticated handlers dispatched via `sage_badge::ops::dispatch`.

use sage_badge::error::{BadgeError, Refusal};
use sage_badge::ops::{dispatch, CallerAuth, DispatchEnv};
use sage_badge::passkey::{PasskeyAssertion, PasskeyVerifier, PeerContext};
use sage_badge::secret::Secret;
use sage_badge::setup::SetupGate;
use sage_badge::store::{BadgeStore, IssueBadgeReq};
use sage_badge::types::{
    Audience, Badge, Bearer, DoorSpec, Fingerprint, Kind, Limits, Scope, Service, SessionVia, Term,
    MAX_SESSION_TTL_MS,
};
use serde_json::{json, Value};

struct StaticPasskey(bool);

impl PasskeyVerifier for StaticPasskey {
    fn verify_owner_device(
        &self,
        _peer: &PeerContext,
        _assertion: Option<&PasskeyAssertion>,
        _now_ms: i64,
    ) -> Result<(), Refusal> {
        if self.0 {
            Ok(())
        } else {
            Err(Refusal::new(
                "passkey_refused",
                "rejected by test verifier",
                "use owner passkey",
            ))
        }
    }
}

fn fp(host: &str, pid: u32) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some(format!("sess-{pid}")),
        host: host.to_string(),
        cwd: "/var/cache/sage-test/work".to_string(),
        pid,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn auth_with(cred: &Secret, fp: Fingerprint) -> CallerAuth {
    CallerAuth {
        session_secret: Some(cred.clone()),
        launcher_secret: None,
        fingerprint: fp,
        peer: Some(PeerContext {
            remote_ip: std::net::IpAddr::from([127, 0, 0, 1]),
            tailnet_login: None,
            user_agent: None,
        }),
        passkey_assertion: None,
        init_setup_token: None,
    }
}

fn refusal_code(err: &BadgeError) -> Option<&str> {
    err.refusal().map(|r| r.code.as_str())
}

fn member_req(handle: &str, kind: Kind) -> IssueBadgeReq {
    IssueBadgeReq {
        handle: Some(handle.to_string()),
        name: Some(handle.to_string()),
        note: None,
        kind,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
        project: if kind == Kind::Chief {
            None
        } else {
            Some("proj-a".to_string())
        },
        manager: None,
        harness: "opencode".to_string(),
        model: None,
        term: Term::Standing,
        limits: Limits {
            crew_limit: 2,
            max_sessions: 4,
            max_web_sessions: 2,
        },
        doors: vec![DoorSpec {
            service: Service::Commons,
            scope: Scope::Project("proj-a".to_string()),
            right: "read".to_string(),
            max_live: None,
        }],
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: BadgeStore,
    gate: SetupGate,
    owner: Badge,
    owner_cred: Secret,
    chief: Badge,
    chief_cred: Secret,
    member: Badge,
    member_cred: Secret,
    now: i64,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open wal store");
        let now = 1_000_000;
        let owner = store
            .init_owner("owner", "Owner", now, None)
            .expect("owner");
        let (_, owner_cred) = store
            .open_session(
                owner.id,
                SessionVia::Passkey,
                fp("o", 1),
                MAX_SESSION_TTL_MS,
                true,
                None,
                now,
            )
            .expect("owner session");
        let chief = store
            .issue_badge(owner.id, member_req("chief", Kind::Chief), now, None)
            .expect("chief");
        let (_, chief_cred) = store
            .open_session(
                chief.id,
                SessionVia::Launcher,
                fp("c", 2),
                MAX_SESSION_TTL_MS,
                false,
                None,
                now,
            )
            .expect("chief session");
        let member = store
            .issue_badge(owner.id, member_req("agent", Kind::Member), now, None)
            .expect("member");
        let (_, member_cred) = store
            .open_session(
                member.id,
                SessionVia::Invite,
                fp("m", 3),
                MAX_SESSION_TTL_MS,
                false,
                None,
                now,
            )
            .expect("member session");
        Self {
            _dir: dir,
            store,
            gate: SetupGate::from_token("setup"),
            owner,
            owner_cred,
            chief,
            chief_cred,
            member,
            member_cred,
            now,
        }
    }

    fn call(
        &self,
        op: &str,
        cred: &Secret,
        f: Fingerprint,
        input: &Value,
        passkey_ok: bool,
    ) -> Result<Value, BadgeError> {
        let pk = StaticPasskey(passkey_ok);
        let env = DispatchEnv {
            store: &self.store,
            passkey: &pk,
            setup_gate: &self.gate,
        };
        dispatch(env, op, &auth_with(cred, f), input, None, self.now + 100)
    }
}

#[test]
fn whoami_badge_show_and_badge_list_enforce_self_vs_privileged_boundaries() {
    let fx = Fixture::new();

    let me = fx
        .call("whoami", &fx.member_cred, fp("m", 3), &json!({}), true)
        .expect("whoami");
    assert_eq!(me["badge"]["handle"], "agent");
    assert!(me["sessions"].as_array().is_some_and(|a| !a.is_empty()));
    assert!(me["doors"].as_array().is_some());

    let self_show = fx
        .call(
            "badge-show",
            &fx.member_cred,
            fp("m", 3),
            &json!({"handle": "agent"}),
            true,
        )
        .expect("self handle");
    assert_eq!(self_show["badge"]["id"], fx.member.id.0.to_string());
    assert_eq!(
        refusal_code(
            &fx.call(
                "badge-show",
                &fx.member_cred,
                fp("m", 3),
                &json!({"handle": "owner"}),
                true
            )
            .expect_err("cross handle forbidden")
        ),
        Some("forbidden")
    );
    let priv_show = fx
        .call(
            "badge-show",
            &fx.owner_cred,
            fp("o", 1),
            &json!({"handle": "agent"}),
            true,
        )
        .expect("priv handle");
    assert_eq!(priv_show["badge"]["id"], fx.member.id.0.to_string());
    assert_eq!(
        refusal_code(
            &fx.call(
                "badge-show",
                &fx.owner_cred,
                fp("o", 1),
                &json!({"handle": "missing"}),
                true
            )
            .expect_err("missing handle")
        ),
        Some("badge_not_found")
    );

    let self_id = fx
        .call("badge-show", &fx.member_cred, fp("m", 3), &json!({}), true)
        .expect("self id");
    assert_eq!(self_id["badge"]["id"], fx.member.id.0.to_string());
    let priv_id = fx
        .call(
            "badge-show",
            &fx.owner_cred,
            fp("o", 1),
            &json!({"badge_id": fx.member.id.0.to_string()}),
            true,
        )
        .expect("priv id");
    assert_eq!(priv_id["badge"]["handle"], "agent");
    assert_eq!(
        refusal_code(
            &fx.call(
                "badge-show",
                &fx.owner_cred,
                fp("o", 1),
                &json!({"badge_id": uuid::Uuid::now_v7().to_string()}),
                true,
            )
            .expect_err("missing id")
        ),
        Some("badge_not_found")
    );

    assert_eq!(
        refusal_code(
            &fx.call(
                "badge-list",
                &fx.member_cred,
                fp("m", 3),
                &json!({"ids": "bad"}),
                true
            )
            .expect_err("bad ids")
        ),
        Some("invalid_payload")
    );
    assert_eq!(
        refusal_code(
            &fx.call(
                "badge-list",
                &fx.member_cred,
                fp("m", 3),
                &json!({"ids": [fx.owner.id.0.to_string()]}),
                true,
            )
            .expect_err("cross list")
        ),
        Some("forbidden")
    );
    let self_list = fx
        .call("badge-list", &fx.member_cred, fp("m", 3), &json!({}), true)
        .expect("self list");
    assert_eq!(self_list["badges"].as_array().expect("arr").len(), 1);
    let all_list = fx
        .call("badge-list", &fx.owner_cred, fp("o", 1), &json!({}), true)
        .expect("all list");
    assert_eq!(all_list["badges"].as_array().expect("arr").len(), 3);
}

#[test]
fn session_list_door_list_session_renew_and_session_end_enforce_authz() {
    let fx = Fixture::new();

    let sl = fx
        .call(
            "session-list",
            &fx.member_cred,
            fp("m", 3),
            &json!({"only_live": true}),
            true,
        )
        .expect("session list");
    assert_eq!(sl["sessions"].as_array().expect("arr").len(), 1);
    let dl = fx
        .call("door-list", &fx.member_cred, fp("m", 3), &json!({}), true)
        .expect("door list");
    assert!(dl["doors"].as_array().is_some());

    assert!(fx
        .call(
            "session-renew",
            &fx.member_cred,
            fp("m", 3),
            &json!({}),
            true
        )
        .is_err());
    let renewed = fx
        .call(
            "session-renew",
            &fx.member_cred,
            fp("m", 3),
            &json!({"renew_length_ms": 60_000}),
            true,
        )
        .expect("renew ok");
    assert!(renewed["session"]["until"].as_i64().is_some());

    assert_eq!(
        refusal_code(
            &fx.call(
                "session-end",
                &fx.member_cred,
                fp("m", 3),
                &json!({"session_id": "nope"}),
                true
            )
            .expect_err("bad sid")
        ),
        Some("invalid_payload")
    );
    let (other_sess, _) = fx
        .store
        .open_session(
            fx.chief.id,
            SessionVia::Launcher,
            fp("c2", 9),
            60_000,
            false,
            None,
            fx.now,
        )
        .expect("other session");
    assert_eq!(
        refusal_code(
            &fx.call(
                "session-end",
                &fx.member_cred,
                fp("m", 3),
                &json!({"session_id": other_sess.id.0.to_string()}),
                true,
            )
            .expect_err("cross end forbidden")
        ),
        Some("forbidden")
    );
    let ended_other = fx
        .call(
            "session-end",
            &fx.owner_cred,
            fp("o", 1),
            &json!({"session_id": other_sess.id.0.to_string()}),
            true,
        )
        .expect("owner end other");
    assert_eq!(ended_other["session"]["life"], "ended");
    let ended_self = fx
        .call("session-end", &fx.member_cred, fp("m", 3), &json!({}), true)
        .expect("self end");
    assert_eq!(ended_self["session"]["life"], "ended");
}

#[test]
fn crew_request_link_and_pool_free_enforce_privileged_link_ban() {
    let fx = Fixture::new();

    let mgr = fx
        .store
        .issue_badge(fx.owner.id, member_req("mgr", Kind::Manager), fx.now, None)
        .expect("manager");
    let (_, mgr_cred) = fx
        .store
        .open_session(
            mgr.id,
            SessionVia::Invite,
            fp("mg", 8),
            MAX_SESSION_TTL_MS,
            false,
            None,
            fx.now,
        )
        .expect("manager session");
    let crew = fx
        .call(
            "crew-request",
            &mgr_cred,
            fp("mg", 8),
            &json!({
                "kind": "worker",
                "until_ms": fx.now + 120_000,
                "renew_length_ms": 60_000,
                "harness": "opencode"
            }),
            true,
        )
        .expect("crew request");
    assert!(crew["credential"].as_str().is_some());
    assert_eq!(crew["badge"]["kind"], "worker");

    for (who, cred, f) in [
        ("owner", &fx.owner_cred, fp("o", 1)),
        ("chief", &fx.chief_cred, fp("c", 2)),
    ] {
        assert_eq!(
            refusal_code(
                &fx.call("link", cred, f, &json!({"service": "commons"}), true)
                    .expect_err(who)
            ),
            Some("link_forbidden")
        );
    }

    assert_eq!(
        refusal_code(
            &fx.call("link", &fx.member_cred, fp("m", 3), &json!({}), true)
                .expect_err("missing service")
        ),
        Some("invalid_payload")
    );
    assert_eq!(
        refusal_code(
            &fx.call(
                "link",
                &fx.member_cred,
                fp("m", 3),
                &json!({"service": "bogus"}),
                true
            )
            .expect_err("bad service")
        ),
        Some("invalid_payload")
    );
    let linked = fx
        .call(
            "link",
            &fx.member_cred,
            fp("m", 3),
            &json!({"service": "commons"}),
            true,
        )
        .expect("link ok");
    assert_eq!(linked["credential"], linked["code"]);
    assert_eq!(linked["service"], "commons");
    assert!(linked["expires_at"].as_i64().is_some());

    let pool = fx
        .call("pool-free", &fx.member_cred, fp("m", 3), &json!({}), true)
        .expect("pool free");
    assert_eq!(pool["entries"], pool["free"]);
}

#[test]
fn device_approve_enforces_owner_and_passkey_before_payload_parse() {
    let fx = Fixture::new();

    assert!(fx
        .call(
            "device-approve",
            &fx.member_cred,
            fp("m", 3),
            &json!({}),
            true
        )
        .is_err());
    assert_eq!(
        refusal_code(
            &fx.call(
                "device-approve",
                &fx.owner_cred,
                fp("o", 1),
                &json!({}),
                false
            )
            .expect_err("passkey before payload parse")
        ),
        Some("owner_device_required")
    );

    let (_dev_id, user_code, _until) = fx
        .store
        .start_device_code(fp("laptop", 7), fx.now)
        .expect("start device code");
    let approved = fx
        .call(
            "device-approve",
            &fx.owner_cred,
            fp("o", 1),
            &json!({
                "user_code": user_code.expose(),
                "passkey_assertion": {
                    "credential_id": "cred-1",
                    "challenge": "chal-1",
                    "signature": "sig-1"
                }
            }),
            true,
        )
        .expect("approve device code");
    assert_eq!(approved["status"], "approved");
}
