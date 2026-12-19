//! Integration tests for `BadgeStore::sweep_expired` and session management rules.

use sage_badge::error::BadgeError;
use sage_badge::store::{BadgeStore, IssueBadgeReq};
use sage_badge::types::{
    AlertKind, Audience, Badge, BadgeLife, Bearer, DoorSpec, Fingerprint, InviteOffer, Kind,
    Limits, Scope, Service, SessionLife, SessionVia, Term, MAX_SESSION_TTL_MS,
};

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

fn open_wal_store() -> (tempfile::TempDir, BadgeStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open wal store");
    (dir, store)
}

fn agent_req(handle: &str, term: Term, manager: sage_badge::types::BadgeId) -> IssueBadgeReq {
    let kind = match term {
        Term::Standing => Kind::Member,
        Term::Until { .. } => Kind::Worker,
    };
    IssueBadgeReq {
        handle: Some(handle.to_string()),
        name: Some(handle.to_string()),
        note: None,
        kind,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
        project: Some("proj-a".to_string()),
        manager: Some(manager),
        harness: "opencode".to_string(),
        model: None,
        term,
        limits: Limits {
            crew_limit: 2,
            max_sessions: 3,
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

fn refusal_code(err: &BadgeError) -> Option<&str> {
    err.refusal().map(|r| r.code.as_str())
}

fn setup_owner_and_member(store: &BadgeStore, handle: &str, now: i64) -> (Badge, Badge) {
    let owner = store
        .init_owner("owner", "Owner", now, None)
        .expect("init owner");
    let member = store
        .issue_badge(
            owner.id,
            agent_req(
                handle,
                Term::Until {
                    until: now + 999_999_999,
                },
                owner.id,
            ),
            now,
            None,
        )
        .expect("issue member");
    (owner, member)
}

#[test]
fn sweep_retires_term_ended_badges_revokes_live_sessions_and_skips_future_and_ongoing() {
    let (_dir, store) = open_wal_store();
    let t0 = 1_000_000;
    let owner = store
        .init_owner("owner", "Owner", t0, None)
        .expect("init owner");
    let due_active = store
        .issue_badge(
            owner.id,
            agent_req("dueactive", Term::Until { until: t0 + 500 }, owner.id),
            t0,
            None,
        )
        .expect("issue due_active");
    let due_suspended = store
        .issue_badge(
            owner.id,
            agent_req("duesusp", Term::Until { until: t0 + 500 }, owner.id),
            t0,
            None,
        )
        .expect("issue due_suspended");
    let future = store
        .issue_badge(
            owner.id,
            agent_req("future", Term::Until { until: t0 + 50_000 }, owner.id),
            t0,
            None,
        )
        .expect("issue future");
    let (live_sess, _) = store
        .open_session(
            due_active.id,
            SessionVia::Invite,
            fp("host-a", 10),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open due_active session");
    store
        .suspend_badge(owner.id, due_suspended.id, "hold", t0, None)
        .expect("suspend due_suspended");

    let report = store.sweep_expired(t0 + 1_000).expect("sweep");
    assert_eq!(report.badges_retired, 2);
    assert_eq!(report.sessions_lapsed, 0);
    assert_eq!(report.invites_lapsed, 0);

    assert_eq!(
        store
            .get_badge(due_active.id)
            .expect("get")
            .expect("some")
            .life,
        BadgeLife::Retired
    );
    assert_eq!(
        store
            .get_badge(due_suspended.id)
            .expect("get")
            .expect("some")
            .life,
        BadgeLife::Retired
    );
    assert_eq!(
        store.get_badge(future.id).expect("get").expect("some").life,
        BadgeLife::Active
    );
    assert_eq!(
        store.get_badge(owner.id).expect("get").expect("some").life,
        BadgeLife::Active
    );

    let sessions = store
        .list_sessions(Some(due_active.id), false, t0 + 1_000)
        .expect("list sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, live_sess.id);
    assert_eq!(sessions[0].life, SessionLife::Revoked);

    let audits = store.list_audit(0, 100).expect("audit");
    let term_audits = audits
        .iter()
        .filter(|a| a.operation == "badge_term_end" && a.outcome == "ok")
        .count();
    assert_eq!(term_audits, 2);

    let stream = store.read_stream(0, 100).expect("stream");
    let retired_evt = stream
        .iter()
        .find(|e| e.kind == "badge.retired" && e.badge == due_active.id)
        .expect("retired event for due_active");
    assert_eq!(retired_evt.payload["sessions_revoked"], 1);
}

#[test]
fn sweep_lapses_expired_sessions_by_until_and_max_until_and_minted_invites() {
    let (_dir, store) = open_wal_store();
    let t0 = 1_000_000;
    let (owner, member) = setup_owner_and_member(&store, "agentsweep", t0);
    let (by_until, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("h", 1),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open by_until");
    let (by_max, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("h", 2),
            MAX_SESSION_TTL_MS,
            false,
            None,
            t0,
        )
        .expect("open by_max");
    let (stay_live, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("h", 3),
            MAX_SESSION_TTL_MS,
            false,
            None,
            t0 + 20_000_000,
        )
        .expect("open stay_live");

    let (expired_inv, _, _) = store
        .mint_invite(
            owner.id,
            InviteOffer::NewSession {
                badge: member.id,
                renew_length_ms: 10_000,
            },
            1_000,
            t0,
            None,
        )
        .expect("mint expired invite");
    let (_future_inv, _, _) = store
        .mint_invite(
            owner.id,
            InviteOffer::NewSession {
                badge: member.id,
                renew_length_ms: 10_000,
            },
            99_000_000,
            t0,
            None,
        )
        .expect("mint future invite");

    let now = by_max.max_until;
    let report = store.sweep_expired(now).expect("sweep");
    assert_eq!(report.sessions_lapsed, 2);
    assert_eq!(report.invites_lapsed, 1);

    let all = store
        .list_sessions(Some(member.id), false, now)
        .expect("list");
    let life_of = |id| all.iter().find(|s| s.id == id).expect("found").life;
    assert_eq!(life_of(by_until.id), SessionLife::Lapsed);
    assert_eq!(life_of(by_max.id), SessionLife::Lapsed);
    assert_eq!(life_of(stay_live.id), SessionLife::Live);

    let stream = store.read_stream(0, 100).expect("stream");
    assert_eq!(
        stream.iter().filter(|e| e.kind == "session.lapsed").count(),
        2
    );
    let inv_evt = stream
        .iter()
        .find(|e| e.kind == "invite.lapsed")
        .expect("invite.lapsed event");
    assert_eq!(inv_evt.payload["invite_id"], expired_inv);
}

#[test]
fn renew_session_enforces_existence_liveness_badge_validity_owner_device_and_binding() {
    let (_dir, store) = open_wal_store();
    let t0 = 1_000_000;
    let (owner, member) = setup_owner_and_member(&store, "renewagent", t0);

    let unknown = sage_badge::types::SessionId(uuid::Uuid::now_v7());
    assert_eq!(
        refusal_code(
            &store
                .renew_session(unknown, &fp("h", 1), 10_000, true, t0)
                .expect_err("unknown")
        ),
        Some("unknown_session")
    );

    let (owner_web, _) = store
        .open_session(
            owner.id,
            SessionVia::Passkey,
            fp("owner-h", 1),
            10_000,
            true,
            None,
            t0,
        )
        .expect("open owner web");
    assert_eq!(
        refusal_code(
            &store
                .renew_session(owner_web.id, &fp("owner-h", 1), 10_000, false, t0 + 100)
                .expect_err("off owner device")
        ),
        Some("owner_device_required")
    );

    let (sess, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("h-good", 2),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open member session");
    let renewed = store
        .renew_session(
            sess.id,
            &fp("h-good", 2),
            MAX_SESSION_TTL_MS * 2,
            false,
            t0 + 5_000,
        )
        .expect("valid renew");
    assert!(renewed.until <= sess.max_until);
    assert!(renewed.until > sess.until);

    assert_eq!(
        refusal_code(
            &store
                .renew_session(sess.id, &fp("h-evil", 99), 10_000, false, t0 + 6_000)
                .expect_err("binding mismatch")
        ),
        Some("binding_mismatch")
    );
    let alerts = store.list_alerts(0, 10).expect("alerts");
    assert!(alerts
        .iter()
        .any(|a| a.kind == AlertKind::BindingMismatch && a.badge == member.id));
    let audits = store.list_audit(0, 100).expect("audits");
    assert!(audits
        .iter()
        .any(|a| a.operation == "session_renew" && a.outcome == "refused:binding_mismatch"));

    assert_eq!(
        refusal_code(
            &store
                .renew_session(sess.id, &fp("h-good", 2), 10_000, false, sess.max_until + 1)
                .expect_err("expired session")
        ),
        Some("session_not_live")
    );

    store
        .suspend_badge(owner.id, member.id, "pause", t0 + 7_000, None)
        .expect("suspend");
    assert_eq!(
        refusal_code(
            &store
                .renew_session(sess.id, &fp("h-good", 2), 10_000, false, t0 + 7_500)
                .expect_err("suspended badge")
        ),
        Some("badge_not_valid")
    );
}

#[test]
fn end_and_revoke_session_enforce_privilege_state_and_audit_stream() {
    let (_dir, store) = open_wal_store();
    let t0 = 1_000_000;
    let (owner, member) = setup_owner_and_member(&store, "endrevoke", t0);

    let unknown = sage_badge::types::SessionId(uuid::Uuid::now_v7());
    assert_eq!(
        refusal_code(&store.end_session(unknown, t0).expect_err("unknown end")),
        Some("unknown_session")
    );
    assert_eq!(
        refusal_code(
            &store
                .revoke_session(owner.id, unknown, t0, None)
                .expect_err("unknown revoke")
        ),
        Some("unknown_session")
    );

    let (s1, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("h", 1),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open s1");
    let (s2, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("h", 2),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open s2");

    let ended = store.end_session(s1.id, t0 + 10).expect("end s1");
    assert_eq!(ended.life, SessionLife::Ended);
    assert!(store.end_session(s1.id, t0 + 20).is_err());

    assert!(store
        .revoke_session(member.id, s2.id, t0 + 30, None)
        .is_err());
    let revoked = store
        .revoke_session(owner.id, s2.id, t0 + 40, Some("cmd-rev"))
        .expect("revoke s2");
    assert_eq!(revoked.life, SessionLife::Revoked);
    assert!(store
        .revoke_session(owner.id, s2.id, t0 + 50, None)
        .is_err());

    let stream = store.read_stream(0, 100).expect("stream");
    assert!(stream
        .iter()
        .any(|e| e.kind == "session.ended" && e.badge == member.id));
    assert!(stream
        .iter()
        .any(|e| e.kind == "session.revoked" && e.badge == member.id));
}

#[test]
fn check_credential_and_list_sessions_cover_refusals_and_all_four_filters() {
    let (_dir, store) = open_wal_store();
    let t0 = 1_000_000;
    let (owner, member) = setup_owner_and_member(&store, "checkagent", t0);

    let (_owner_sess, owner_cred) = store
        .open_session(
            owner.id,
            SessionVia::Passkey,
            fp("o-h", 1),
            10_000,
            true,
            None,
            t0,
        )
        .expect("open owner web");
    assert_eq!(
        refusal_code(
            &store
                .check_credential(&owner_cred, &fp("o-h", 1), Service::Commons, false, t0 + 10)
                .expect_err("owner device required")
        ),
        Some("owner_device_required")
    );

    let (m_sess, m_cred) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp("m-h", 2),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open member");
    assert_eq!(
        refusal_code(
            &store
                .check_credential(&m_cred, &fp("m-h", 2), Service::Commons, false, t0 + 50_000)
                .expect_err("session not live")
        ),
        Some("session_not_live")
    );

    assert_eq!(
        store
            .list_sessions(Some(member.id), true, t0 + 10)
            .expect("f1")
            .len(),
        1
    );
    assert_eq!(
        store
            .list_sessions(Some(member.id), false, t0 + 50_000)
            .expect("f2")
            .len(),
        1
    );
    assert_eq!(
        store.list_sessions(None, true, t0 + 10).expect("f3").len(),
        2
    );
    assert_eq!(
        store
            .list_sessions(None, false, t0 + 50_000)
            .expect("f4")
            .len(),
        2
    );

    let term_badge = store
        .issue_badge(
            owner.id,
            agent_req("termshort", Term::Until { until: t0 + 200 }, owner.id),
            t0,
            None,
        )
        .expect("issue short-term worker");
    let (_t_sess, t_cred) = store
        .open_session(
            term_badge.id,
            SessionVia::Invite,
            fp("t-h", 3),
            10_000,
            false,
            None,
            t0,
        )
        .expect("open short-term session");
    assert_eq!(
        refusal_code(
            &store
                .check_credential(&t_cred, &fp("t-h", 3), Service::Commons, false, t0 + 300)
                .expect_err("badge not valid")
        ),
        Some("badge_not_valid")
    );
    let _ = m_sess;
}
