use rusqlite::params;

use crate::pool::PoolEntry;
use crate::store::{BadgeStore, CrewReq, IssueBadgeReq};
use crate::types::{
    Audience, Badge, BadgeLife, Bearer, DoorSpec, Fingerprint, Kind, Limits, Scope, Service,
    SessionLife, SessionVia, Term,
};

fn fp() -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some("s1".to_string()),
        host: "host".to_string(),
        cwd: ".cache/sage-test/work".to_string(),
        pid: 42,
        process_start: "start".to_string(),
    }
}
fn store() -> BadgeStore {
    BadgeStore::open_in_memory().expect("memory store")
}
fn owner(s: &BadgeStore) -> Badge {
    s.init_owner("nelsonx", "Nelson Owner", 1_000, None)
        .expect("init owner")
}
fn chief_req(kind: Kind) -> IssueBadgeReq {
    IssueBadgeReq {
        handle: Some("chiefly".to_string()),
        name: Some("Chief".to_string()),
        note: Some("chief badge".to_string()),
        kind,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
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
        doors: vec![],
    }
}
fn setup_chief(s: &BadgeStore, o: &Badge) -> Badge {
    s.issue_badge(o.id, chief_req(Kind::Chief), 1_100, None)
        .expect("issue chief")
}
fn manager_req(handle: &str, project: &str) -> IssueBadgeReq {
    IssueBadgeReq {
        handle: Some(handle.to_string()),
        name: Some("Manager".to_string()),
        note: Some("manager badge".to_string()),
        kind: Kind::Manager,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
        project: Some(project.to_string()),
        manager: None,
        harness: "opencode".to_string(),
        model: None,
        term: Term::Standing,
        limits: Limits {
            crew_limit: 1,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        doors: vec![],
    }
}

#[test]
fn init_owner_creates_and_refuses_second() {
    let s = store();
    let o = owner(&s);
    assert_eq!(o.kind, Kind::Owner);
    assert_eq!(o.life, BadgeLife::Active);
    assert_eq!(o.limits.max_sessions, 4);
    let again = s.init_owner("otherown", "Other", 2_000, None);
    assert!(again.is_err());
    let got = s.get_badge(o.id).expect("get").expect("some");
    assert_eq!(got.handle, "nelsonx");
    let byh = s
        .get_badge_by_handle("nelsonx")
        .expect("byh")
        .expect("some");
    assert_eq!(byh.id, o.id);
}

#[test]
fn issue_badge_pool_and_duplicate_manager() {
    let s = store();
    let o = owner(&s);
    let _c = setup_chief(&s, &o);
    // Pool allocation when handle None
    let mut req = chief_req(Kind::Manager);
    req.handle = None;
    req.name = None;
    req.note = None;
    req.project = Some("proj-one".to_string());
    let m = s.issue_badge(o.id, req, 1_200, None).expect("manager");
    assert!(!m.handle.is_empty());
    // Duplicate live manager on same project refused
    let dup = s.issue_badge(o.id, manager_req("secondmgr", "proj-one"), 1_300, None);
    assert!(dup.is_err());
    // Owner issue refused
    let mut oreq = chief_req(Kind::Owner);
    oreq.handle = Some("secondown".to_string());
    assert!(s.issue_badge(o.id, oreq, 1_300, None).is_err());
}

#[test]
fn crew_request_limit_enforced_and_session_created() {
    let s = store();
    let o = owner(&s);
    let _c = setup_chief(&s, &o);
    let m = s
        .issue_badge(o.id, manager_req("mgrone", "proj-one"), 1_200, None)
        .expect("manager");
    let crew = CrewReq {
        kind: Kind::Worker,
        handle: Some("workerone".to_string()),
        name: Some("Worker".to_string()),
        note: Some("worker badge".to_string()),
        until_ms: 10_000_000,
        renew_length_ms: 60_000,
        fingerprint: fp(),
        harness: "opencode".to_string(),
        model: None,
    };
    let (b, sess, secret) = s
        .crew_request(m.id, crew.clone(), 2_000, None)
        .expect("crew");
    assert_eq!(b.created_by, _c.id);
    assert_eq!(b.requested_by, Some(m.id));
    assert_eq!(sess.badge, b.id);
    assert_eq!(sess.via, SessionVia::Launcher);
    assert_eq!(sess.life, SessionLife::Live);
    assert!(!secret.expose().is_empty());
    // crew_limit = 1, second request refused
    let mut crew2 = crew;
    crew2.handle = Some("workertwo".to_string());
    assert!(s.crew_request(m.id, crew2, 2_100, None).is_err());
    // Doors were stored
    let doors = s.list_doors(b.id).expect("doors");
    assert!(!doors.is_empty());
}

#[test]
fn suspend_revokes_live_sessions_same_tx() {
    let s = store();
    let o = owner(&s);
    let _c = setup_chief(&s, &o);
    let m = s
        .issue_badge(o.id, manager_req("mgrone", "proj-one"), 1_200, None)
        .expect("mgr");
    let crew = CrewReq {
        kind: Kind::Worker,
        handle: Some("workerone".to_string()),
        name: Some("Worker".to_string()),
        note: Some("worker badge".to_string()),
        until_ms: 10_000_000,
        renew_length_ms: 60_000,
        fingerprint: fp(),
        harness: "opencode".to_string(),
        model: None,
    };
    let (b, _sess, _sec) = s.crew_request(m.id, crew, 2_000, None).expect("crew");
    let suspended = s
        .suspend_badge(o.id, b.id, "test", 3_000, None)
        .expect("suspend");
    assert_eq!(suspended.life, BadgeLife::Suspended);
    let live: i64 = s
        .with_conn(|conn, _, _| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM sessions WHERE badge_id=?1 AND life='live'",
                params![b.id.0.to_string()],
                |r| r.get(0),
            )?)
        })
        .expect("count");
    assert_eq!(live, 0);
    let revoked: i64 = s
        .with_conn(|conn, _, _| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM sessions WHERE badge_id=?1 AND life='revoked'",
                params![b.id.0.to_string()],
                |r| r.get(0),
            )?)
        })
        .expect("count");
    assert_eq!(revoked, 1);
    let reinstated = s
        .reinstate_badge(o.id, b.id, 3_100, None)
        .expect("reinstate");
    assert_eq!(reinstated.life, BadgeLife::Active);
    // Owner cannot be suspended
    assert!(s.suspend_badge(o.id, o.id, "x", 3_200, None).is_err());
}

#[test]
fn retire_blocked_when_managing_and_ok_otherwise() {
    let s = store();
    let o = owner(&s);
    let _c = setup_chief(&s, &o);
    let m = s
        .issue_badge(o.id, manager_req("mgrone", "proj-one"), 1_200, None)
        .expect("mgr");
    let crew = CrewReq {
        kind: Kind::Worker,
        handle: Some("workerone".to_string()),
        name: Some("Worker".to_string()),
        note: Some("worker badge".to_string()),
        until_ms: 10_000_000,
        renew_length_ms: 60_000,
        fingerprint: fp(),
        harness: "opencode".to_string(),
        model: None,
    };
    let (b, _, _) = s.crew_request(m.id, crew, 2_000, None).expect("crew");
    // Manager (target = m) manages worker b (manager=requester=m) -> blocked
    assert!(s.retire_badge(o.id, m.id, "x", 3_000, None).is_err());
    // Requester can retire its own crew
    let retired = s
        .retire_badge(m.id, b.id, "done", 3_100, None)
        .expect("retire crew");
    assert_eq!(retired.life, BadgeLife::Retired);
    // Now manager has no live managed badges -> retire ok
    let mr = s
        .retire_badge(o.id, m.id, "done", 3_200, None)
        .expect("retire mgr");
    assert_eq!(mr.life, BadgeLife::Retired);
}

#[test]
fn cutover_requires_stopped_and_empty() {
    let s = store();
    let o = owner(&s);
    // Non-empty store refuses even if stopped
    assert!(s
        .cutover_import(true, vec![o.clone()], vec![], vec![], 5_000)
        .is_err());
    // Empty but not stopped refuses
    let s2 = store();
    assert!(s2
        .cutover_import(false, vec![o.clone()], vec![], vec![], 5_000)
        .is_err());
    // Empty + stopped imports
    let n = s2
        .cutover_import(true, vec![o.clone()], vec![], vec![], 5_000)
        .expect("import");
    assert_eq!(n, 1);
    assert!(s2.get_badge(o.id).expect("get").is_some());
}

#[test]
fn pool_free_and_add() {
    let s = store();
    let o = owner(&s);
    let free = s.pool_free().expect("free");
    assert!(!free.is_empty());
    // owner handle nelsonx not in pool, first entry archimedes free
    assert_eq!(free.first().expect("first").handle, "archimedes");
    let entry = PoolEntry {
        handle: "zoepool".to_string(),
        name: "Zoe Pool".to_string(),
        note: "added in test".to_string(),
    };
    let added = s.pool_add(o.id, entry.clone(), 2_000, None).expect("add");
    assert_eq!(added.handle, "zoepool");
    let free2 = s.pool_free().expect("free2");
    assert!(free2.iter().any(|e| e.handle == "zoepool"));
    // duplicate refused
    assert!(s.pool_add(o.id, entry, 2_100, None).is_err());
}

#[test]
fn read_stream_monotonic_seq() {
    let s = store();
    let o = owner(&s);
    let _c = setup_chief(&s, &o);
    let evts = s.read_stream(0, 100).expect("stream");
    assert!(evts.len() >= 2);
    for w in evts.windows(2) {
        assert!(w[1].seq > w[0].seq);
    }
    let after = s
        .read_stream(evts.first().expect("f").seq, 100)
        .expect("after");
    assert!(!after.is_empty());
    assert!(after.iter().all(|e| e.seq > evts[0].seq));
    let audit = s.list_audit(0, 100).expect("audit");
    assert!(audit.len() >= 2);
    let _ = o;
}

#[test]
fn receipt_idempotency_issue_badge() {
    let s = store();
    let o = owner(&s);
    let req = chief_req(Kind::Chief);
    let a = s
        .issue_badge(o.id, req.clone(), 1_200, Some("cmd-1"))
        .expect("first");
    let b = s
        .issue_badge(o.id, req, 1_300, Some("cmd-1"))
        .expect("replay");
    assert_eq!(a.id, b.id);
}

#[test]
fn grant_revoke_door_and_limits_term() {
    let s = store();
    let o = owner(&s);
    let _c = setup_chief(&s, &o);
    let m = s
        .issue_badge(o.id, manager_req("mgrone", "proj-one"), 1_200, None)
        .expect("mgr");
    let spec = DoorSpec {
        service: Service::Commons,
        scope: Scope::Project("proj-one".to_string()),
        right: "read".to_string(),
        max_live: None,
    };
    let d = s
        .grant_door(o.id, m.id, spec.clone(), 2_000, None)
        .expect("grant");
    assert_eq!(d.right, "read");
    assert_eq!(s.list_doors(m.id).expect("doors").len(), 1);
    s.revoke_door(
        o.id,
        m.id,
        Service::Commons,
        &Scope::Project("proj-one".to_string()),
        "read",
        2_100,
        None,
    )
    .expect("revoke");
    assert!(s.list_doors(m.id).expect("doors").is_empty());
    // set_limits by owner on manager
    let upd = s
        .set_limits(
            o.id,
            m.id,
            Limits {
                crew_limit: 5,
                max_sessions: 2,
                max_web_sessions: 1,
            },
            2_200,
            None,
        )
        .expect("limits");
    assert_eq!(upd.limits.crew_limit, 5);
    assert!(s
        .set_limits(
            o.id,
            m.id,
            Limits {
                crew_limit: 0,
                max_sessions: 0,
                max_web_sessions: 0,
            },
            2_300,
            None,
        )
        .is_err());
}
