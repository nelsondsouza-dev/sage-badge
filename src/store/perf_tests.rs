use std::sync::Arc;
use std::time::Duration;

use crate::error::BadgeError;
use crate::secret::Secret;
use crate::store::{BadgeStore, IssueBadgeReq};
use crate::types::{
    AlertKind, Audience, Bearer, DoorSpec, Fingerprint, Kind, Limits, Scope, Service, SessionVia,
    Term,
};

fn perf_fp(session: &str, pid: u32) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some(session.to_string()),
        host: "tailnet-host".to_string(),
        cwd: ".cache/sage-test/perf".to_string(),
        pid,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn perf_member_req(handle: &str, project: &str) -> IssueBadgeReq {
    IssueBadgeReq {
        handle: Some(handle.to_string()),
        name: Some("Perf Member".to_string()),
        note: Some("perf test member".to_string()),
        kind: Kind::Member,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
        project: Some(project.to_string()),
        manager: None,
        harness: "opencode".to_string(),
        model: None,
        term: Term::Standing,
        limits: Limits {
            crew_limit: 0,
            max_sessions: 2,
            max_web_sessions: 1,
        },
        doors: vec![DoorSpec {
            service: Service::Commons,
            scope: Scope::Project("proj-a".to_string()),
            right: "read".to_string(),
            max_live: None,
        }],
    }
}

#[test]
fn pooled_readers_enforce_query_only_and_wal_indexes_exist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open store");
    assert_eq!(store.readers.len(), 4);

    for reader in &store.readers {
        let conn = reader.lock().expect("lock reader");
        let qo: i64 = conn
            .query_row("PRAGMA query_only", [], |row| row.get(0))
            .expect("query_only");
        assert_eq!(qo, 1);
        assert!(conn.execute("DELETE FROM badges", []).is_err());
    }

    let indexes: Vec<String> = store
        .with_read(|conn, _, _| {
            let mut stmt = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_sessions_%' ORDER BY name",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>().map_err(BadgeError::from)
        })
        .expect("indexes");
    assert_eq!(
        indexes,
        vec!["idx_sessions_badge_live", "idx_sessions_live_until"]
    );
}

#[test]
fn with_read_covers_empty_pool_round_robin_and_all_busy_fallback() {
    let mem = BadgeStore::open_in_memory().expect("mem store");
    assert!(mem.readers.is_empty());
    let n: i64 = mem
        .with_read(|c, _, _| {
            c.query_row("SELECT COUNT(*) FROM badges", [], |r| r.get(0))
                .map_err(BadgeError::from)
        })
        .expect("mem read");
    assert_eq!(n, 0);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open store"));
    let _owner = store
        .init_owner("perfowner", "Perf Owner", 1_000, None)
        .expect("owner");

    for _ in 0..8 {
        let count: i64 = store
            .with_read(|c, _, _| {
                c.query_row("SELECT COUNT(*) FROM badges", [], |r| r.get(0))
                    .map_err(BadgeError::from)
            })
            .expect("try_lock read");
        assert_eq!(count, 1);
    }

    let guards: Vec<_> = store
        .readers
        .iter()
        .map(|m| m.lock().expect("lock"))
        .collect();
    let contended = Arc::clone(&store);
    let handle = std::thread::spawn(move || {
        contended.with_read(|c, _, _| {
            c.query_row("SELECT COUNT(*) FROM badges", [], |r| r.get::<_, i64>(0))
                .map_err(BadgeError::from)
        })
    });
    std::thread::sleep(Duration::from_millis(20));
    drop(guards);
    assert_eq!(handle.join().expect("join").expect("fallback read"), 1);
}

#[test]
fn with_read_round_robin_and_wraparound_selection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open store");
    let ptrs: Vec<usize> = store
        .readers
        .iter()
        .map(|m| std::ptr::from_ref(&*m.lock().expect("lock")) as usize)
        .collect();
    assert_eq!(ptrs.len(), 4);

    let seen: Vec<usize> = (0..5)
        .map(|_| {
            store
                .with_read(|c, _, _| Ok(std::ptr::from_ref(c) as usize))
                .expect("rr read")
        })
        .collect();
    assert_eq!(seen, vec![ptrs[0], ptrs[1], ptrs[2], ptrs[3], ptrs[0]]);

    store
        .read_next
        .store(2, std::sync::atomic::Ordering::Relaxed);
    let busy = store.readers[2].lock().expect("lock reader 2");
    let picked = store
        .with_read(|c, _, _| Ok(std::ptr::from_ref(c) as usize))
        .expect("wraparound read");
    drop(busy);
    assert_eq!(picked, ptrs[3]);
}

#[test]
fn check_credential_fast_path_suspend_revoke_and_binding_mismatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open store");
    let owner = store
        .init_owner("perfownertwo", "Perf Owner", 1_000, None)
        .expect("owner");
    let member = store
        .issue_badge(
            owner.id,
            perf_member_req("perfmember", "proj-a"),
            1_100,
            None,
        )
        .expect("member");

    let fp = perf_fp("sess-ok", 101);
    let (session, secret) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp.clone(),
            60_000,
            false,
            None,
            2_000,
        )
        .expect("open session");

    let outcome = store
        .check_credential(&secret, &fp, Service::Commons, false, 2_500)
        .expect("fast-path check");
    assert_eq!(outcome.badge.id, member.id);
    assert_eq!(outcome.session.id, session.id);
    assert!(!outcome.doors.is_empty());

    assert_eq!(
        store.get_badge(member.id).expect("get").map(|b| b.id),
        Some(member.id)
    );
    assert_eq!(
        store
            .get_badge_by_handle("perfmember")
            .expect("by_handle")
            .map(|b| b.id),
        Some(member.id)
    );
    assert_eq!(store.list_badges(None, None).expect("all").len(), 2);
    assert_eq!(
        store
            .list_badges(Some(&[member.id]), Some("proj-a"))
            .expect("proj")
            .len(),
        1
    );
    assert!(store
        .list_badges(Some(&[owner.id]), Some("proj-a"))
        .expect("empty")
        .is_empty());

    let ls = |b, live, t| {
        store
            .list_sessions(b, live, t)
            .expect("list_sessions")
            .len()
    };
    assert_eq!(ls(Some(member.id), true, 2_500), 1);
    assert_eq!(ls(Some(member.id), false, 2_500), 1);
    assert_eq!(ls(None, true, 2_500), 1);
    assert_eq!(ls(None, false, 2_500), 1);

    let bad = Secret::new("not-a-valid-credential-secret");
    assert!(matches!(
        store.check_credential(&bad, &fp, Service::Commons, false, 2_600),
        Err(BadgeError::Refused(r)) if r.code == "invalid_credential"
    ));

    let wrong_fp = perf_fp("sess-hijack", 999);
    assert!(matches!(
        store.check_credential(&secret, &wrong_fp, Service::Commons, false, 2_700),
        Err(BadgeError::Refused(r)) if r.code == "binding_mismatch"
    ));
    let alerts = store.list_alerts(0, 10).expect("alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, AlertKind::BindingMismatch);
    assert_eq!(alerts[0].badge, member.id);

    store
        .suspend_badge(owner.id, member.id, "perf suspend", 3_000, None)
        .expect("suspend");
    assert!(matches!(
        store.check_credential(&secret, &fp, Service::Commons, false, 3_100),
        Err(BadgeError::Refused(r)) if r.code == "session_not_live" || r.code == "badge_not_valid"
    ));
    assert_eq!(ls(Some(member.id), true, 3_100), 0);
    assert_eq!(ls(Some(member.id), false, 3_100), 1);
}

#[test]
fn with_read_returns_internal_error_when_readers_are_poisoned() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = BadgeStore::open(&dir.path().join("badge.sqlite3")).expect("open store");
    for reader in &store.readers {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = reader.lock().expect("lock reader");
            panic!("intentional test poison");
        }));
    }
    let res = store.with_read(|c, _, _| {
        c.query_row("SELECT COUNT(*) FROM badges", [], |r| r.get::<_, i64>(0))
            .map_err(BadgeError::from)
    });
    assert!(matches!(res, Err(BadgeError::Internal(_))));
}
