use rusqlite::params;

use crate::secret::Secret;
use crate::store::{BadgeStore, IssueBadgeReq};
use crate::token::hash_secret;
use crate::types::{
    Audience, Bearer, Fingerprint, Kind, Limits, SessionId, SessionVia, Term, AUTH_CODE_TTL_MS,
};

const T0: i64 = 1_700_000_000_000;

fn fp_idx(idx: u32) -> Fingerprint {
    Fingerprint {
        harness: "http".to_string(),
        harness_session: None,
        host: format!("127.0.0.{idx}"),
        cwd: "/".to_string(),
        pid: idx,
        process_start: "http".to_string(),
    }
}

#[test]
fn phone_session_limits_term_cap_revocation_and_suspension() {
    let store = BadgeStore::open_in_memory().expect("open store");
    let owner = store
        .init_owner("nelson", "Nelson", T0, None)
        .expect("owner");
    let member = store
        .issue_badge(
            owner.id,
            IssueBadgeReq {
                handle: Some("alice".to_string()),
                name: Some("Alice".to_string()),
                note: None,
                kind: Kind::Member,
                bearer: Bearer::Agent,
                audience: Audience::InHouse,
                project: None,
                manager: None,
                harness: "opencode".to_string(),
                model: None,
                term: Term::Standing,
                limits: Limits {
                    crew_limit: 0,
                    max_sessions: 2,
                    max_web_sessions: 2,
                },
                doors: vec![],
            },
            T0,
            None,
        )
        .expect("issue member");
    let (m_sess, m_cred) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp_idx(1),
            60_000,
            false,
            None,
            T0,
        )
        .expect("member sess");
    assert!(store.touch_owner_passkey_session(m_sess.id, T0).is_err());
    assert!(store
        .authorize_cookie_and_mint(
            &m_cred,
            &fp_idx(1),
            false,
            crate::store::sessions::AuthCodeMintReq {
                door: "commons",
                return_to: "https://cb",
                state: "s",
            },
            T0,
        )
        .is_err());
    assert!(store
        .touch_owner_passkey_session(SessionId::new_v7(), T0)
        .is_err());

    // Overflow & max_web_sessions = 4 enforcement + poisoned mutex guard.
    let poisoned = BadgeStore::open_in_memory().expect("open store");
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = poisoned.conn.lock().expect("lock");
        panic!("poison");
    }));
    assert!(poisoned
        .open_phone_passkey_session(owner.id, fp_idx(9), T0)
        .is_err());
    assert!(store
        .open_phone_passkey_session(owner.id, fp_idx(9), i64::MAX - 1000)
        .is_err());
    let mut first_sess = None;
    for i in 1..=4 {
        let (s, _) = store
            .open_phone_passkey_session(owner.id, fp_idx(i), T0)
            .expect("open within limit");
        if first_sess.is_none() {
            first_sess = Some(s);
        }
    }
    assert!(store
        .open_phone_passkey_session(owner.id, fp_idx(5), T0)
        .is_err());
    let o_sess = first_sess.expect("first session");

    // Non-passkey via refused.
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE sessions SET via = 'link' WHERE id = ?1",
                params![o_sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("set via link");
    assert!(store.touch_owner_passkey_session(o_sess.id, T0).is_err());
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE sessions SET via = 'passkey' WHERE id = ?1",
                params![o_sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("restore via passkey");

    // Capped badge term bounds sliding session.
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE badges SET term_json = ?1 WHERE id = ?2",
                params![
                    serde_json::to_string(&Term::Until { until: T0 + 10_000 })?,
                    owner.id.0.to_string()
                ],
            )?;
            Ok(())
        })
        .expect("cap term");
    let capped = store
        .touch_owner_passkey_session(o_sess.id, T0 + 1_000)
        .expect("capped");
    assert_eq!(capped.until, T0 + 10_000);
    assert_eq!(capped.max_until, T0 + 10_000);

    // Suspended badge fails closed on touch and exchange.
    let minted = store
        .issue_auth_code_for_session(o_sess.id, "commons", "https://cb", "s3", T0 + 2_000)
        .expect("mint");
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE badges SET life = 'suspended' WHERE id = ?1",
                params![owner.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("suspend");
    assert!(store
        .touch_owner_passkey_session(o_sess.id, T0 + 3_000)
        .is_err());
    assert!(store
        .exchange_auth_code(&minted.code, "commons", T0 + 3_000)
        .is_err());

    // Corrupt UUIDs in auth_codes fail closed with Internal error.
    let bad_code1 = Secret::new("corrupt-badge-id-code");
    let bad_code2 = Secret::new("corrupt-session-id-code");
    store
        .with_conn(|conn, _, _| {
            conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            conn.execute(
                "INSERT INTO auth_codes (code_hash, badge_id, session_id, door, return_to, state, expires_at_ms, used_at_ms) \
                 VALUES (?1, 'not-a-uuid', ?2, 'commons', 'https://cb', 's', ?3, NULL)",
                params![hash_secret(&bad_code1), o_sess.id.0.to_string(), T0 + AUTH_CODE_TTL_MS],
            )?;
            conn.execute(
                "INSERT INTO auth_codes (code_hash, badge_id, session_id, door, return_to, state, expires_at_ms, used_at_ms) \
                 VALUES (?1, ?2, 'not-a-uuid', 'commons', 'https://cb', 's', ?3, NULL)",
                params![hash_secret(&bad_code2), owner.id.0.to_string(), T0 + AUTH_CODE_TTL_MS],
            )?;
            conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            Ok(())
        })
        .expect("insert corrupt rows");
    assert!(store.exchange_auth_code(&bad_code1, "commons", T0).is_err());
    assert!(store.exchange_auth_code(&bad_code2, "commons", T0).is_err());

    // Ended session never extends.
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE badges SET life = 'active' WHERE id = ?1",
                params![owner.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("reinstate");
    store.end_session(o_sess.id, T0 + 4_000).expect("end");
    assert!(store
        .touch_owner_passkey_session(o_sess.id, T0 + 5_000)
        .is_err());
}

#[test]
fn exchange_auth_code_refuses_when_update_affects_zero_rows() {
    let store = BadgeStore::open_in_memory().expect("open store");
    let owner = store
        .init_owner("nelson", "Nelson", T0, None)
        .expect("owner");
    let (sess, _) = store
        .open_phone_passkey_session(owner.id, fp_idx(1), T0)
        .expect("open");
    let minted = store
        .issue_auth_code_for_session(sess.id, "commons", "https://cb", "s1", T0)
        .expect("mint");
    store
        .with_conn(|conn, _, _| {
            conn.execute_batch(
                "CREATE TEMP TRIGGER skip_auth_code_use \
                 BEFORE UPDATE ON auth_codes BEGIN SELECT RAISE(IGNORE); END;",
            )?;
            Ok(())
        })
        .expect("create trigger");
    let err = store
        .exchange_auth_code(&minted.code, "commons", T0 + 1_000)
        .expect_err("zero-row update must refuse");
    assert_eq!(
        err.refusal().map(|r| r.code.as_str()),
        Some("auth_code_replayed")
    );
}

fn assert_refusal_code<T: std::fmt::Debug>(
    res: Result<T, crate::error::BadgeError>,
    expected_code: &str,
) {
    let err = res.expect_err("expected refusal");
    assert_eq!(
        err.refusal().map(|r| r.code.as_str()),
        Some(expected_code),
        "unexpected error: {err:?}"
    );
}

fn setup_phone_check_store() -> (BadgeStore, crate::types::Badge, crate::types::Badge) {
    let store = BadgeStore::open_in_memory().expect("open store");
    let owner = store
        .init_owner("nelson", "Nelson", T0, None)
        .expect("owner");
    let member = store
        .issue_badge(
            owner.id,
            IssueBadgeReq {
                handle: Some("carol".to_string()),
                name: Some("Carol".to_string()),
                note: None,
                kind: Kind::Member,
                bearer: Bearer::Agent,
                audience: Audience::InHouse,
                project: None,
                manager: None,
                harness: "opencode".to_string(),
                model: None,
                term: Term::Standing,
                limits: Limits {
                    crew_limit: 0,
                    max_sessions: 2,
                    max_web_sessions: 2,
                },
                doors: vec![],
            },
            T0,
            None,
        )
        .expect("issue member");
    (store, owner, member)
}

#[test]
fn check_phone_session_live_allows_active_and_refuses_mismatch_or_non_passkey() {
    let (store, owner, member) = setup_phone_check_store();
    let (sess, _) = store
        .open_phone_passkey_session(owner.id, fp_idx(1), T0)
        .expect("open phone passkey session");
    let owner_id = owner.id.0.to_string();
    let sess_id = sess.id.0.to_string();

    let until_ms = store
        .check_phone_session_live(&sess_id, &owner_id, T0 + 1_000)
        .expect("active session must be live");
    assert_eq!(until_ms, sess.until);

    assert_refusal_code(
        store.check_phone_session_live(&SessionId::new_v7().0.to_string(), &owner_id, T0),
        "unknown_session",
    );
    assert_refusal_code(
        store.check_phone_session_live("not-a-uuid", &owner_id, T0),
        "unknown_session",
    );
    assert_refusal_code(
        store.check_phone_session_live(&sess_id, &member.id.0.to_string(), T0),
        "session_badge_mismatch",
    );
    assert_refusal_code(
        store.check_phone_session_live(&sess_id, "not-a-uuid", T0),
        "session_badge_mismatch",
    );

    let (link_sess, _) = store
        .open_phone_passkey_session(owner.id, fp_idx(2), T0)
        .expect("open session for non-passkey test");
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE sessions SET via = 'link' WHERE id = ?1",
                params![link_sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("set via link");
    assert_refusal_code(
        store.check_phone_session_live(&link_sess.id.0.to_string(), &owner_id, T0),
        "passkey_session_required",
    );
}

#[test]
fn check_phone_session_live_refuses_ended_revoked_expired_and_invalid_badges() {
    let (store, owner, _) = setup_phone_check_store();
    let (sess, _) = store
        .open_phone_passkey_session(owner.id, fp_idx(1), T0)
        .expect("open phone passkey session");
    let owner_id = owner.id.0.to_string();
    let sess_id = sess.id.0.to_string();

    assert_refusal_code(
        store.check_phone_session_live(&sess_id, &owner_id, sess.until),
        "session_not_live",
    );

    for life in ["suspended", "retired"] {
        store
            .with_conn(|conn, _, _| {
                conn.execute(
                    "UPDATE badges SET life = ?1 WHERE id = ?2",
                    params![life, owner_id],
                )?;
                Ok(())
            })
            .expect("update owner life");
        assert_refusal_code(
            store.check_phone_session_live(&sess_id, &owner_id, T0),
            "badge_not_valid",
        );
    }
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE badges SET life = 'active' WHERE id = ?1",
                params![owner_id],
            )?;
            Ok(())
        })
        .expect("reinstate owner");

    let (sess2, _) = store
        .open_phone_passkey_session(owner.id, fp_idx(4), T0)
        .expect("open second phone session");
    store.end_session(sess.id, T0 + 100).expect("end session");
    assert_refusal_code(
        store.check_phone_session_live(&sess_id, &owner_id, T0 + 200),
        "session_not_live",
    );
    store
        .revoke_session(owner.id, sess2.id, T0 + 100, None)
        .expect("revoke session");
    assert_refusal_code(
        store.check_phone_session_live(&sess2.id.0.to_string(), &owner_id, T0 + 200),
        "session_not_live",
    );
}

#[test]
fn check_phone_session_live_refuses_non_owner_and_missing_badge() {
    let (store, _, member) = setup_phone_check_store();
    let (m_sess, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp_idx(3),
            60_000,
            false,
            None,
            T0,
        )
        .expect("member session");
    store
        .with_conn(|conn, _, _| {
            conn.execute(
                "UPDATE sessions SET via = 'passkey' WHERE id = ?1",
                params![m_sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("force passkey via on member");
    assert_refusal_code(
        store.check_phone_session_live(&m_sess.id.0.to_string(), &member.id.0.to_string(), T0),
        "passkey_requires_owner",
    );

    store
        .with_conn(|conn, _, _| {
            conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            conn.execute(
                "DELETE FROM badges WHERE id = ?1",
                params![member.id.0.to_string()],
            )?;
            conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            Ok(())
        })
        .expect("delete member badge");
    assert_refusal_code(
        store.check_phone_session_live(&m_sess.id.0.to_string(), &member.id.0.to_string(), T0),
        "unknown_badge",
    );
}
