use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use rusqlite::params;
use serde_json::{json, Value};

use crate::passkey::StaticPasskeyVerifier;
use crate::server::{router, spawn_server, ClockFn, RunningServer, ServerConfig};
use crate::setup::SetupGate;
use crate::store::{BadgeStore, IssueBadgeReq};
use crate::types::{
    Audience, Badge, Bearer, Fingerprint, Kind, Limits, SessionId, SessionVia, Term,
    PHONE_SESSION_TTL_MS,
};

const T0: i64 = 1_700_000_000_000;

fn fp(idx: u32) -> Fingerprint {
    Fingerprint {
        harness: "http".into(),
        harness_session: None,
        host: format!("127.0.0.{idx}"),
        cwd: "/".into(),
        pid: idx,
        process_start: "http".into(),
    }
}

async fn status_harness() -> (
    RunningServer,
    Arc<BadgeStore>,
    Arc<AtomicI64>,
    Badge,
    Badge,
    String,
) {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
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
        .expect("member");
    let now = Arc::new(AtomicI64::new(T0));
    let clock: ClockFn = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock,
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: vec![],
    };
    let server = spawn_server(store.clone(), cfg)
        .await
        .expect("spawn server");
    let base = format!("http://{}", server.addr);
    (server, store, now, owner, member, base)
}

async fn post_status(
    client: &reqwest::Client,
    base: &str,
    body: Value,
) -> (u16, Option<String>, Value) {
    let resp = client
        .post(format!("{base}/api/badge/v1/auth-code/session-status"))
        .json(&body)
        .send()
        .await
        .expect("post session-status");
    let status = resp.status().as_u16();
    let cache = resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let json: Value = resp.json().await.expect("json");
    (status, cache, json)
}

async fn assert_status_refusal(
    client: &reqwest::Client,
    base: &str,
    body: Value,
    expected_status: u16,
    expected_code: &str,
) {
    let (status, cache, payload) = post_status(client, base, body).await;
    assert_eq!(status, expected_status);
    assert_eq!(cache.as_deref(), Some("no-store"));
    assert_eq!(payload["refusal"]["code"], json!(expected_code));
}

#[tokio::test]
async fn session_status_requires_connect_info() {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock: Arc::new(|| T0),
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: vec![],
    };
    let app = router(store, cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let no_conn = reqwest::Client::new()
        .post(format!(
            "http://{addr}/api/badge/v1/auth-code/session-status"
        ))
        .json(&json!({ "session_id": "s", "badge_id": "b" }))
        .send()
        .await
        .expect("no_conn");
    assert_eq!(no_conn.status(), 400);
    assert_eq!(
        no_conn
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    handle.abort();
}

#[tokio::test]
async fn session_status_validates_headers_and_json_fields() {
    let (server, _, _, _, _, base) = status_harness().await;
    let client = reqwest::Client::new();

    let bad_host = client
        .post(format!("{base}/api/badge/v1/auth-code/session-status"))
        .header("Host", "evil.example")
        .json(&json!({ "session_id": "s", "badge_id": "b" }))
        .send()
        .await
        .expect("bad host");
    assert_eq!(bad_host.status(), 403);

    let bad_origin = client
        .post(format!("{base}/api/badge/v1/auth-code/session-status"))
        .header("Origin", "https://evil.example")
        .json(&json!({ "session_id": "s", "badge_id": "b" }))
        .send()
        .await
        .expect("bad origin");
    assert_eq!(bad_origin.status(), 403);

    let bad_json = client
        .post(format!("{base}/api/badge/v1/auth-code/session-status"))
        .body("{not-json")
        .send()
        .await
        .expect("bad json");
    assert_eq!(bad_json.status(), 400);
    assert_eq!(
        bad_json
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    for body in [
        json!({}),
        json!({ "session_id": "   ", "badge_id": "b" }),
        json!({ "session_id": "s" }),
        json!({ "session_id": "s", "badge_id": "" }),
    ] {
        assert_status_refusal(&client, &base, body, 400, "missing_field").await;
    }

    server.shutdown().await;
}

#[tokio::test]
async fn session_status_reports_live_and_rejects_mismatch_or_non_passkey() {
    let (server, store, _, owner, member, base) = status_harness().await;
    let client = reqwest::Client::new();
    let (sess, _) = store
        .open_phone_passkey_session(owner.id, fp(1), T0)
        .expect("open sess");
    let owner_id = owner.id.0.to_string();
    let sess_id = sess.id.0.to_string();

    let (status, cache, body) = post_status(
        &client,
        &base,
        json!({ "session_id": sess_id, "badge_id": owner_id }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(cache.as_deref(), Some("no-store"));
    assert_eq!(
        body,
        json!({
            "ok": true,
            "live": true,
            "session_expires_at_ms": T0 + PHONE_SESSION_TTL_MS,
        })
    );

    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": SessionId::new_v7().0.to_string(), "badge_id": owner_id }),
        401,
        "unknown_session",
    )
    .await;
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": sess_id, "badge_id": member.id.0.to_string() }),
        403,
        "session_badge_mismatch",
    )
    .await;

    server.shutdown().await;
}

#[tokio::test]
async fn session_status_rejects_non_owner_and_non_passkey_sessions() {
    let (server, store, _, owner, member, base) = status_harness().await;
    let client = reqwest::Client::new();
    let owner_id = owner.id.0.to_string();

    let (link_sess, _) = store
        .open_phone_passkey_session(owner.id, fp(3), T0)
        .expect("open sess for non-passkey test");
    store
        .with_conn(|c, _, _| {
            c.execute(
                "UPDATE sessions SET via = 'link' WHERE id = ?1",
                params![link_sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("set via link");
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": link_sess.id.0.to_string(), "badge_id": owner_id }),
        403,
        "passkey_session_required",
    )
    .await;

    let (m_sess, _) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            fp(4),
            60_000,
            false,
            None,
            T0,
        )
        .expect("member sess");
    store
        .with_conn(|c, _, _| {
            c.execute(
                "UPDATE sessions SET via = 'passkey' WHERE id = ?1",
                params![m_sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("force passkey via");
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": m_sess.id.0.to_string(), "badge_id": member.id.0.to_string() }),
        403,
        "passkey_requires_owner",
    )
    .await;
    server.shutdown().await;
}

#[tokio::test]
async fn session_status_fails_closed_on_expiry_suspension_end_and_revocation() {
    let (server, store, now, owner, _, base) = status_harness().await;
    let client = reqwest::Client::new();
    let (sess1, _) = store
        .open_phone_passkey_session(owner.id, fp(1), T0)
        .expect("open sess1");
    let (sess2, _) = store
        .open_phone_passkey_session(owner.id, fp(2), T0)
        .expect("open sess2");
    let owner_id = owner.id.0.to_string();
    let sess1_id = sess1.id.0.to_string();
    let sess2_id = sess2.id.0.to_string();

    now.store(T0 + PHONE_SESSION_TTL_MS, Ordering::SeqCst);
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": sess1_id, "badge_id": owner_id }),
        401,
        "session_not_live",
    )
    .await;
    now.store(T0, Ordering::SeqCst);

    store
        .with_conn(|c, _, _| {
            c.execute(
                "UPDATE badges SET life = 'suspended' WHERE id = ?1",
                params![owner_id],
            )?;
            Ok(())
        })
        .expect("suspend");
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": sess1_id, "badge_id": owner_id }),
        403,
        "badge_not_valid",
    )
    .await;
    store
        .with_conn(|c, _, _| {
            c.execute(
                "UPDATE badges SET life = 'active' WHERE id = ?1",
                params![owner_id],
            )?;
            Ok(())
        })
        .expect("reinstate");

    store.end_session(sess1.id, T0 + 100).expect("end sess1");
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": sess1_id, "badge_id": owner_id }),
        401,
        "session_not_live",
    )
    .await;

    store
        .revoke_session(owner.id, sess2.id, T0 + 200, None)
        .expect("revoke sess2");
    assert_status_refusal(
        &client,
        &base,
        json!({ "session_id": sess2_id, "badge_id": owner_id }),
        401,
        "session_not_live",
    )
    .await;

    server.shutdown().await;
}
