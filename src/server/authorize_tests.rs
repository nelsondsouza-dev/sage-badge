use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use rusqlite::params;

use super::{authorize_redirect_response, is_allowed_return_to};
use crate::passkey::StaticPasskeyVerifier;
use crate::server::{router, spawn_server, AppState, ServerConfig};
use crate::setup::SetupGate;
use crate::store::BadgeStore;
use crate::types::Fingerprint;

const CB_URL: &str = "https://board.example/web/badge-callback";

#[test]
fn return_to_allowlist_and_redirect_helpers_are_strict() {
    let allowlist = vec![CB_URL.to_string()];
    assert!(is_allowed_return_to(&allowlist, CB_URL));
    assert!(!is_allowed_return_to(&[], CB_URL));
    assert!(!is_allowed_return_to(&allowlist, &format!("{CB_URL}-evil")));
    assert!(!is_allowed_return_to(
        &allowlist,
        &format!("{CB_URL}/extra")
    ));
    assert!(!is_allowed_return_to(&allowlist, &format!("{CB_URL}?x=1")));
    assert!(!is_allowed_return_to(&allowlist, &format!("{CB_URL}#frag")));
    assert!(!is_allowed_return_to(
        &allowlist,
        "http://board.example/web/badge-callback"
    ));
    assert!(!is_allowed_return_to(
        &allowlist,
        "https://evil.example/web/badge-callback"
    ));
    assert!(!is_allowed_return_to(
        &allowlist,
        "https://board.example:8443/web/badge-callback"
    ));
    assert!(!is_allowed_return_to(&allowlist, &format!(" {CB_URL}")));
    assert!(!is_allowed_return_to(&allowlist, ""));
    assert!(!is_allowed_return_to(&[String::new()], ""));

    let ok_resp = authorize_redirect_response(CB_URL, "c1", "s1", None);
    assert_eq!(ok_resp.status(), StatusCode::SEE_OTHER);
    let bad_resp = authorize_redirect_response("https://x/\x7f", "c1", "s1", None);
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorize_and_exchange_refuse_missing_connect_info() {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock: Arc::new(|| 1_700_000_000_000),
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: vec![CB_URL.to_string()],
    };
    let app = router(store, cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let r1 = client
        .get(format!(
            "http://{addr}/web/authorize?door=commons&return_to={CB_URL}&state=s1"
        ))
        .send()
        .await
        .expect("get");
    assert_eq!(r1.status(), 400);
    assert_eq!(
        r1.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let r2 = client
        .post(format!("http://{addr}/api/badge/v1/auth-code/exchange"))
        .json(&serde_json::json!({ "code": "x", "door": "commons" }))
        .send()
        .await
        .expect("post");
    assert_eq!(r2.status(), 400);
    assert_eq!(
        r2.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    handle.abort();
}

#[tokio::test]
async fn authorize_and_exchange_validate_query_and_json_inputs() {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock: Arc::new(|| 1_700_000_000_000),
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: vec![CB_URL.to_string()],
    };
    let server = spawn_server(store, cfg).await.expect("spawn server");
    let no_redir = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let base = format!("http://{}", server.addr);

    for (q, status, code) in [
        ("", 400, "missing_field"),
        (
            "door=bad%20door&return_to=https://board.example/web/badge-callback&state=s1",
            400,
            "invalid_door",
        ),
        (
            "door=commons&return_to=https://board.example/web/badge-callback",
            400,
            "missing_field",
        ),
        (
            "door=commons&return_to=https://board.example/web/badge-callback&state=%0A",
            400,
            "invalid_state",
        ),
        ("door=commons&state=s1", 400, "missing_field"),
        (
            "door=commons&return_to=https://board.example/web/badge-callback-evil&state=s1",
            403,
            "return_to_not_allowed",
        ),
    ] {
        let resp = no_redir
            .get(format!("{base}/web/authorize?{q}"))
            .send()
            .await
            .expect("get");
        assert_eq!(resp.status().as_u16(), status);
        assert_eq!(
            resp.json::<serde_json::Value>().await.expect("json")["refusal"]["code"],
            serde_json::json!(code)
        );
    }

    let bad_host = no_redir
        .post(format!("{base}/api/badge/v1/auth-code/exchange"))
        .header("Host", "evil.example")
        .json(&serde_json::json!({ "code": "x", "door": "commons" }))
        .send()
        .await
        .expect("host");
    assert_eq!(bad_host.status(), 403);
    let bad_json = no_redir
        .post(format!("{base}/api/badge/v1/auth-code/exchange"))
        .body("{not-json")
        .send()
        .await
        .expect("json");
    assert_eq!(bad_json.status(), 400);
    server.shutdown().await;
}

fn test_fp() -> Fingerprint {
    Fingerprint {
        harness: "http".into(),
        harness_session: None,
        host: "127.0.0.1".into(),
        cwd: "/".into(),
        pid: 0,
        process_start: "http".into(),
    }
}

#[tokio::test]
async fn touch_owner_dashboard_and_overflow_session_errors() {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
    let owner = store
        .init_owner("nelson", "Nelson", 1_700_000_000_000, None)
        .expect("owner");
    let now = Arc::new(AtomicI64::new(1_700_000_000_000));
    let clock: crate::server::ClockFn = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let state = AppState {
        store: store.clone(),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock: clock.clone(),
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: vec![CB_URL.to_string()],
    };
    let no_session_resp = super::super::web_routes::touch_owner_dashboard(
        &state,
        &HeaderMap::new(),
        &serde_json::json!({}),
        &owner,
        1_700_000_000_000,
    );
    assert_eq!(no_session_resp.status(), StatusCode::OK);
    assert!(no_session_resp.headers().get("set-cookie").is_none());

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: state.passkey.clone(),
        clock,
        setup_gate: state.setup_gate.clone(),
        auth_callbacks: vec![CB_URL.to_string()],
    };
    let server = spawn_server(store.clone(), cfg).await.expect("spawn");
    let no_redir = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let base = format!("http://{}", server.addr);

    let (sess, cred) = store
        .open_phone_passkey_session(owner.id, test_fp(), 1_700_000_000_000)
        .expect("open");
    let near_max = i64::MAX - 1_000;
    store
        .with_conn(|c, _, _| {
            c.execute(
                "UPDATE sessions SET until = ?1, max_until = ?1 WHERE id = ?2",
                params![i64::MAX, sess.id.0.to_string()],
            )?;
            Ok(())
        })
        .expect("max until");
    now.store(near_max, Ordering::SeqCst);

    let web_overflow = no_redir
        .get(format!("{base}/web"))
        .header("Cookie", format!("sage_badge_session={}", cred.expose()))
        .send()
        .await
        .expect("web overflow");
    assert_eq!(web_overflow.status(), 200);
    assert!(web_overflow.headers().get("set-cookie").is_none());

    let login_overflow = no_redir
        .post(format!("{base}/web/login"))
        .json(&serde_json::json!({
            "credential": cred.expose(),
            "door": "commons", "return_to": CB_URL, "state": "s1"
        }))
        .send()
        .await
        .expect("login overflow");
    assert!(login_overflow.status().is_client_error());
    assert_eq!(
        login_overflow
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    server.shutdown().await;
}

#[tokio::test]
async fn credential_login_and_owner_limits_handle_member_chief_bearer_and_overflow() {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
    let t0 = 1_700_000_000_000;
    let owner = store
        .init_owner("nelson", "Nelson", t0, None)
        .expect("owner");
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock: Arc::new(move || t0),
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: vec![CB_URL.to_string()],
    };
    let server = spawn_server(store.clone(), cfg).await.expect("spawn");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let base = format!("http://{}", server.addr);

    let member_req: crate::store::IssueBadgeReq = serde_json::from_value(serde_json::json!({
        "handle": "dave", "name": "Dave", "kind": "member", "bearer": "agent",
        "audience": "in_house", "harness": "opencode", "term": { "kind": "standing" },
        "limits": { "crew_limit": 0, "max_sessions": 2, "max_web_sessions": 2 }, "doors": []
    }))
    .expect("member req");
    let member = store
        .issue_badge(owner.id, member_req, t0, None)
        .expect("member");
    let (_, m_cred) = store
        .open_session(
            member.id,
            crate::types::SessionVia::Invite,
            test_fp(),
            60_000,
            false,
            None,
            t0,
        )
        .expect("member sess");

    let member_authz = client
        .post(format!("{base}/web/login"))
        .json(&serde_json::json!({
            "credential": m_cred.expose(),
            "door": "commons", "return_to": CB_URL, "state": "s1"
        }))
        .send()
        .await
        .expect("member authz");
    assert_eq!(member_authz.status(), 403);
    assert_eq!(
        member_authz
            .json::<serde_json::Value>()
            .await
            .expect("json")["refusal"]["code"],
        serde_json::json!("passkey_requires_owner")
    );

    let member_dash = client
        .post(format!("{base}/web/login"))
        .json(&serde_json::json!({ "credential": m_cred.expose() }))
        .send()
        .await
        .expect("member dash");
    assert_eq!(member_dash.status(), 200);

    let chief_req: crate::store::IssueBadgeReq = serde_json::from_value(serde_json::json!({
        "handle": "sage", "name": "Sage", "kind": "chief", "bearer": "agent",
        "audience": "in_house", "harness": "opencode", "term": { "kind": "standing" },
        "limits": { "crew_limit": 1, "max_sessions": 2, "max_web_sessions": 2 }, "doors": []
    }))
    .expect("chief req");
    let chief = store
        .issue_badge(owner.id, chief_req, t0, None)
        .expect("chief");
    let (_, chief_cred) = store
        .open_session(
            chief.id,
            crate::types::SessionVia::Launcher,
            test_fp(),
            60_000,
            false,
            Some("test-launcher"),
            t0,
        )
        .expect("chief sess");
    let chief_web = client
        .get(format!("{base}/web"))
        .header(
            "Cookie",
            format!("sage_badge_session={}", chief_cred.expose()),
        )
        .send()
        .await
        .expect("chief web");
    assert_eq!(chief_web.status(), 200);
    assert!(chief_web.headers().get("set-cookie").is_none());

    let (_, o_cred) = store
        .open_phone_passkey_session(owner.id, test_fp(), t0)
        .expect("owner passkey");
    let reused = client
        .post(format!("{base}/web/login"))
        .json(&serde_json::json!({
            "credential": o_cred.expose(),
            "door": "commons", "return_to": CB_URL, "state": "s2"
        }))
        .send()
        .await
        .expect("reused");
    assert_eq!(reused.status(), 303);

    let bearer_web = client
        .get(format!("{base}/web"))
        .header("Authorization", format!("Bearer {}", o_cred.expose()))
        .send()
        .await
        .expect("bearer web");
    assert_eq!(bearer_web.status(), 200);
    assert!(bearer_web.headers().get("set-cookie").is_none());

    for _ in 0..3 {
        store
            .open_phone_passkey_session(owner.id, test_fp(), t0)
            .expect("fill web slots");
    }
    let fifth = client
        .post(format!("{base}/web/login"))
        .json(&serde_json::json!({
            "credential_id": "c", "challenge": "0123", "signature": "0123"
        }))
        .send()
        .await
        .expect("fifth");
    assert_eq!(fifth.status(), 403);
    assert_eq!(
        fifth.json::<serde_json::Value>().await.expect("json")["refusal"]["code"],
        serde_json::json!("second_session")
    );
    server.shutdown().await;
}
