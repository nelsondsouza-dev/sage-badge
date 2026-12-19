use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::passkey::StaticPasskeyVerifier;
use crate::secret::Secret;
use crate::server::{spawn_server, ClockFn, RunningServer, ServerConfig};
use crate::setup::SetupGate;
use crate::store::{BadgeStore, IssueBadgeReq};
use crate::token::hash_secret;
use crate::types::{Badge, Fingerprint, SessionVia, AUTH_CODE_TTL_MS, PHONE_SESSION_TTL_MS};

const START_MS: i64 = 1_700_000_000_000;
const CB_URL: &str = "https://board.example/web/badge-callback";

fn phone_fp() -> Fingerprint {
    Fingerprint {
        harness: "http".into(),
        harness_session: None,
        host: "127.0.0.1".into(),
        cwd: "/".into(),
        pid: 0,
        process_start: "http".into(),
    }
}

async fn phone_harness(
    callbacks: Vec<String>,
) -> (RunningServer, Arc<BadgeStore>, Arc<AtomicI64>, Badge) {
    let store = Arc::new(BadgeStore::open_in_memory().expect("open store"));
    let owner = store
        .init_owner("nelson", "Nelson", START_MS, None)
        .expect("owner");
    let now = Arc::new(AtomicI64::new(START_MS));
    let clock: ClockFn = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("bind addr"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock,
        setup_gate: Arc::new(SetupGate::default()),
        auth_callbacks: callbacks,
    };
    let server = spawn_server(store.clone(), cfg).await.expect("spawn");
    (server, store, now, owner)
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

async fn assert_ex_err(c: &reqwest::Client, base: &str, body: Value, status: u16, code: &str) {
    let r = c
        .post(format!("{base}/api/badge/v1/auth-code/exchange"))
        .json(&body)
        .send()
        .await
        .expect("ex");
    assert_eq!(r.status().as_u16(), status);
    assert_eq!(
        r.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        r.json::<Value>().await.expect("json")["refusal"]["code"],
        json!(code)
    );
}

async fn auth_get(
    c: &reqwest::Client,
    base: &str,
    q: &str,
    cookie: Option<&str>,
) -> reqwest::Response {
    let req = c.get(format!("{base}/web/authorize?{q}"));
    match cookie {
        Some(v) => req.header("Cookie", v),
        None => req,
    }
    .send()
    .await
    .expect("get")
}

fn query_param(location: &str, name: &str) -> String {
    let (_, query) = location.split_once('?').expect("query");
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.into())
        .expect("param")
}

#[tokio::test]
async fn authorize_rejects_missing_invalid_expired_revoked_and_non_owner_cookies() {
    let (server, store, now, owner) = phone_harness(vec![CB_URL.into()]).await;
    let client = no_redirect_client();
    let base = format!("http://{}", server.addr);

    let no_cookie = auth_get(
        &client,
        &base,
        &format!("door=commons&return_to={CB_URL}&state=st%2B1"),
        None,
    )
    .await;
    assert_eq!(no_cookie.status(), 200);
    assert_eq!(
        no_cookie
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let html = no_cookie.text().await.expect("html");
    assert!(html.contains(r#"name="door" value="commons""#));
    assert!(html.contains(&format!(r#"name="return_to" value="{CB_URL}""#)));
    assert!(html.contains(r#"name="state" value="st+1""#));

    let req: IssueBadgeReq = serde_json::from_value(json!({
        "handle": "carol", "name": "Carol", "kind": "member", "bearer": "agent",
        "audience": "in_house", "harness": "opencode", "term": { "kind": "standing" },
        "limits": { "crew_limit": 0, "max_sessions": 2, "max_web_sessions": 2 }, "doors": []
    }))
    .expect("req");
    let member = store
        .issue_badge(owner.id, req, START_MS, None)
        .expect("member");
    let (_, m_cred) = store
        .open_session(
            member.id,
            SessionVia::Invite,
            phone_fp(),
            60_000,
            false,
            None,
            START_MS,
        )
        .expect("m");
    let (sess, cred) = store
        .open_phone_passkey_session(owner.id, phone_fp(), START_MS)
        .expect("open");
    for (cookie, t) in [
        ("sage_badge_session=bogus-secret".into(), START_MS),
        (format!("sage_badge_session={}", m_cred.expose()), START_MS),
        (
            format!("sage_badge_session={}", cred.expose()),
            START_MS + PHONE_SESSION_TTL_MS,
        ),
    ] {
        now.store(t, Ordering::SeqCst);
        let resp = auth_get(
            &client,
            &base,
            &format!("door=commons&return_to={CB_URL}&state=st1"),
            Some(&cookie),
        )
        .await;
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("location").is_none());
    }
    now.store(START_MS, Ordering::SeqCst);
    store
        .revoke_session(owner.id, sess.id, START_MS, None)
        .expect("revoke");
    let revoked_cookie = format!("sage_badge_session={}", cred.expose());
    let revoked = auth_get(
        &client,
        &base,
        &format!("door=commons&return_to={CB_URL}&state=st1"),
        Some(&revoked_cookie),
    )
    .await;
    assert_eq!(revoked.status(), 200);
    assert!(revoked.headers().get("location").is_none());
    let count: i64 = store
        .with_conn(|c, _, _| Ok(c.query_row("SELECT COUNT(*) FROM auth_codes", [], |r| r.get(0))?))
        .expect("count");
    assert_eq!(count, 0);
    server.shutdown().await;
}

#[tokio::test]
async fn login_authorize_exchange_slides_session_and_stores_hash_only() {
    let (server, store, now, owner) = phone_harness(vec![CB_URL.into()]).await;
    let client = no_redirect_client();
    let base = format!("http://{}", server.addr);

    let login = client
        .post(format!("{base}/web/login"))
        .json(&json!({
            "credential_id": "c", "challenge": "0123", "signature": "0123",
            "door": "commons", "return_to": CB_URL, "state": "s & = + 1"
        }))
        .send()
        .await
        .expect("login");
    assert_eq!(login.status(), 303);
    assert_eq!(
        login
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let cookie: String = login
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .expect("cookie")
        .into();
    let location = login
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("location");
    assert!(location.starts_with(&format!("{CB_URL}?code=")));
    assert!(location.contains("&state=s%20%26%20%3D%20%2B%201"));
    let code = query_param(location, "code");

    let stored: (String, i64, Option<i64>) = store
        .with_conn(|c, _, _| {
            Ok(c.query_row(
                "SELECT code_hash, expires_at_ms, used_at_ms FROM auth_codes",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .expect("query");
    assert_eq!(stored.0, hash_secret(&Secret::new(&code)));
    assert_ne!(stored.0, code);
    assert_eq!(stored.1, START_MS + AUTH_CODE_TTL_MS);
    assert!(stored.2.is_none());

    let t_ex = START_MS + 30_000;
    now.store(t_ex, Ordering::SeqCst);
    let ex = client
        .post(format!("{base}/api/badge/v1/auth-code/exchange"))
        .json(&json!({ "code": code, "door": "commons" }))
        .send()
        .await
        .expect("ex");
    assert_eq!(ex.status(), 200);
    assert_eq!(
        ex.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body: Value = ex.json().await.expect("json");
    assert_eq!(body["ok"], json!(true));
    assert_eq!(body["badge_id"], json!(owner.id));
    assert_eq!(body["handle"], json!("nelson"));
    assert_eq!(body["kind"], json!("owner"));
    assert_eq!(body["door"], json!("commons"));
    assert_eq!(body["passkey_verified"], json!(true));
    assert_eq!(
        body["session_expires_at_ms"],
        json!(t_ex + PHONE_SESSION_TTL_MS)
    );
    assert_ex_err(
        &client,
        &base,
        json!({ "code": code, "door": "commons" }),
        403,
        "auth_code_replayed",
    )
    .await;

    let t1 = START_MS + 5 * 24 * 60 * 60 * 1000;
    now.store(t1, Ordering::SeqCst);
    assert_eq!(
        auth_get(
            &client,
            &base,
            &format!("door=docket&return_to={CB_URL}&state=st2"),
            Some(&cookie)
        )
        .await
        .status(),
        303
    );
    assert_eq!(
        client
            .get(format!("{base}/web"))
            .header("Cookie", &cookie)
            .send()
            .await
            .expect("web")
            .status(),
        200
    );
    let sessions = store
        .list_sessions(Some(owner.id), true, t1)
        .expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].until, t1 + PHONE_SESSION_TTL_MS);
    assert_eq!(
        client
            .post(format!("{base}/web/login"))
            .json(&json!([]))
            .send()
            .await
            .expect("arr")
            .status(),
        200
    );
    server.shutdown().await;
}

#[tokio::test]
async fn exchange_enforces_expiry_door_guards_and_session_liveness() {
    let (server, store, now, owner) = phone_harness(vec![CB_URL.into()]).await;
    let client = no_redirect_client();
    let base = format!("http://{}", server.addr);
    let (sess, _) = store
        .open_phone_passkey_session(owner.id, phone_fp(), START_MS)
        .expect("open");

    for (payload, status, code) in [
        (json!({ "door": "commons" }), 400, "missing_field"),
        (json!({ "code": "abc" }), 400, "missing_field"),
        (
            json!({ "code": "unknown-code", "door": "commons" }),
            401,
            "invalid_auth_code",
        ),
    ] {
        assert_ex_err(&client, &base, payload, status, code).await;
    }

    let minted1 = store
        .issue_auth_code_for_session(sess.id, "commons", CB_URL, "s1", START_MS)
        .expect("mint1");
    assert_ex_err(
        &client,
        &base,
        json!({ "code": minted1.code.expose(), "door": "docket" }),
        403,
        "door_mismatch",
    )
    .await;
    now.store(START_MS + AUTH_CODE_TTL_MS, Ordering::SeqCst);
    assert_ex_err(
        &client,
        &base,
        json!({ "code": minted1.code.expose(), "door": "commons" }),
        403,
        "auth_code_expired",
    )
    .await;

    now.store(START_MS + 1_000, Ordering::SeqCst);
    let minted2 = store
        .issue_auth_code_for_session(sess.id, "commons", CB_URL, "s2", START_MS + 1_000)
        .expect("mint2");
    store
        .revoke_session(owner.id, sess.id, START_MS + 2_000, None)
        .expect("revoke");
    assert_ex_err(
        &client,
        &base,
        json!({ "code": minted2.code.expose(), "door": "commons" }),
        401,
        "session_not_live",
    )
    .await;

    let tampered = client
        .post(format!("{base}/web/login"))
        .json(&json!({
            "credential_id": "c", "challenge": "0123", "signature": "0123",
            "door": "commons", "return_to": format!("{CB_URL}-evil"), "state": "s1"
        }))
        .send()
        .await
        .expect("tampered");
    assert_eq!(tampered.status(), 403);
    server.shutdown().await;
}
