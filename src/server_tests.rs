use super::{spawn_server, ClockFn, RunningServer, ServerConfig};
use crate::passkey::StaticPasskeyVerifier;
use crate::setup::SetupGate;
use crate::store::BadgeStore;
use crate::types::{Fingerprint, SessionVia, MAX_SESSION_TTL_MS};
use serde_json::{json, Value};
use std::sync::Arc;

const NOW: i64 = 1_700_000_000_000;

fn test_store() -> Arc<BadgeStore> {
    let store = BadgeStore::open_in_memory().expect("in-memory badge store opens");
    store
        .init_owner("owner", "Owner Badge", NOW, None)
        .expect("owner badge initializes");
    Arc::new(store)
}

fn test_config(bind: &str) -> ServerConfig {
    test_config_with(bind, SetupGate::default())
}

fn test_config_with(bind: &str, setup_gate: SetupGate) -> ServerConfig {
    let clock: ClockFn = Arc::new(|| NOW);
    ServerConfig {
        bind_addr: bind.parse().expect("bind address parses"),
        passkey: Arc::new(StaticPasskeyVerifier::new(true)),
        clock,
        setup_gate: Arc::new(setup_gate),
        auth_callbacks: Vec::new(),
    }
}

async fn start_server() -> (RunningServer, Arc<BadgeStore>) {
    let store = test_store();
    let server = spawn_server(store.clone(), test_config("127.0.0.1:0"))
        .await
        .expect("server starts");
    (server, store)
}

async fn start_empty_server(setup_gate: SetupGate) -> (RunningServer, Arc<BadgeStore>) {
    let store = Arc::new(BadgeStore::open_in_memory().expect("in-memory store opens"));
    let config = test_config_with("127.0.0.1:0", setup_gate);
    let server = spawn_server(store.clone(), config)
        .await
        .expect("server starts");
    (server, store)
}

fn base_url(server: &RunningServer) -> String {
    format!("http://{}", server.addr)
}

fn default_fingerprint() -> Fingerprint {
    Fingerprint {
        harness: "http".to_string(),
        harness_session: None,
        host: "127.0.0.1".to_string(),
        cwd: "/".to_string(),
        pid: 0,
        process_start: "http".to_string(),
    }
}

#[tokio::test]
async fn health_is_ok_and_carries_strict_security_headers() {
    let (server, _store) = start_server().await;
    let response = reqwest::get(format!("{}/health", base_url(&server)))
        .await
        .expect("health request succeeds");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let headers = response.headers();
    assert_eq!(
        headers
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some(
            "default-src 'self'; script-src 'none'; style-src 'self'; object-src 'none'; \
             base-uri 'none'; frame-ancestors 'none'"
        )
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get("x-frame-options")
            .and_then(|value| value.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get("referrer-policy")
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer")
    );

    let body: Value = response.json().await.expect("health body is JSON");
    assert_eq!(body, json!({ "ok": true }));

    server.shutdown().await;
}

#[tokio::test]
async fn ops_endpoint_lists_the_operation_table() {
    let (server, _store) = start_server().await;
    let response = reqwest::get(format!("{}/api/badge/v1/ops", base_url(&server)))
        .await
        .expect("ops request succeeds");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("ops body is JSON");
    let ops = body["ops"].as_array().expect("ops is an array");
    assert!(ops.iter().any(|op| op["name"] == json!("check")));
    assert!(ops.iter().any(|op| op["name"] == json!("badge-init")));

    server.shutdown().await;
}

#[tokio::test]
async fn unexpected_host_header_is_refused() {
    let (server, _store) = start_server().await;
    let response = reqwest::Client::new()
        .get(format!("{}/health", base_url(&server)))
        .header("Host", "evil.example")
        .send()
        .await
        .expect("host request succeeds");

    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = response.json().await.expect("refusal body is JSON");
    assert_eq!(body["refusal"]["code"], json!("invalid_host"));

    server.shutdown().await;
}

#[tokio::test]
async fn cross_site_origin_is_refused_on_mutations() {
    let (server, _store) = start_server().await;
    let response = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/check", base_url(&server)))
        .header("Origin", "https://evil.example")
        .json(&json!({ "service": "commons" }))
        .send()
        .await
        .expect("cross-site request succeeds");

    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = response.json().await.expect("refusal body is JSON");
    assert_eq!(body["ok"], json!(false));
    assert_eq!(body["refusal"]["code"], json!("cross_site_origin"));

    server.shutdown().await;
}

#[tokio::test]
async fn web_login_sets_http_only_same_site_strict_cookie() {
    let (server, _store) = start_server().await;
    let response = reqwest::Client::new()
        .post(format!("{}/web/login", base_url(&server)))
        .json(&json!({
            "credential_id": "test-credential",
            "challenge": "0123456789abcdef0123456789abcdef",
            "signature": "0123456789abcdef0123456789abcdef",
        }))
        .send()
        .await
        .expect("login request succeeds");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let set_cookie = response
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .expect("login sets a cookie");
    assert!(set_cookie.contains("sage_badge_session="));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("Max-Age="));

    let cookie_pair = set_cookie
        .split(';')
        .next()
        .expect("cookie pair present")
        .to_string();
    let dashboard = reqwest::Client::new()
        .get(format!("{}/web", base_url(&server)))
        .header("Cookie", cookie_pair)
        .send()
        .await
        .expect("dashboard request succeeds");
    assert_eq!(dashboard.status(), reqwest::StatusCode::OK);
    let html = dashboard.text().await.expect("dashboard body is text");
    assert!(html.contains("Badge Office"));
    assert!(html.contains("owner"));

    server.shutdown().await;
}

#[tokio::test]
async fn badge_init_over_http_refuses_without_setup_secret() {
    let (server, _store) = start_empty_server(SetupGate::default()).await;
    let response = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/ops/badge-init", base_url(&server)))
        .json(&json!({ "handle": "owner", "name": "Owner" }))
        .send()
        .await
        .expect("badge-init request succeeds");
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = response.json().await.expect("refusal body is JSON");
    assert_eq!(body["refusal"]["code"], json!("setup_token_required"));
    server.shutdown().await;

    let (server, _store) = start_empty_server(SetupGate::from_token("setup-secret-value")).await;
    let wrong = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/ops/badge-init", base_url(&server)))
        .header("X-Badge-Init-Token", "wrong-secret")
        .json(&json!({ "handle": "owner", "name": "Owner" }))
        .send()
        .await
        .expect("wrong-secret badge-init succeeds");
    assert_eq!(wrong.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = wrong.json().await.expect("refusal body is JSON");
    assert_eq!(body["refusal"]["code"], json!("setup_token_required"));

    let allowed = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/ops/badge-init", base_url(&server)))
        .header("X-Badge-Init-Token", "setup-secret-value")
        .json(&json!({ "handle": "owner", "name": "Owner" }))
        .send()
        .await
        .expect("authorized badge-init succeeds");
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);

    let replay = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/ops/badge-init", base_url(&server)))
        .header("X-Badge-Init-Token", "setup-secret-value")
        .json(&json!({ "handle": "owner2", "name": "Owner Two" }))
        .send()
        .await
        .expect("replayed badge-init succeeds");
    assert_eq!(replay.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = replay.json().await.expect("refusal body is JSON");
    assert_eq!(body["refusal"]["code"], json!("setup_token_required"));
    server.shutdown().await;
}

#[tokio::test]
async fn check_authenticates_and_returns_badge_session_and_doors() {
    let (server, store) = start_server().await;
    let owner = store
        .get_badge_by_handle("owner")
        .expect("store lookup succeeds")
        .expect("owner badge exists");
    let fingerprint = default_fingerprint();
    let (_session, credential) = store
        .open_session(
            owner.id,
            SessionVia::Passkey,
            fingerprint.clone(),
            MAX_SESSION_TTL_MS,
            true,
            None,
            NOW,
        )
        .expect("owner session opens");

    let unauthenticated = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/check", base_url(&server)))
        .json(&json!({ "service": "commons" }))
        .send()
        .await
        .expect("unauthenticated check succeeds");
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);

    let response = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/check", base_url(&server)))
        .header("Authorization", format!("Bearer {}", credential.expose()))
        .header(
            "X-Badge-Fingerprint",
            serde_json::to_string(&fingerprint).expect("fingerprint serializes"),
        )
        .json(&json!({ "service": "commons" }))
        .send()
        .await
        .expect("check request succeeds");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("check body is JSON");
    assert_eq!(body["badge"]["handle"], json!("owner"));
    assert!(body["session"]["id"].is_string());
    assert!(body["doors"].is_array());

    // An empty payload defaults to the commons service.
    let defaulted = reqwest::Client::new()
        .post(format!("{}/api/badge/v1/check", base_url(&server)))
        .header("Authorization", format!("Bearer {}", credential.expose()))
        .header(
            "X-Badge-Fingerprint",
            serde_json::to_string(&fingerprint).expect("fingerprint serializes"),
        )
        .json(&json!({}))
        .send()
        .await
        .expect("default-service check succeeds");
    assert_eq!(defaulted.status(), reqwest::StatusCode::OK);

    server.shutdown().await;
}

#[tokio::test]
async fn stream_requires_a_session_and_returns_catch_up_events() {
    let (server, store) = start_server().await;

    let unauthenticated = reqwest::get(format!(
        "{}/api/badge/v1/stream?after=0&limit=10",
        base_url(&server)
    ))
    .await
    .expect("unauthenticated stream request succeeds");
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);

    let owner = store
        .get_badge_by_handle("owner")
        .expect("store lookup succeeds")
        .expect("owner badge exists");
    let (_session, credential) = store
        .open_session(
            owner.id,
            SessionVia::Passkey,
            default_fingerprint(),
            MAX_SESSION_TTL_MS,
            true,
            None,
            NOW,
        )
        .expect("owner session opens");

    let response = reqwest::Client::new()
        .get(format!(
            "{}/api/badge/v1/stream?after=0&limit=10",
            base_url(&server)
        ))
        .header("Authorization", format!("Bearer {}", credential.expose()))
        .header(
            "X-Badge-Fingerprint",
            serde_json::to_string(&default_fingerprint()).expect("fingerprint serializes"),
        )
        .send()
        .await
        .expect("stream request succeeds");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("stream body is JSON");
    assert!(body["events"].is_array());
    assert!(body["next_seq"].is_i64());

    let sse = reqwest::Client::new()
        .get(format!(
            "{}/api/badge/v1/stream?after=0&limit=10",
            base_url(&server)
        ))
        .header("Authorization", format!("Bearer {}", credential.expose()))
        .header(
            "X-Badge-Fingerprint",
            serde_json::to_string(&default_fingerprint()).expect("fingerprint serializes"),
        )
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("sse request succeeds");
    assert_eq!(sse.status(), reqwest::StatusCode::OK);
    assert!(sse
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream")));

    server.shutdown().await;
}
