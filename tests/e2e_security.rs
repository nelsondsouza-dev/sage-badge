//! End-to-end security & latency matrix for ADR-0054.
//!
//! Every scenario drives the real `BadgeStore` (SQLite under `tempfile::tempdir`),
//! a real `server::spawn_server` bound to `127.0.0.1:0`, and a real
//! `BadgeClient` over loopback HTTP. The only test-only shortcut is the
//! bootstrap owner session below: the owner device-code flow needs an existing
//! owner session to approve its first code, so the harness opens one directly
//! through the real store and then exercises the device flow over HTTP.
//!
//! `src/server.rs` and `src/client.rs` are Wave 3 contracts that return
//! `... Wave 3 pending` until Gate 3 lands. In that state each scenario is
//! skipped with a clear message instead of failing; as soon as the real
//! transports land the same tests run end-to-end without changes.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

use sage_badge::client::BadgeClient;
use sage_badge::error::BadgeError;
use sage_badge::passkey::TailnetPasskeyVerifier;
use sage_badge::passkey_store::{PasskeyAlgorithm, PasskeyCredential, PasskeyStore};
use sage_badge::secret::Secret;
use sage_badge::server::{spawn_server, ClockFn, RunningServer, ServerConfig};
use sage_badge::setup::SetupGate;
use sage_badge::store::{BadgeStore, CheckOutcome};
use sage_badge::types::{
    AlertKind, AlertRecord, AuditEvent, Badge, BadgeId, BadgeLife, Door, Fingerprint, Kind, Scope,
    Service, SessionRecord, SessionVia, StreamEvent,
};

const OWNER_LOGIN: &str = "owner@example.com";
const BASE_MS: i64 = 1_800_000_000_000;
const ONE_HOUR_MS: i64 = 60 * 60 * 1000;
const ONE_DAY_MS: i64 = 24 * ONE_HOUR_MS;
const FAKE_SECRET: &str = "e2e-fake-credential-9f3a-do-not-echo";

struct Harness {
    _dir: tempfile::TempDir,
    store: Arc<BadgeStore>,
    server: RunningServer,
    addr: SocketAddr,
    clock: Arc<AtomicI64>,
    owner_fp: Fingerprint,
    owner_credential: Secret,
    owner_id: BadgeId,
    owner_key: Ed25519KeyPair,
}

impl Harness {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn client(&self, fingerprint: Fingerprint) -> BadgeClient {
        BadgeClient::new(self.url(), fingerprint)
    }

    fn owner_client(&self) -> BadgeClient {
        self.client(self.owner_fp.clone())
            .with_session(self.owner_credential.clone())
            .with_tailnet_login(OWNER_LOGIN)
    }

    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn advance(&self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    async fn shutdown(self) {
        self.server.shutdown().await;
    }
}

fn fingerprint(label: &str) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some(label.to_string()),
        host: "loopback".to_string(),
        cwd: "~/.cache/sage-badge-e2e".to_string(),
        pid: 4_242,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

async fn start_harness() -> Result<Harness> {
    let dir = tempfile::tempdir().context("create tempdir")?;
    let db_path = dir.path().join("badge.sqlite3");
    let store = Arc::new(BadgeStore::open(&db_path).context("open file store")?);

    let clock = Arc::new(AtomicI64::new(BASE_MS));
    let server_clock: ClockFn = {
        let clock = clock.clone();
        Arc::new(move || clock.load(Ordering::SeqCst))
    };
    let rng = SystemRandom::new();
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("generate owner ed25519 key"))?;
    let owner_key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("parse owner ed25519 key"))?;
    let passkey_store = PasskeyStore::new();
    passkey_store
        .register_owner_key(&PasskeyCredential {
            credential_id: "e2e-owner-cred".to_string(),
            algorithm: PasskeyAlgorithm::Ed25519,
            public_key_hex: hex::encode(owner_key.public_key().as_ref()),
        })
        .map_err(|refusal| anyhow!("{refusal}"))?;
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>()?,
        passkey: Arc::new(TailnetPasskeyVerifier::with_store(
            OWNER_LOGIN,
            false,
            passkey_store,
        )),
        clock: server_clock,
        setup_gate: Arc::new(SetupGate::from_token("e2e-setup-token")),
        auth_callbacks: Vec::new(),
    };
    let server = spawn_server(store.clone(), cfg)
        .await
        .context("spawn badge server")?;

    let addr = server.addr;
    let owner_fp = fingerprint("owner-device");
    let init_client = BadgeClient::new(format!("http://{addr}"), owner_fp.clone());
    let init = init_client
        .op(
            "badge-init",
            json!({
                "handle": "ownerhandle",
                "name": "Owner",
                "setup_token": "e2e-setup-token"
            }),
            None,
        )
        .await
        .context("badge-init over HTTP")?;
    let owner_id = parse_badge(&init)?.id;

    // Bootstrap the owner session used to approve the first device code.
    let (_, owner_credential) = store
        .open_session(
            owner_id,
            SessionVia::Passkey,
            owner_fp.clone(),
            ONE_HOUR_MS,
            true,
            None,
            clock.load(Ordering::SeqCst),
        )
        .context("bootstrap owner session")?;

    Ok(Harness {
        _dir: dir,
        store,
        server,
        addr,
        clock,
        owner_fp,
        owner_credential,
        owner_id,
        owner_key,
    })
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| anyhow!("missing field '{key}' in {value}"))
}

fn string_at(value: &Value, key: &str) -> Result<String> {
    field(value, key)?
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| anyhow!("field '{key}' must be a string in {value}"))
}

fn parse_badge(value: &Value) -> Result<Badge> {
    Ok(serde_json::from_value(field(value, "badge")?.clone())?)
}

fn parse_session(value: &Value) -> Result<SessionRecord> {
    Ok(serde_json::from_value(field(value, "session")?.clone())?)
}

async fn op_ok(client: &BadgeClient, op: &str, payload: Value) -> Result<Value> {
    client
        .op(op, payload, None)
        .await
        .with_context(|| format!("operation '{op}' failed"))
}

async fn issue_badge(owner: &BadgeClient, payload: Value) -> Result<Badge> {
    let value = op_ok(owner, "badge-issue", payload).await?;
    parse_badge(&value)
}

async fn mint_invite(owner: &BadgeClient, payload: Value, ttl_ms: i64) -> Result<String> {
    let mut payload = payload;
    let map = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("invite payload must be a JSON object"))?;
    map.insert("ttl_ms".to_string(), json!(ttl_ms));
    let value = op_ok(owner, "invite-mint", payload).await?;
    string_at(&value, "code")
}

async fn join(client: &BadgeClient, code: &str) -> Result<(Badge, String)> {
    let value = op_ok(client, "join", json!({ "code": code })).await?;
    let badge = parse_badge(&value)?;
    let credential = string_at(&value, "credential")?;
    Ok((badge, credential))
}

async fn register_launcher(
    owner: &BadgeClient,
    name: &str,
    allowed_kinds: &[&str],
) -> Result<Secret> {
    let value = op_ok(
        owner,
        "launcher-register",
        json!({ "name": name, "allowed_kinds": allowed_kinds }),
    )
    .await?;
    Ok(Secret::new(string_at(&value, "credential")?))
}

async fn launcher_session(
    launcher: &BadgeClient,
    badge: BadgeId,
    target: &Fingerprint,
    rejoin: bool,
) -> Result<String> {
    let op = if rejoin {
        "session-rejoin"
    } else {
        "session-open"
    };
    let value = op_ok(
        launcher,
        op,
        json!({
            "badge_id": badge.0.to_string(),
            "renew_length_ms": ONE_HOUR_MS,
            "target_fingerprint": serde_json::to_value(target)?,
        }),
    )
    .await?;
    string_at(&value, "credential")
}

fn refusal_code(error: &BadgeError) -> Option<&str> {
    error.refusal().map(|refusal| refusal.code.as_str())
}

fn assert_refused(error: &BadgeError, allowed: &[&str]) {
    if let Some(code) = refusal_code(error) {
        assert!(
            allowed.contains(&code),
            "expected one of {allowed:?}, got '{code}': {error}"
        );
    } else {
        assert_rendered_refusal(&error.to_string(), allowed);
    }
}

fn assert_refused_anyhow(error: &anyhow::Error, allowed: &[&str]) {
    if let Some(error) = error.downcast_ref::<BadgeError>() {
        assert_refused(error, allowed);
    } else {
        assert_rendered_refusal(&format!("{error} {error:?}"), allowed);
    }
}

fn assert_rendered_refusal(rendered: &str, allowed: &[&str]) {
    assert!(
        allowed.iter().any(|code| rendered.contains(code)),
        "expected one of {allowed:?} in error: {rendered}"
    );
}

fn has_door(doors: &[Door], service: Service, scope: &Scope, right: &str) -> bool {
    doors.iter().any(|door| door.matches(service, scope, right))
}

fn member_badge_payload(handle: &str, name: &str) -> Value {
    json!({
        "kind": "member",
        "handle": handle,
        "name": name,
        "note": "e2e member",
        "audience": "in_house",
        "bearer": "person",
        "limits": { "crew_limit": 0, "max_sessions": 1, "max_web_sessions": 1 },
    })
}

fn raw_post(path: &str, host: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    request
}

async fn raw_http(addr: SocketAddr, request: &str) -> Result<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect {addr}"))?;
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut buffer = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buffer),
    )
    .await
    .context("raw HTTP response timed out")?
    .context("read raw HTTP response")?;

    let text = String::from_utf8_lossy(&buffer).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed HTTP response: {text}"))?;
    Ok((status, text))
}

fn assert_no_secret(haystack: &str, secret: &str, what: &str) {
    assert!(
        !haystack.contains(secret),
        "{what} leaked a raw credential: {haystack}"
    );
}

fn percentile(sorted: &[u128], percent: u128) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let len = sorted.len() as u128;
    let rank = (len * percent).div_ceil(100).max(1);
    let index = usize::try_from(rank.saturating_sub(1)).unwrap_or(usize::MAX);
    sorted[index.min(sorted.len() - 1)]
}

/// ADR-0054 E2E #1 — the `@mexia` case.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binding_mismatch_replay_is_refused_and_alerted() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    let code = mint_invite(
        &owner,
        json!({
            "kind": "member",
            "handle": "mexia",
            "name": "Mexia",
            "note": "binding mismatch case",
            "audience": "in_house",
            "doors": [{
                "service": "commons",
                "scope": { "kind": "channel", "slug": "general" },
                "right": "read"
            }],
            "limits": { "crew_limit": 0, "max_sessions": 1, "max_web_sessions": 1 },
        }),
        600_000,
    )
    .await?;

    let client_a = harness.client(fingerprint("client-a"));
    let (badge, credential_a) = join(&client_a, &code).await?;

    // Client A is bound and sees its door.
    let client_a = client_a.with_session(Secret::new(credential_a.clone()));
    let outcome_a: CheckOutcome = client_a.check(Service::Commons).await?;
    assert_eq!(outcome_a.badge.id, badge.id);
    assert!(has_door(
        &outcome_a.doors,
        Service::Commons,
        &Scope::Channel("general".to_string()),
        "read"
    ));

    // Client B replays the same credential: refused before any door is used.
    let client_b = harness
        .client(fingerprint("client-b"))
        .with_session(Secret::new(credential_a));
    let error = client_b
        .check(Service::Commons)
        .await
        .expect_err("replayed credential must be refused for a foreign binding");
    assert_refused(&error, &["binding_mismatch"]);

    let alerts = op_ok(&owner, "alerts", json!({})).await?;
    let alerts = field(&alerts, "alerts")?
        .as_array()
        .ok_or_else(|| anyhow!("alerts must be an array"))?;
    assert_eq!(alerts.len(), 1, "expected exactly one alert: {alerts:?}");
    let alert: AlertRecord = serde_json::from_value(alerts[0].clone())?;
    assert_eq!(alert.kind, AlertKind::BindingMismatch);
    assert_eq!(alert.badge, badge.id);
    assert_eq!(
        alert.first_fingerprint.harness_session.as_deref(),
        Some("client-a")
    );
    assert_eq!(
        alert.second_fingerprint.harness_session.as_deref(),
        Some("client-b")
    );

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #2 — second-session refusal plus atomic rejoin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_session_alert_and_atomic_rejoin() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    let badge = issue_badge(&owner, member_badge_payload("relay", "Relay")).await?;
    let launcher_secret = register_launcher(&owner, "gateway", &["member"]).await?;
    let launcher = harness
        .client(fingerprint("launcher"))
        .with_launcher(launcher_secret);

    let fp_a = fingerprint("client-a");
    let fp_b = fingerprint("client-b");
    let credential_a = launcher_session(&launcher, badge.id, &fp_a, false).await?;

    let client_a = harness
        .client(fp_a)
        .with_session(Secret::new(credential_a.clone()));
    client_a.check(Service::Commons).await?;

    // A second launcher session for Client B must be refused with an alert.
    let error = launcher_session(&launcher, badge.id, &fp_b, false)
        .await
        .expect_err("second launcher session must be refused");
    assert_refused_anyhow(&error, &["second_session"]);

    let alerts = op_ok(&owner, "alerts", json!({})).await?;
    let alerts = field(&alerts, "alerts")?
        .as_array()
        .ok_or_else(|| anyhow!("alerts must be an array"))?;
    assert_eq!(alerts.len(), 1, "expected one second-session alert");
    let alert: AlertRecord = serde_json::from_value(alerts[0].clone())?;
    assert_eq!(alert.kind, AlertKind::SecondSession);
    assert_eq!(alert.badge, badge.id);
    assert_eq!(
        alert.first_fingerprint.harness_session.as_deref(),
        Some("client-a")
    );
    assert_eq!(
        alert.second_fingerprint.harness_session.as_deref(),
        Some("client-b")
    );

    // Atomic rejoin: old session ends, new session goes live in one step.
    let credential_b = launcher_session(&launcher, badge.id, &fp_b, true).await?;
    let client_b = harness.client(fp_b).with_session(Secret::new(credential_b));
    client_b.check(Service::Commons).await?;

    let old_error = client_a
        .check(Service::Commons)
        .await
        .expect_err("Client A's replaced session must no longer be live");
    assert_refused(&old_error, &["session_not_live"]);

    // Rejoin must not mint another second-session alert.
    let alerts = op_ok(&owner, "alerts", json!({})).await?;
    let alerts = field(&alerts, "alerts")?
        .as_array()
        .ok_or_else(|| anyhow!("alerts must be an array"))?;
    assert_eq!(
        alerts.len(),
        1,
        "rejoin must be atomic, not a second session"
    );

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #3 — zero-cache `check` after revoke, suspend, and reinstate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_is_immediate_after_revoke_suspend_and_reinstate() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();
    let scope = Scope::Channel("general".to_string());

    let mut payload = member_badge_payload("wren", "Wren");
    if let Some(map) = payload.as_object_mut() {
        map.insert(
            "doors".to_string(),
            json!([{
                "service": "commons",
                "scope": { "kind": "channel", "slug": "general" },
                "right": "post"
            }]),
        );
    }
    let badge = issue_badge(&owner, payload).await?;

    let code = mint_invite(
        &owner,
        json!({
            "badge_id": badge.id.0.to_string(),
            "renew_length_ms": ONE_HOUR_MS,
        }),
        600_000,
    )
    .await?;
    let member_fp = fingerprint("door-client");
    let (_, credential) = join(&harness.client(member_fp.clone()), &code).await?;
    let member = harness
        .client(member_fp)
        .with_session(Secret::new(credential));

    let before: CheckOutcome = member.check(Service::Commons).await?;
    assert!(has_door(&before.doors, Service::Commons, &scope, "post"));

    // Revoke the door: the very next check reads live state and drops it.
    op_ok(
        &owner,
        "door-revoke",
        json!({
            "badge_id": badge.id.0.to_string(),
            "service": "commons",
            "scope": { "kind": "channel", "slug": "general" },
            "right": "post",
        }),
    )
    .await?;
    let after_revoke: CheckOutcome = member.check(Service::Commons).await?;
    assert!(!has_door(
        &after_revoke.doors,
        Service::Commons,
        &scope,
        "post"
    ));

    // Suspend: live sessions are revoked in the same transaction.
    let suspended = op_ok(
        &owner,
        "badge-suspend",
        json!({ "badge_id": badge.id.0.to_string() }),
    )
    .await?;
    let suspended_badge = parse_badge(&suspended)?;
    assert_eq!(suspended_badge.life, BadgeLife::Suspended);
    let suspended_error = member
        .check(Service::Commons)
        .await
        .expect_err("suspended badge must fail the next check");
    assert_refused(&suspended_error, &["session_not_live", "badge_not_valid"]);

    // Reinstate: the old suspended session stays dead (Finding #5).
    let reinstated = op_ok(
        &owner,
        "badge-reinstate",
        json!({ "badge_id": badge.id.0.to_string() }),
    )
    .await?;
    let reinstated_badge = parse_badge(&reinstated)?;
    assert_eq!(reinstated_badge.life, BadgeLife::Active);
    let still_dead = member
        .check(Service::Commons)
        .await
        .expect_err("reinstate must not resurrect the revoked session");
    assert_refused(&still_dead, &["session_not_live", "badge_not_valid"]);

    let live = harness
        .store
        .list_sessions(Some(badge.id), true, harness.now())?;
    assert!(
        live.is_empty(),
        "an active badge must not carry a live session from before suspension"
    );

    // Retire is likewise immediate: a fresh session on the reinstated badge
    // works until retirement revokes it in the same transaction.
    let reopen_code = mint_invite(
        &owner,
        json!({
            "badge_id": badge.id.0.to_string(),
            "renew_length_ms": ONE_HOUR_MS,
        }),
        600_000,
    )
    .await?;
    let reopened_fp = fingerprint("door-client-two");
    let (_, reopened_credential) = join(&harness.client(reopened_fp.clone()), &reopen_code).await?;
    let reopened = harness
        .client(reopened_fp)
        .with_session(Secret::new(reopened_credential));
    reopened.check(Service::Commons).await?;

    op_ok(
        &owner,
        "badge-retire",
        json!({ "badge_id": badge.id.0.to_string() }),
    )
    .await?;
    let retired_error = reopened
        .check(Service::Commons)
        .await
        .expect_err("retired badge must fail the next check");
    assert_refused(&retired_error, &["session_not_live", "badge_not_valid"]);

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #4 — one-time invite redemption and lazy expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invites_are_one_time_and_expire_lazily() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    let replay_code = mint_invite(
        &owner,
        json!({
            "kind": "member",
            "handle": "replay",
            "name": "Replay",
            "note": "one-time invite",
            "audience": "in_house",
        }),
        600_000,
    )
    .await?;
    let replay_client = harness.client(fingerprint("replay-client"));
    join(&replay_client, &replay_code).await?;

    let replay_error = join(&replay_client, &replay_code)
        .await
        .expect_err("a redeemed invite must not redeem twice");
    assert_refused_anyhow(
        &replay_error,
        &[
            "invalid_invite_transition",
            "invite_not_minted",
            "invite_expired",
        ],
    );

    let expired_code = mint_invite(
        &owner,
        json!({
            "kind": "member",
            "handle": "expired",
            "name": "Expired",
            "note": "expired invite",
            "audience": "in_house",
        }),
        1_000,
    )
    .await?;

    // Advance the shared server clock past the invite TTL. No `sweep` call:
    // redemption must reject it lazily.
    harness.advance(2_000);
    let expired_error = join(&harness.client(fingerprint("late-client")), &expired_code)
        .await
        .expect_err("an expired invite must be refused before any sweep");
    assert_refused_anyhow(&expired_error, &["invite_expired"]);

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #5 — owner passkey device flow, lock-out protection, chief rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_passkey_device_flow_and_privileged_rules() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    // Owner CLI device-code flow: start on the CLI, approve on the owner
    // device with the bootstrap owner session, poll on the CLI.
    let cli_fp = fingerprint("owner-cli");
    let cli = harness.client(cli_fp.clone());
    let started = op_ok(&cli, "device-start", json!({})).await?;
    let user_code = string_at(&started, "user_code")?;
    let device_id = string_at(&started, "device_id")?;

    let challenge_resp = op_ok(&owner, "passkey-challenge", json!({})).await?;
    let challenge = string_at(&challenge_resp, "challenge")?;
    let signature = harness.owner_key.sign(challenge.as_bytes());
    op_ok(
        &owner,
        "device-approve",
        json!({
            "user_code": user_code,
            "passkey_assertion": {
                "credential_id": "e2e-owner-cred",
                "challenge": challenge,
                "signature": hex::encode(signature.as_ref()),
            }
        }),
    )
    .await?;

    let polled = op_ok(
        &cli,
        "device-poll",
        json!({ "device_id": device_id, "renew_length_ms": ONE_HOUR_MS }),
    )
    .await?;
    let polled_session = parse_session(&polled)?;
    assert_eq!(polled_session.via, SessionVia::Passkey);
    assert_eq!(polled_session.badge, harness.owner_id);
    let polled_credential = Secret::new(string_at(&polled, "credential")?);

    // On the owner's device the passkey session works.
    let on_device = harness
        .client(cli_fp.clone())
        .with_session(polled_credential.clone())
        .with_tailnet_login(OWNER_LOGIN);
    on_device.check(Service::Commons).await?;

    // Off the owner's device the same web session is refused.
    let off_device = harness
        .client(cli_fp)
        .with_session(polled_credential.clone());
    let off_device_error = off_device
        .check(Service::Commons)
        .await
        .expect_err("owner web sessions must require the owner device");
    assert_refused(
        &off_device_error,
        &["OwnerOnlyFromOwnerDevice", "owner_device_required"],
    );

    // Owner can never be locked out by suspension or retirement.
    let suspend_error = owner
        .op(
            "badge-suspend",
            json!({ "badge_id": harness.owner_id.0.to_string() }),
            None,
        )
        .await
        .expect_err("the owner badge may never be suspended");
    assert_refused(&suspend_error, &["OwnerNeverLockedOut"]);

    let retire_error = owner
        .op(
            "badge-retire",
            json!({ "badge_id": harness.owner_id.0.to_string() }),
            None,
        )
        .await
        .expect_err("the owner badge may never be retired");
    assert_refused(&retire_error, &["OwnerNeverLockedOut"]);

    // No invite may offer the owner or chief kinds (Finding #1).
    for kind in ["owner", "chief"] {
        let error = owner
            .op(
                "invite-mint",
                json!({
                    "kind": kind,
                    "handle": "privx",
                    "name": "Privileged",
                    "ttl_ms": 600_000,
                }),
                None,
            )
            .await
            .expect_err("invites for owner/chief must be refused");
        assert_refused(&error, &["invite_forbidden_for_privileged_kind"]);
    }

    // Chief sessions open via their launcher; a chief cannot suspend a chief.
    let chief = issue_badge(
        &owner,
        json!({
            "kind": "chief",
            "handle": "chiefx",
            "name": "Chief X",
            "note": "e2e chief",
            "audience": "in_house",
            "bearer": "agent",
        }),
    )
    .await?;
    let chief_launcher_secret = register_launcher(&owner, "chief-launcher", &["chief"]).await?;
    let chief_fp = fingerprint("chief-client");
    let chief_launcher = harness
        .client(fingerprint("chief-launcher"))
        .with_launcher(chief_launcher_secret);
    let chief_credential = launcher_session(&chief_launcher, chief.id, &chief_fp, false).await?;
    let chief_client = harness
        .client(chief_fp)
        .with_session(Secret::new(chief_credential));

    let other_chief = issue_badge(
        &owner,
        json!({
            "kind": "chief",
            "handle": "chiefy",
            "name": "Chief Y",
            "note": "e2e second chief",
            "audience": "in_house",
            "bearer": "agent",
        }),
    )
    .await?;
    let chief_suspend = chief_client
        .op(
            "badge-suspend",
            json!({ "badge_id": other_chief.id.0.to_string() }),
            None,
        )
        .await
        .expect_err("a chief may not suspend another chief");
    assert_refused(&chief_suspend, &["forbidden_actor"]);

    // `link` is forbidden for both privileged kinds.
    for client in [&owner, &chief_client] {
        let error = client
            .op("link", json!({ "service": "commons" }), None)
            .await
            .expect_err("link sign-in is forbidden for owner and chief");
        assert_refused(
            &error,
            &["link_forbidden", "link_forbidden_for_privileged_kind"],
        );
    }

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #6 — the guest audience wall (`GuestNeverInHouse`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_audience_wall_holds_in_both_directions() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();
    let until = harness.now() + 30 * ONE_DAY_MS;

    let visitor = issue_badge(
        &owner,
        json!({
            "kind": "visitor",
            "handle": "guestx",
            "name": "Guest X",
            "note": "e2e visitor",
            "audience": "guest",
            "bearer": "agent",
            "term": { "kind": "until", "until": until },
            "limits": { "crew_limit": 0, "max_sessions": 1, "max_web_sessions": 1 },
            "doors": [{
                "service": "commons",
                "scope": { "kind": "channel", "slug": "guest-lobby" },
                "right": "read"
            }],
        }),
    )
    .await?;
    assert_eq!(visitor.kind, Kind::Visitor);

    let in_house = issue_badge(
        &owner,
        json!({
            "kind": "member",
            "handle": "housemember",
            "name": "House Member",
            "note": "e2e in-house member",
            "audience": "in_house",
            "bearer": "person",
            "limits": { "crew_limit": 0, "max_sessions": 1, "max_web_sessions": 1 },
            "doors": [{
                "service": "commons",
                "scope": { "kind": "channel", "slug": "inhouse-general" },
                "right": "read"
            }],
        }),
    )
    .await?;

    // Guest badge, in-house scope.
    let error = owner
        .op(
            "door-grant",
            json!({
                "badge_id": visitor.id.0.to_string(),
                "service": "commons",
                "scope": { "kind": "channel", "slug": "inhouse-general" },
                "right": "read",
            }),
            None,
        )
        .await
        .expect_err("guest badges must never enter the house");
    assert_refused(&error, &["GuestNeverInHouse"]);

    // In-house badge, guest scope.
    let error = owner
        .op(
            "door-grant",
            json!({
                "badge_id": in_house.id.0.to_string(),
                "service": "commons",
                "scope": { "kind": "channel", "slug": "guest-lobby" },
                "right": "read",
            }),
            None,
        )
        .await
        .expect_err("in-house badges must never hold guest doors");
    assert_refused(&error, &["GuestNeverInHouse"]);

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #7 — event stream catch-up with strictly monotonic `seq`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_sequences_are_monotonic_with_exact_kinds() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    let badge = issue_badge(&owner, member_badge_payload("streamx", "Stream X")).await?;
    for operation in ["badge-suspend", "badge-reinstate", "badge-retire"] {
        op_ok(
            &owner,
            operation,
            json!({ "badge_id": badge.id.0.to_string() }),
        )
        .await?;
    }

    let events: Vec<StreamEvent> = owner.stream(0, 100).await?;
    assert!(!events.is_empty(), "stream must contain catch-up events");

    // T14 cross-check: stream payloads never carry raw credentials.
    let rendered = serde_json::to_string(&events)?;
    assert_no_secret(&rendered, FAKE_SECRET, "stream events");
    assert_no_secret(&rendered, &owner_credential_text(&harness), "stream events");

    let mut previous_seq: Option<i64> = None;
    for event in &events {
        if let Some(previous) = previous_seq {
            assert!(
                event.seq > previous,
                "stream seq must strictly increase: {previous} then {}",
                event.seq
            );
        }
        previous_seq = Some(event.seq);
    }

    let kinds: Vec<&str> = events
        .iter()
        .filter(|event| event.badge == badge.id)
        .map(|event| event.kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        vec![
            "badge.issued",
            "badge.suspended",
            "badge.reinstated",
            "badge.retired"
        ],
        "target badge stream kinds out of order: {kinds:?}"
    );

    harness.shutdown().await;
    Ok(())
}

fn owner_credential_text(harness: &Harness) -> String {
    harness.owner_credential.expose().to_string()
}

/// ADR-0054 E2E #8 (T14) — credentials never appear in errors, audit, or stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_never_appear_in_errors_audit_or_stream() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    let invite_code = mint_invite(
        &owner,
        json!({
            "kind": "member",
            "handle": "mexiared",
            "name": "Mexia Red",
            "note": "redaction case",
            "audience": "in_house",
        }),
        600_000,
    )
    .await?;
    let member_fp = fingerprint("redact-client");
    let (_, real_credential) = join(&harness.client(member_fp.clone()), &invite_code).await?;

    // A) Client-side error for a fake credential must not echo it.
    let fake_client = harness
        .client(member_fp.clone())
        .with_session(Secret::new(FAKE_SECRET));
    let fake_error = fake_client
        .check(Service::Commons)
        .await
        .expect_err("fake credential must be refused");
    let rendered_error = format!("{fake_error} {fake_error:?}");
    assert_no_secret(&rendered_error, FAKE_SECRET, "HTTP error");
    assert_no_secret(&rendered_error, &real_credential, "HTTP error");
    assert_no_secret(&rendered_error, &invite_code, "HTTP error");

    // B) Raw HTTP carrying the fake credential in payload and headers:
    // the response body must not echo it back.
    let (status, raw) = raw_http(
        harness.addr,
        &raw_post(
            "/api/badge/v1/ops/join",
            &harness.addr.to_string(),
            &[
                ("Authorization", &format!("Bearer {FAKE_SECRET}")),
                ("X-Session-Credential", FAKE_SECRET),
            ],
            &json!({ "code": FAKE_SECRET }).to_string(),
        ),
    )
    .await?;
    assert!(
        status >= 400,
        "bad join must be an HTTP error, got {status}: {raw}"
    );
    assert_no_secret(&raw, FAKE_SECRET, "raw HTTP error response");
    assert_no_secret(&raw, &real_credential, "raw HTTP error response");
    assert_no_secret(&raw, &invite_code, "raw HTTP error response");

    // C) Audit and stream read-backs must stay free of every raw secret.
    let audit_value = op_ok(&owner, "audit", json!({ "after_seq": 0, "limit": 100 })).await?;
    let audit_events: Vec<AuditEvent> =
        serde_json::from_value(field(&audit_value, "events")?.clone())?;
    let audit_rendered = serde_json::to_string(&audit_events)?;
    assert_no_secret(&audit_rendered, FAKE_SECRET, "audit events");
    assert_no_secret(&audit_rendered, &real_credential, "audit events");
    assert_no_secret(&audit_rendered, &invite_code, "audit events");

    let stream_events = owner.stream(0, 100).await?;
    let stream_rendered = serde_json::to_string(&stream_events)?;
    assert_no_secret(&stream_rendered, FAKE_SECRET, "stream events");
    assert_no_secret(&stream_rendered, &real_credential, "stream events");
    assert_no_secret(&stream_rendered, &invite_code, "stream events");

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #9 (T10) — cross-site Origin is refused at the transport edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_site_origin_is_refused() -> Result<()> {
    let harness = start_harness().await?;

    let request = raw_post(
        "/api/badge/v1/ops/whoami",
        &harness.addr.to_string(),
        &[
            ("Origin", "https://evil.example"),
            (
                "Authorization",
                &format!("Bearer {}", harness.owner_credential.expose()),
            ),
        ],
        "{}",
    );
    let (status, raw) = raw_http(harness.addr, &request).await?;
    assert_eq!(status, 403, "evil Origin must be refused with 403: {raw}");
    assert_no_secret(&raw, harness.owner_credential.expose(), "403 response");

    // A spoofed Host header must not smuggle the request through either.
    let spoofed = raw_post(
        "/api/badge/v1/ops/whoami",
        "evil.example",
        &[
            ("Origin", "https://evil.example"),
            (
                "Authorization",
                &format!("Bearer {}", harness.owner_credential.expose()),
            ),
        ],
        "{}",
    );
    let (status, raw) = raw_http(harness.addr, &spoofed).await?;
    assert!(
        (400..500).contains(&status),
        "evil Origin + Host must be refused at the transport edge, got {status}: {raw}"
    );
    assert_no_secret(&raw, harness.owner_credential.expose(), "403 response");

    harness.shutdown().await;
    Ok(())
}

/// ADR-0054 E2E #10 — loopback `check` latency percentiles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_check_latency_percentiles() -> Result<()> {
    let harness = start_harness().await?;
    let owner = harness.owner_client();

    let invite_code = mint_invite(
        &owner,
        json!({
            "kind": "member",
            "handle": "speedy",
            "name": "Speedy",
            "note": "latency case",
            "audience": "in_house",
            "doors": [{
                "service": "commons",
                "scope": { "kind": "channel", "slug": "general" },
                "right": "read"
            }],
        }),
        600_000,
    )
    .await?;
    let (_, credential) = join(&harness.client(fingerprint("speedy-client")), &invite_code).await?;
    let client = harness
        .client(fingerprint("speedy-client"))
        .with_session(Secret::new(credential));

    let mut samples: Vec<u128> = Vec::with_capacity(200);
    for _ in 0..200 {
        let started = Instant::now();
        client.check(Service::Commons).await?;
        samples.push(started.elapsed().as_micros());
    }
    samples.sort_unstable();

    let p50 = percentile(&samples, 50);
    let p95 = percentile(&samples, 95);
    let p99 = percentile(&samples, 99);
    eprintln!("loopback check latency: p50={p50}us p95={p95}us p99={p99}us");
    assert!(
        p99 < 50_000,
        "loopback p99 {p99}us exceeded the 50ms CI bound"
    );

    harness.shutdown().await;
    Ok(())
}
