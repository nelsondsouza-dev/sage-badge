use super::{escape_html, render_dashboard_html, render_login_html, DashboardData};
use crate::types::{
    AlertKind, AlertRecord, Audience, AuditEvent, Badge, BadgeId, BadgeLife, Bearer, Fingerprint,
    Kind, Limits, RuntimeInfo, SessionId, SessionLife, SessionRecord, SessionVia, Term,
};
use uuid::Uuid;

fn badge_fixture() -> Badge {
    Badge {
        schema_version: 2,
        id: BadgeId(Uuid::from_u128(1)),
        handle: "hopper".to_string(),
        name: "Grace Hopper".to_string(),
        note: "compiler pioneer".to_string(),
        kind: Kind::Worker,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
        project: Some("sage-badge".to_string()),
        manager: Some(BadgeId(Uuid::nil())),
        runtime: RuntimeInfo {
            harness: "opencode".to_string(),
            model: None,
        },
        term: Term::Until {
            until: 1_800_000_000_000,
        },
        limits: Limits {
            crew_limit: 0,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        created_by: BadgeId(Uuid::nil()),
        requested_by: None,
        created_at: 1_700_000_000_000,
        life: BadgeLife::Active,
    }
}

fn fingerprint_fixture(
    harness: &str,
    host: &str,
    cwd: &str,
    pid: u32,
    session: Option<&str>,
) -> Fingerprint {
    Fingerprint {
        harness: harness.to_string(),
        harness_session: session.map(ToString::to_string),
        host: host.to_string(),
        cwd: cwd.to_string(),
        pid,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn dashboard_fixture() -> DashboardData {
    let badge_id = BadgeId(Uuid::from_u128(1));
    let session_id = SessionId(Uuid::from_u128(2));
    DashboardData {
        viewer_handle: "nelson".to_string(),
        badges: vec![badge_fixture()],
        sessions: vec![SessionRecord {
            id: session_id,
            badge: badge_id,
            binding: "opencode:session:sess-1".to_string(),
            fingerprint: fingerprint_fixture(
                "opencode",
                "session-host",
                "/work/session",
                4242,
                Some("sess-1"),
            ),
            via: SessionVia::Passkey,
            opened_at: 1_700_000_000_000,
            until: 1_800_000_000_000,
            max_until: 1_812_000_000_000,
            launched_by: None,
            life: SessionLife::Live,
        }],
        alerts: vec![
            AlertRecord {
                seq: 42,
                badge: badge_id,
                kind: AlertKind::SecondSession,
                first_fingerprint: fingerprint_fixture(
                    "claude-code",
                    "first-host",
                    "/work/first",
                    1111,
                    Some("first-session"),
                ),
                second_fingerprint: fingerprint_fixture(
                    "codex",
                    "second-host",
                    "/work/second",
                    2222,
                    Some("second-session"),
                ),
                at: 1_800_000_100_000,
            },
            AlertRecord {
                seq: 43,
                badge: badge_id,
                kind: AlertKind::BindingMismatch,
                first_fingerprint: fingerprint_fixture(
                    "opencode",
                    "first-host",
                    "/work/first",
                    1111,
                    None,
                ),
                second_fingerprint: fingerprint_fixture(
                    "gemini",
                    "mismatch-host",
                    "/work/mismatch",
                    3333,
                    None,
                ),
                at: 1_800_000_200_000,
            },
        ],
        audit: vec![AuditEvent {
            seq: 7,
            at: 1_800_000_300_000,
            actor_badge: Some(badge_id),
            session_id: Some(session_id),
            operation: "badge-suspend".to_string(),
            target: "badge:hopper".to_string(),
            outcome: "ok".to_string(),
            command_id: None,
        }],
    }
}

#[test]
fn escape_html_escapes_all_special_characters() {
    assert_eq!(
        escape_html("<a href=\"x\">'&'</a>"),
        "&lt;a href=&quot;x&quot;&gt;&#x27;&amp;&#x27;&lt;/a&gt;"
    );
    assert_eq!(escape_html("plain-text_1"), "plain-text_1");
    assert_eq!(escape_html(""), "");
}

#[test]
fn login_page_escapes_message_and_has_login_form() {
    let html = render_login_html(Some("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert(1)"));
    assert!(!html.contains("<script"));
    assert!(html.contains(r#"<form method="post" action="/web/login">"#));
    assert!(html.contains(r#"name="action" value="login""#));
    assert!(html.contains(r#"name="credential""#));
    assert!(html.contains("Owner login"));
    assert!(html.contains("Badge Office"));

    let payload = "\" onclick=\"evil()\"";
    let html = render_login_html(Some(payload));
    assert!(html.contains("&quot; onclick=&quot;evil()&quot;"));
    assert!(!html.contains(payload));
    assert!(!html.contains("onclick=\"evil()\""));
    assert!(!html.contains("<script"));
}

#[test]
fn login_page_without_message_is_clean() {
    let html = render_login_html(None);
    assert!(html.contains("<!doctype html>"));
    assert!(html.contains(r#"<form method="post" action="/web/login">"#));
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("onclick="));
    assert!(!lower.contains("style="));
    assert!(!lower.contains("javascript:"));
}

#[test]
fn dashboard_escapes_every_dynamic_field() {
    let mut data = dashboard_fixture();
    data.viewer_handle = "\" onclick=\"evil()\"".to_string();
    data.badges[0].handle = "<script>alert(1)</script>".to_string();
    data.badges[0].name = "\" onclick=\"evil()\"".to_string();
    data.badges[0].note = "<script>alert(2)</script>".to_string();
    data.badges[0].project = Some("<script>alert(3)</script>".to_string());
    data.sessions[0].binding = "<script>alert(4)</script>".to_string();
    data.sessions[0].fingerprint.harness = "<script>alert(5)</script>".to_string();
    data.sessions[0].fingerprint.host = "\" onclick=\"evil()\"".to_string();
    data.sessions[0].fingerprint.cwd = "<script>alert(6)</script>".to_string();
    data.badges[0].runtime.harness = "<script>alert(13)</script>".to_string();
    data.sessions[0].launched_by = Some("<script>alert(7)</script>".to_string());
    data.alerts[0].first_fingerprint.harness = "<script>alert(8)</script>".to_string();
    data.alerts[0].first_fingerprint.host = "<script>alert(9)</script>".to_string();
    data.alerts[0].first_fingerprint.cwd = "<script>alert(10)</script>".to_string();
    data.alerts[0].second_fingerprint.harness = "\" onclick=\"evil()\"".to_string();
    data.audit[0].operation = "<script>alert(11)</script>".to_string();
    data.audit[0].target = "\" onclick=\"evil()\"".to_string();
    data.audit[0].outcome = "<script>alert(12)</script>".to_string();

    let html = render_dashboard_html(&data);

    // Escaped payloads are present, raw payloads never are.
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&lt;script&gt;alert(2)&lt;/script&gt;"));
    assert!(html.contains("&quot; onclick=&quot;evil()&quot;"));
    assert!(!html.contains("<script>alert(1)"));
    assert!(!html.contains("<script>alert(2)"));
    assert!(!html.contains("\" onclick=\"evil()\""));
    assert!(!html.contains("onclick=\"evil()\""));
    assert!(html.contains("&lt;script&gt;alert(7)&lt;/script&gt;"));
    assert!(html.contains("&lt;script&gt;alert(13)&lt;/script&gt;"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<script>alert(7)"));
}

#[test]
fn dashboard_has_no_script_onclick_style_or_javascript_urls() {
    let html = render_dashboard_html(&dashboard_fixture());
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("onclick="));
    assert!(!lower.contains("style="));
    assert!(!lower.contains("javascript:"));
    assert!(!lower.contains("onerror="));
    assert!(!lower.contains("onload="));
}

#[test]
fn dashboard_renders_all_sections_accurately() {
    let data = dashboard_fixture();
    let html = render_dashboard_html(&data);

    // Header / viewer
    assert!(html.contains("Badge Office"));
    assert!(html.contains("Signed in as nelson"));

    // Section headings
    assert!(html.contains(">Badges</h2>") || html.contains("Badges"));
    assert!(html.contains("Live Sessions"));
    assert!(html.contains("Alerts"));
    assert!(html.contains("Recent Audit Events"));
    assert!(html.contains(">Actions</h2>") || html.contains("Actions"));

    // Badges row: handle, kind, audience, project, life, term, name, note
    assert!(html.contains("hopper"));
    assert!(html.contains("Grace Hopper"));
    assert!(html.contains("compiler pioneer"));
    assert!(html.contains("worker"));
    assert!(html.contains("in_house"));
    assert!(html.contains("sage-badge"));
    assert!(html.contains("active"));
    assert!(html.contains("until 1800000000000"));
    assert!(html.contains(&BadgeId(Uuid::from_u128(1)).0.to_string()));

    // Suspend / reinstate action forms
    assert!(html.contains(r#"<form method="post" action="/web/action">"#));
    assert!(html.contains(r#"value="suspend""#));
    assert!(html.contains(r#"value="badge-suspend""#));
    assert!(html.contains(r#"value="reinstate""#));
    assert!(html.contains(r#"value="badge-reinstate""#));
    assert!(html.contains("Suspend"));
    assert!(html.contains("Reinstate"));

    // Live Sessions row: id, badge, via, binding, until, life, fingerprint
    assert!(html.contains(&SessionId(Uuid::from_u128(2)).0.to_string()));
    assert!(html.contains("passkey"));
    assert!(html.contains("opencode:session:sess-1"));
    assert!(html.contains("1800000000000"));
    assert!(html.contains("live"));
    assert!(html.contains("session-host"));
    assert!(html.contains("/work/session"));

    // Alerts rows: seq, kind variants, fingerprints, timestamp, badge
    assert!(html.contains("second_session"));
    assert!(html.contains("binding_mismatch"));
    assert!(html.contains(">42</td>"));
    assert!(html.contains("claude-code"));
    assert!(html.contains("first-host"));
    assert!(html.contains("/work/first"));
    assert!(html.contains("codex"));
    assert!(html.contains("second-host"));
    assert!(html.contains("/work/second"));
    assert!(html.contains("gemini"));
    assert!(html.contains("mismatch-host"));
    assert!(html.contains("1800000100000"));

    // Audit row: seq, at, actor, operation, target, outcome
    assert!(html.contains(">7</td>"));
    assert!(html.contains("1800000300000"));
    assert!(html.contains("badge-suspend"));
    assert!(html.contains("badge:hopper"));
    assert!(html.contains(">ok</td>"));

    // Actions forms
    assert!(html.contains(r#"name="user_code""#));
    assert!(html.contains(r#"value="device-approve""#));
    assert!(html.contains("Approve"));
    assert!(html.contains(r#"name="kind""#));
    assert!(html.contains(r#"name="handle""#));
    assert!(html.contains(r#"name="project""#));
    assert!(html.contains(r#"value="invite-mint""#));
    assert!(html.contains("Mint invite"));
}

#[test]
fn dashboard_renders_empty_states() {
    let data = DashboardData {
        viewer_handle: "nelson".to_string(),
        badges: Vec::new(),
        sessions: Vec::new(),
        alerts: Vec::new(),
        audit: Vec::new(),
    };
    let html = render_dashboard_html(&data);
    assert!(html.contains("Badges"));
    assert!(html.contains("Live Sessions"));
    assert!(html.contains("Alerts"));
    assert!(html.contains("Recent Audit Events"));
    assert!(html.contains("Actions"));
    assert!(html.contains("No badges found."));
    assert!(html.contains("No live sessions found."));
    assert!(html.contains("No alerts found."));
    assert!(html.contains("No audit events found."));
    assert!(!html.contains("<script"));
}
