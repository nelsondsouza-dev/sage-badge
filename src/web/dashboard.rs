//! Dashboard tables, sections, and full-page composition.

use super::{escape_html, DashboardData};
use crate::types::{
    AlertKind, AlertRecord, Audience, AuditEvent, Badge, BadgeId, BadgeLife, Fingerprint, Kind,
    SessionLife, SessionRecord, SessionVia, Term,
};

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Owner => "owner",
        Kind::Chief => "chief",
        Kind::Manager => "manager",
        Kind::Member => "member",
        Kind::Session => "session",
        Kind::Worker => "worker",
        Kind::Reviewer => "reviewer",
        Kind::Visitor => "visitor",
    }
}

fn audience_label(audience: Audience) -> &'static str {
    match audience {
        Audience::InHouse => "in_house",
        Audience::Guest => "guest",
    }
}

fn badge_life_label(life: BadgeLife) -> &'static str {
    match life {
        BadgeLife::None => "none",
        BadgeLife::Active => "active",
        BadgeLife::Suspended => "suspended",
        BadgeLife::Retired => "retired",
    }
}

fn session_life_label(life: SessionLife) -> &'static str {
    match life {
        SessionLife::None => "none",
        SessionLife::Live => "live",
        SessionLife::Ended => "ended",
        SessionLife::Revoked => "revoked",
        SessionLife::Lapsed => "lapsed",
    }
}

fn session_via_label(via: SessionVia) -> &'static str {
    match via {
        SessionVia::Passkey => "passkey",
        SessionVia::Link => "link",
        SessionVia::Invite => "invite",
        SessionVia::Launcher => "launcher",
    }
}

fn alert_kind_label(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::SecondSession => "second_session",
        AlertKind::BindingMismatch => "binding_mismatch",
    }
}

fn term_label(term: &Term) -> String {
    match term {
        Term::Standing => "standing".to_string(),
        Term::Until { until } => format!("until {until}"),
    }
}

fn handle_for_id(data: &DashboardData, id: BadgeId) -> Option<&str> {
    data.badges
        .iter()
        .find(|badge| badge.id == id)
        .map(|badge| badge.handle.as_str())
}

fn badge_label(data: &DashboardData, id: BadgeId) -> String {
    let id_text = escape_html(&id.0.to_string());
    match handle_for_id(data, id) {
        Some(handle) => format!("{} ({})", escape_html(handle), id_text),
        None => id_text,
    }
}

fn fingerprint_label(fingerprint: &Fingerprint) -> String {
    let harness_session = match fingerprint.harness_session.as_deref() {
        Some(session) => escape_html(session),
        None => "-".to_string(),
    };
    format!(
        "{} @ {} : {} (pid {}, started {}, session {})",
        escape_html(&fingerprint.harness),
        escape_html(&fingerprint.host),
        escape_html(&fingerprint.cwd),
        fingerprint.pid,
        escape_html(&fingerprint.process_start),
        harness_session,
    )
}

fn badge_row(badge: &Badge) -> String {
    let id = escape_html(&badge.id.0.to_string());
    let handle = escape_html(&badge.handle);
    let project = match badge.project.as_deref() {
        Some(project) => escape_html(project),
        None => "—".to_string(),
    };
    let runtime_model = match badge.runtime.model.as_deref() {
        Some(model) => format!(" ({})", escape_html(model)),
        None => String::new(),
    };
    let runtime = format!("<br>{}{runtime_model}", escape_html(&badge.runtime.harness));
    format!(
        r#"<tr><td>{} ({})</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td><td><form method="post" action="/web/action"><input type="hidden" name="action" value="suspend"><input type="hidden" name="operation" value="badge-suspend"><input type="hidden" name="badge_id" value="{id}"><input type="hidden" name="handle" value="{handle}"><button type="submit">Suspend</button></form><form method="post" action="/web/action"><input type="hidden" name="action" value="reinstate"><input type="hidden" name="operation" value="badge-reinstate"><input type="hidden" name="badge_id" value="{id}"><input type="hidden" name="handle" value="{handle}"><button type="submit">Reinstate</button></form></td></tr>"#,
        handle,
        id,
        escape_html(kind_label(badge.kind)),
        escape_html(audience_label(badge.audience)),
        project,
        escape_html(badge_life_label(badge.life)),
        escape_html(&term_label(&badge.term)),
        escape_html(&badge.name),
        escape_html(&badge.note),
        runtime,
    )
}

fn badges_section(data: &DashboardData) -> String {
    let mut rows = String::new();
    if data.badges.is_empty() {
        rows.push_str(r#"<tr><td colspan="9">No badges found.</td></tr>"#);
    } else {
        for badge in &data.badges {
            rows.push_str(&badge_row(badge));
        }
    }
    format!(
        r#"<section id="badges" aria-labelledby="badges-heading"><h2 id="badges-heading">Badges</h2><table><thead><tr><th scope="col">Handle</th><th scope="col">Kind</th><th scope="col">Audience</th><th scope="col">Project</th><th scope="col">Life</th><th scope="col">Term</th><th scope="col">Name</th><th scope="col">Note</th><th scope="col">Actions</th></tr></thead><tbody>{rows}</tbody></table></section>"#
    )
}

fn session_row(data: &DashboardData, session: &SessionRecord) -> String {
    let session_id = escape_html(&session.id.0.to_string());
    let launched_by = match session.launched_by.as_deref() {
        Some(launched_by) => format!("<br>{}", escape_html(launched_by)),
        None => String::new(),
    };
    format!(
        r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}<br>{}{}</td><td>{}</td><td>{}</td></tr>"#,
        session_id,
        badge_label(data, session.badge),
        escape_html(session_via_label(session.via)),
        escape_html(&session.binding),
        fingerprint_label(&session.fingerprint),
        launched_by,
        session.until,
        escape_html(session_life_label(session.life)),
    )
}

fn sessions_section(data: &DashboardData) -> String {
    let mut rows = String::new();
    if data.sessions.is_empty() {
        rows.push_str(r#"<tr><td colspan="6">No live sessions found.</td></tr>"#);
    } else {
        for session in &data.sessions {
            rows.push_str(&session_row(data, session));
        }
    }
    format!(
        r#"<section id="sessions" aria-labelledby="sessions-heading"><h2 id="sessions-heading">Live Sessions</h2><table><thead><tr><th scope="col">Session ID</th><th scope="col">Badge</th><th scope="col">Via</th><th scope="col">Binding</th><th scope="col">Until</th><th scope="col">Life</th></tr></thead><tbody>{rows}</tbody></table></section>"#
    )
}

fn alert_row(data: &DashboardData, alert: &AlertRecord) -> String {
    format!(
        r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
        alert.seq,
        badge_label(data, alert.badge),
        escape_html(alert_kind_label(alert.kind)),
        fingerprint_label(&alert.first_fingerprint),
        fingerprint_label(&alert.second_fingerprint),
        alert.at,
    )
}

fn alerts_section(data: &DashboardData) -> String {
    let mut rows = String::new();
    if data.alerts.is_empty() {
        rows.push_str(r#"<tr><td colspan="6">No alerts found.</td></tr>"#);
    } else {
        for alert in &data.alerts {
            rows.push_str(&alert_row(data, alert));
        }
    }
    format!(
        r#"<section id="alerts" aria-labelledby="alerts-heading"><h2 id="alerts-heading">Alerts</h2><table><thead><tr><th scope="col">Seq</th><th scope="col">Badge</th><th scope="col">Kind</th><th scope="col">First fingerprint</th><th scope="col">Second fingerprint</th><th scope="col">Timestamp</th></tr></thead><tbody>{rows}</tbody></table></section>"#
    )
}

fn audit_row(data: &DashboardData, event: &AuditEvent) -> String {
    let actor = match event.actor_badge {
        Some(id) => badge_label(data, id),
        None => "—".to_string(),
    };
    format!(
        r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
        event.seq,
        event.at,
        actor,
        escape_html(&event.operation),
        escape_html(&event.target),
        escape_html(&event.outcome),
    )
}

fn audit_section(data: &DashboardData) -> String {
    let mut rows = String::new();
    if data.audit.is_empty() {
        rows.push_str(r#"<tr><td colspan="6">No audit events found.</td></tr>"#);
    } else {
        for event in &data.audit {
            rows.push_str(&audit_row(data, event));
        }
    }
    format!(
        r#"<section id="audit" aria-labelledby="audit-heading"><h2 id="audit-heading">Recent Audit Events</h2><table><thead><tr><th scope="col">Seq</th><th scope="col">At</th><th scope="col">Actor</th><th scope="col">Operation</th><th scope="col">Target</th><th scope="col">Outcome</th></tr></thead><tbody>{rows}</tbody></table></section>"#
    )
}

fn actions_section() -> String {
    r#"<section id="actions" aria-labelledby="actions-heading"><h2 id="actions-heading">Actions</h2><h3>Approve CLI device code</h3><form method="post" action="/web/action"><input type="hidden" name="action" value="approve"><input type="hidden" name="operation" value="device-approve"><div><label for="user_code">CLI device code</label><input type="text" id="user_code" name="user_code" autocomplete="off" required></div><button type="submit">Approve device code</button></form><h3>Mint invite</h3><form method="post" action="/web/action"><input type="hidden" name="action" value="mint"><input type="hidden" name="operation" value="invite-mint"><div><label for="invite-kind">Kind</label><select id="invite-kind" name="kind"><option value="manager">manager</option><option value="member">member</option><option value="session">session</option><option value="worker">worker</option><option value="reviewer">reviewer</option><option value="visitor">visitor</option></select></div><div><label for="invite-handle">Handle</label><input type="text" id="invite-handle" name="handle" autocomplete="off"></div><div><label for="invite-project">Project</label><input type="text" id="invite-project" name="project" autocomplete="off"></div><button type="submit">Mint invite</button></form></section>"#.to_string()
}

pub fn render_dashboard_html(data: &DashboardData) -> String {
    let viewer = escape_html(&data.viewer_handle);
    let mut out = format!(
        r##"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'none'"><title>Badge Office dashboard</title></head>
<body><header><h1>Badge Office</h1><p>Signed in as {viewer}</p><nav><a href="#badges">Badges</a> <a href="#sessions">Live Sessions</a> <a href="#alerts">Alerts</a> <a href="#audit">Recent Audit Events</a> <a href="#actions">Actions</a></nav></header><main>"##
    );
    out.push_str(&badges_section(data));
    out.push_str(&sessions_section(data));
    out.push_str(&alerts_section(data));
    out.push_str(&audit_section(data));
    out.push_str(&actions_section());
    out.push_str("</main></body></html>");
    out
}
