use crate::types::{Badge, Door, Scope, Service};

const STARTER_COMMANDS: [&str; 3] = ["badge whoami", "badge session-renew", "badge session-end"];

fn service_label(service: Service) -> &'static str {
    match service {
        Service::Commons => "commons",
        Service::Docket => "docket",
        Service::Bob => "bob",
        Service::Alfred => "alfred",
    }
}

fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::All => "all".to_string(),
        Scope::Channel(channel) => format!("channel:{channel}"),
        Scope::Project(project) => format!("project:{project}"),
    }
}

/// Formats the welcome message shown after a successful join: the badge's
/// handle, name, note, and project, its doors, and the first three starter
/// commands.
pub fn format_welcome(badge: &Badge, doors: &[Door]) -> String {
    let mut out = String::new();
    out.push_str("Welcome!\n");
    out.push_str(&format!("Handle: @{}\n", badge.handle));
    out.push_str(&format!("Name: {}\n", badge.name));
    out.push_str(&format!("Note: {}\n", badge.note));
    match &badge.project {
        Some(project) => out.push_str(&format!("Project: {project}\n")),
        None => out.push_str("Project: none\n"),
    }
    out.push_str("Doors:\n");
    if doors.is_empty() {
        out.push_str("- (no doors)\n");
    } else {
        for door in doors {
            out.push_str(&format!(
                "- {} {} on {}",
                service_label(door.service),
                door.right,
                scope_label(&door.scope)
            ));
            if let Some(max_live) = door.max_live {
                out.push_str(&format!(" (max_live: {max_live})"));
            }
            out.push('\n');
        }
    }
    out.push_str("Starter commands:\n");
    for command in STARTER_COMMANDS {
        out.push_str(&format!("  {command}\n"));
    }
    if out.ends_with('\n') {
        let _ = out.pop();
    }
    out
}
