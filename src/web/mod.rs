//! Owner dashboard HTML rendering (login page + dashboard sections).
//!
//! Every dynamic value is HTML-escaped before interpolation; the rendered
//! pages carry a restrictive Content-Security-Policy and never emit scripts.

mod dashboard;
mod login;

use serde::{Deserialize, Serialize};

use crate::types::{AlertRecord, AuditEvent, Badge, SessionRecord};

pub use dashboard::render_dashboard_html;
pub use login::{render_login_html, render_login_html_authorize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardData {
    pub viewer_handle: String,
    pub badges: Vec<Badge>,
    pub sessions: Vec<SessionRecord>,
    pub alerts: Vec<AlertRecord>,
    pub audit: Vec<AuditEvent>,
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
#[path = "../web_tests.rs"]
mod tests;
