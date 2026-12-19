//! Dashboard data assembly and rendering helpers shared by the web routes.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::Value;

use super::http::{error_response, html_response, login_html_response};
use super::session_cookie_value;
use super::AppState;
use crate::error::BadgeError;
use crate::store::BadgeStore;
use crate::types::Badge;
use crate::web::{self, DashboardData};

pub(super) fn badge_from_whoami(value: &Value) -> Option<Badge> {
    value
        .get("badge")
        .and_then(|badge| serde_json::from_value::<Badge>(badge.clone()).ok())
}

pub(super) fn find_owner(store: &BadgeStore) -> Result<Option<Badge>, BadgeError> {
    Ok(store
        .list_badges(None, None)?
        .into_iter()
        .find(|badge| badge.kind == crate::types::Kind::Owner))
}

pub(super) fn dashboard_data(
    store: &BadgeStore,
    badge: &Badge,
    now: i64,
) -> Result<DashboardData, BadgeError> {
    Ok(DashboardData {
        viewer_handle: badge.handle.clone(),
        badges: store.list_badges(None, None)?,
        sessions: store.list_sessions(None, false, now)?,
        alerts: store.list_alerts(0, 200)?,
        audit: store.list_audit(0, 200)?,
    })
}

pub(super) fn dashboard_response(store: &BadgeStore, badge: &Badge, now: i64) -> Response {
    match dashboard_data(store, badge, now) {
        Ok(data) => html_response(StatusCode::OK, web::render_dashboard_html(&data)),
        Err(error) => error_response(error, &[], true),
    }
}

pub(super) fn login_success(
    state: &AppState,
    badge: &Badge,
    credential: &str,
    ttl_secs: i64,
    https: bool,
    now: i64,
) -> Response {
    let mut response = dashboard_response(&state.store, badge, now);
    let cookie = session_cookie_value(credential, ttl_secs, https);
    match HeaderValue::from_str(&cookie) {
        Ok(value) => {
            response.headers_mut().insert(header::SET_COOKIE, value);
            response
        }
        Err(_) => login_html_response(
            Some("could not issue session cookie"),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}
