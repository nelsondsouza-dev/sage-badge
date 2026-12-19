//! Owner dashboard web routes and their form handling.

use std::net::IpAddr;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::Value;

use super::auth::{
    assertion_from, build_caller_auth, collect_secret_strings, cookie_session_secret,
    fingerprint_from_headers, is_https_request, peer_from_request, remote_ip_or_refuse,
    session_secret, PeerAddr,
};
use super::authorize::{
    authorize_redirect_response, parse_optional_authorize_from_value, AuthorizeParams,
};
use super::dashboard::{badge_from_whoami, dashboard_response, find_owner, login_success};
use super::http::{
    error_response, login_html_response, parse_form_or_json_body, refusal_response, with_no_store,
};
use super::{session_cookie_value, AppState};
use crate::error::Refusal;
use crate::ops;
use crate::secret::Secret;
use crate::types::{Badge, Kind, Service, SessionRecord, SessionVia};

pub(super) async fn web_page(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return *response,
    };
    let empty = serde_json::json!({});
    let auth = build_caller_auth(&headers, &empty, remote_ip);
    let now = (state.clock)();

    match ops::dispatch(
        ops::DispatchEnv {
            store: state.store.as_ref(),
            passkey: state.passkey.as_ref(),
            setup_gate: state.setup_gate.as_ref(),
        },
        "whoami",
        &auth,
        &empty,
        None,
        now,
    ) {
        Ok(value) => match badge_from_whoami(&value) {
            Some(badge) if badge.kind.is_privileged() => {
                touch_owner_dashboard(&state, &headers, &value, &badge, now)
            }
            _ => login_html_response(Some("owner or chief session required"), StatusCode::OK),
        },
        Err(_) => login_html_response(None, StatusCode::OK),
    }
}

pub(super) fn touch_owner_dashboard(
    state: &AppState,
    headers: &HeaderMap,
    whoami: &Value,
    badge: &Badge,
    now: i64,
) -> Response {
    let mut response = dashboard_response(&state.store, badge, now);
    let Some(session) = whoami
        .get("session")
        .and_then(|val| serde_json::from_value::<SessionRecord>(val.clone()).ok())
    else {
        return response;
    };
    if badge.kind == Kind::Owner && session.via == SessionVia::Passkey {
        if let Ok(updated) = state.store.touch_owner_passkey_session(session.id, now) {
            if let Some(secret) = cookie_session_secret(headers) {
                let ttl_secs = (updated.until - now) / 1000;
                let cookie =
                    session_cookie_value(secret.expose(), ttl_secs, is_https_request(headers));
                let value = HeaderValue::from_str(&cookie)
                    .expect("session cookie derived from header is valid HTTP header value");
                response.headers_mut().insert(header::SET_COOKIE, value);
            }
        }
    }
    response
}

pub(super) async fn web_login(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return *response,
    };
    let fields = match parse_form_or_json_body(&headers, &body) {
        Ok(fields) => fields,
        Err(error) => {
            let secrets = collect_secret_strings(&headers, &Value::Null);
            return error_response(error, &secrets, true);
        }
    };
    let secrets = collect_secret_strings(&headers, &fields);
    let authorize = match parse_optional_authorize_from_value(&fields, &state.auth_callbacks) {
        Ok(authorize) => authorize,
        Err(response) => return *response,
    };
    let now = (state.clock)();
    let https = is_https_request(&headers);
    if assertion_from(&headers, &fields).is_some() {
        return owner_login(
            &state, &headers, &fields, remote_ip, now, https, &secrets, authorize,
        );
    }
    match presented_login_credential(&headers, &fields) {
        Some(credential) => credential_login(
            &state, &headers, remote_ip, credential, now, https, &secrets, authorize,
        ),
        None => owner_login(
            &state, &headers, &fields, remote_ip, now, https, &secrets, authorize,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares validated login request state without introducing a wrapper struct"
)]
fn credential_login(
    state: &AppState,
    headers: &HeaderMap,
    remote_ip: IpAddr,
    credential: String,
    now: i64,
    https: bool,
    secrets: &[String],
    authorize: Option<AuthorizeParams>,
) -> Response {
    let fingerprint = fingerprint_from_headers(headers, remote_ip);
    let peer = peer_from_request(headers, remote_ip);
    let on_owner_device = state.passkey.verify_owner_peer(&peer, now).is_ok();
    let presented = Secret::new(credential);
    match state.store.check_credential(
        &presented,
        &fingerprint,
        Service::Commons,
        on_owner_device,
        now,
    ) {
        // Non-privileged badges sign in with a link credential; a
        // privileged badge may reuse an existing passkey session.
        Ok(outcome)
            if !outcome.badge.kind.is_privileged()
                || outcome.session.via == SessionVia::Passkey =>
        {
            if authorize.is_some()
                && (outcome.badge.kind != Kind::Owner || outcome.session.via != SessionVia::Passkey)
            {
                return with_no_store(refusal_response(
                    StatusCode::FORBIDDEN,
                    &Refusal::new(
                        "passkey_requires_owner",
                        "authorization codes require an owner passkey session",
                        "sign in with the owner badge and passkey",
                    ),
                    secrets,
                ));
            }
            finish_web_login(
                state,
                &outcome.badge,
                &outcome.session,
                presented.expose(),
                https,
                now,
                authorize,
                secrets,
            )
        }
        Ok(_) => login_html_response(
            Some("credential is not valid for web sign-in"),
            StatusCode::FORBIDDEN,
        ),
        Err(error) => error_response(error, secrets, true),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares validated login request state without introducing a wrapper struct"
)]
fn owner_login(
    state: &AppState,
    headers: &HeaderMap,
    fields: &Value,
    remote_ip: IpAddr,
    now: i64,
    https: bool,
    secrets: &[String],
    authorize: Option<AuthorizeParams>,
) -> Response {
    let peer = peer_from_request(headers, remote_ip);
    let assertion = assertion_from(headers, fields);
    if let Err(refusal) = state
        .passkey
        .verify_owner_device(&peer, assertion.as_ref(), now)
    {
        return refusal_response(StatusCode::FORBIDDEN, &refusal, secrets);
    }
    let owner = match find_owner(&state.store) {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            return login_html_response(
                Some("the owner badge has not been initialized"),
                StatusCode::FORBIDDEN,
            )
        }
        Err(error) => return error_response(error, secrets, true),
    };
    let fingerprint = fingerprint_from_headers(headers, remote_ip);
    match state
        .store
        .open_phone_passkey_session(owner.id, fingerprint, now)
    {
        Ok((session, credential)) => finish_web_login(
            state,
            &owner,
            &session,
            credential.expose(),
            https,
            now,
            authorize,
            secrets,
        ),
        Err(error) => error_response(error, secrets, true),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "completes either dashboard login or authorize redirect from one helper"
)]
fn finish_web_login(
    state: &AppState,
    badge: &Badge,
    session: &SessionRecord,
    credential: &str,
    https: bool,
    now: i64,
    authorize: Option<AuthorizeParams>,
    secrets: &[String],
) -> Response {
    let Some(params) = authorize else {
        let ttl_secs = (session.until - now) / 1000;
        return login_success(state, badge, credential, ttl_secs, https, now);
    };
    match state.store.issue_auth_code_for_session(
        session.id,
        &params.door,
        &params.return_to,
        &params.state,
        now,
    ) {
        Ok(minted) => {
            let ttl_secs = (minted.session.until - now) / 1000;
            let cookie = session_cookie_value(credential, ttl_secs, https);
            authorize_redirect_response(
                &params.return_to,
                minted.code.expose(),
                &params.state,
                Some(&cookie),
            )
        }
        Err(error) => with_no_store(error_response(error, secrets, true)),
    }
}

pub(super) async fn web_action(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return *response,
    };
    let fields = match parse_form_or_json_body(&headers, &body) {
        Ok(fields) => fields,
        Err(error) => {
            let secrets = collect_secret_strings(&headers, &Value::Null);
            return error_response(error, &secrets, true);
        }
    };
    let secrets = collect_secret_strings(&headers, &fields);
    let now = (state.clock)();
    let auth = build_caller_auth(&headers, &fields, remote_ip);

    let whoami = match ops::dispatch(
        ops::DispatchEnv {
            store: state.store.as_ref(),
            passkey: state.passkey.as_ref(),
            setup_gate: state.setup_gate.as_ref(),
        },
        "whoami",
        &auth,
        &serde_json::json!({}),
        None,
        now,
    ) {
        Ok(value) => value,
        Err(error) => return error_response(error, &secrets, true),
    };
    let Some(badge) = badge_from_whoami(&whoami) else {
        return login_html_response(Some("invalid session"), StatusCode::UNAUTHORIZED);
    };
    if !badge.kind.is_privileged() {
        return login_html_response(
            Some("owner or chief session required"),
            StatusCode::FORBIDDEN,
        );
    }

    dispatch_web_action(&state, &headers, &fields, remote_ip, now, &badge, &secrets)
}

fn dispatch_web_action(
    state: &AppState,
    headers: &HeaderMap,
    fields: &Value,
    remote_ip: IpAddr,
    now: i64,
    badge: &crate::types::Badge,
    secrets: &[String],
) -> Response {
    let action = fields.get("action").and_then(Value::as_str).unwrap_or("");
    let operation = fields
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(op_name) = action_op(action).or_else(|| action_op(operation)) else {
        return refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "invalid_payload",
                format!("unknown dashboard action '{action}'"),
                "use approve-device, mint-invite, suspend, or reinstate",
            ),
            secrets,
        );
    };
    let input = action_input(fields);
    let auth = build_caller_auth(headers, fields, remote_ip);

    match ops::dispatch(
        ops::DispatchEnv {
            store: state.store.as_ref(),
            passkey: state.passkey.as_ref(),
            setup_gate: state.setup_gate.as_ref(),
        },
        op_name,
        &auth,
        &input,
        None,
        now,
    ) {
        Ok(_) => dashboard_response(&state.store, badge, now),
        Err(error) => error_response(error, secrets, true),
    }
}

fn action_op(action: &str) -> Option<&'static str> {
    match action {
        "approve" | "approve-device" | "approve_device" | "device-approve" => {
            Some("device-approve")
        }
        "mint" | "mint-invite" | "mint_invite" | "invite-mint" => Some("invite-mint"),
        "suspend" | "badge-suspend" => Some("badge-suspend"),
        "reinstate" | "badge-reinstate" => Some("badge-reinstate"),
        _ => None,
    }
}

fn action_input(fields: &Value) -> Value {
    let mut map = fields.as_object().cloned().unwrap_or_default();
    map.remove("action");
    map.remove("operation");
    map.remove("op");
    map.remove("cmd");
    if let Some(target) = map
        .remove("target")
        .and_then(|value| value.as_str().map(str::to_string))
    {
        if !map.contains_key("badge_id") && !map.contains_key("handle") {
            if uuid::Uuid::parse_str(&target).is_ok() {
                map.insert("badge_id".to_string(), Value::String(target));
            } else {
                map.insert("handle".to_string(), Value::String(target));
            }
        }
    }
    for alias in ["user-code", "device-code", "usercode"] {
        if let Some(value) = map.remove(alias) {
            map.entry("user_code".to_string()).or_insert(value);
        }
    }
    Value::Object(map)
}

fn presented_login_credential(headers: &HeaderMap, fields: &Value) -> Option<String> {
    link_credential(fields).or_else(|| session_secret(headers).map(|s| s.expose().to_string()))
}

fn link_credential(fields: &Value) -> Option<String> {
    const LINK_KEYS: &[&str] = &[
        "credential",
        "token",
        "link",
        "code",
        "session",
        "secret",
        "session_credential",
        "session_secret",
        "badge_session",
    ];
    LINK_KEYS
        .iter()
        .find_map(|key| fields.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}
