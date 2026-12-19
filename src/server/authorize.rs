//! Phone passkey `/web/authorize` flow, `/api/badge/v1/auth-code/exchange`,
//! and `/api/badge/v1/auth-code/session-status`.

use std::net::IpAddr;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

use super::auth::{
    collect_secret_strings, cookie_session_secret, fingerprint_from_headers, is_https_request,
    peer_from_request, remote_ip_or_refuse, PeerAddr,
};
use super::http::{
    error_response, html_response, parse_json_body, parse_urlencoded, refusal_response,
    with_no_store,
};
use super::{session_cookie_value, AppState};
use crate::error::Refusal;
use crate::secret::Secret;
use crate::web;

#[derive(Debug, Clone)]
pub(super) struct AuthorizeParams {
    pub(super) door: String,
    pub(super) return_to: String,
    pub(super) state: String,
}

/// Check whether `candidate` exactly matches one of the configured callback URLs.
///
/// Never performs prefix, suffix, wildcard, or query/fragment-stripped matching.
pub fn is_allowed_return_to(allowlist: &[String], candidate: &str) -> bool {
    if candidate.is_empty()
        || candidate.contains('?')
        || candidate.contains('#')
        || candidate
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    allowlist.iter().any(|allowed| {
        let allowed = allowed.as_str();
        !allowed.is_empty()
            && !allowed.contains('?')
            && !allowed.contains('#')
            && allowed == candidate
    })
}

pub(super) fn percent_encode_query_value(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn validate_door(raw: Option<&str>) -> Result<String, Box<Response>> {
    let Some(door) = raw.filter(|value| !value.trim().is_empty()) else {
        return Err(Box::new(with_no_store(refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "missing_field",
                "field 'door' is required",
                "supply the target door name",
            ),
            &[],
        ))));
    };
    let valid = door.len() <= 128
        && door
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !valid {
        return Err(Box::new(with_no_store(refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "invalid_door",
                "field 'door' contains unsupported characters",
                "supply an ASCII door identifier",
            ),
            &[],
        ))));
    }
    Ok(door.to_string())
}

fn validate_state(raw: Option<&str>) -> Result<String, Box<Response>> {
    let Some(state) = raw.filter(|value| !value.is_empty()) else {
        return Err(Box::new(with_no_store(refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "missing_field",
                "field 'state' is required",
                "supply a non-empty CSRF state value",
            ),
            &[],
        ))));
    };
    if state.trim().is_empty() || state.len() > 512 || state.bytes().any(|b| b.is_ascii_control()) {
        return Err(Box::new(with_no_store(refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "invalid_state",
                "field 'state' must be 1..=512 non-control bytes",
                "supply a valid state value",
            ),
            &[],
        ))));
    }
    Ok(state.to_string())
}

fn validate_return_to(raw: Option<&str>, allowlist: &[String]) -> Result<String, Box<Response>> {
    let Some(return_to) = raw.filter(|value| !value.trim().is_empty()) else {
        return Err(Box::new(with_no_store(refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "missing_field",
                "field 'return_to' is required",
                "supply an exact allowlisted callback URL",
            ),
            &[],
        ))));
    };
    if !is_allowed_return_to(allowlist, return_to) {
        return Err(Box::new(with_no_store(refusal_response(
            StatusCode::FORBIDDEN,
            &Refusal::new(
                "return_to_not_allowed",
                "return_to does not match any configured callback URL",
                "supply an exact callback URL from --auth-callback",
            ),
            &[],
        ))));
    }
    Ok(return_to.to_string())
}

fn validate_authorize_map(
    map: &Map<String, Value>,
    allowlist: &[String],
) -> Result<AuthorizeParams, Box<Response>> {
    let field = |key: &str| map.get(key).and_then(Value::as_str);
    let door = validate_door(field("door"))?;
    let state = validate_state(field("state"))?;
    let return_to = validate_return_to(field("return_to"), allowlist)?;
    Ok(AuthorizeParams {
        door,
        return_to,
        state,
    })
}

pub(super) fn parse_optional_authorize_from_value(
    fields: &Value,
    allowlist: &[String],
) -> Result<Option<AuthorizeParams>, Box<Response>> {
    let Some(map) = fields.as_object() else {
        return Ok(None);
    };
    let any_present = ["door", "return_to", "state"]
        .iter()
        .any(|key| map.contains_key(*key));
    if !any_present {
        return Ok(None);
    }
    validate_authorize_map(map, allowlist).map(Some)
}

pub(super) fn authorize_redirect_response(
    return_to: &str,
    code: &str,
    auth_state: &str,
    set_cookie: Option<&str>,
) -> Response {
    let location = format!(
        "{return_to}?code={}&state={}",
        percent_encode_query_value(code),
        percent_encode_query_value(auth_state),
    );
    let Ok(location_header) = HeaderValue::from_str(&location) else {
        return with_no_store(refusal_response(
            StatusCode::BAD_REQUEST,
            &Refusal::new(
                "invalid_return_to",
                "could not encode callback redirect location",
                "check the configured callback URL",
            ),
            &[code.to_string()],
        ));
    };
    let mut response =
        (StatusCode::SEE_OTHER, [(header::LOCATION, location_header)]).into_response();
    if let Some(cookie_header) = set_cookie.and_then(|c| HeaderValue::from_str(c).ok()) {
        response
            .headers_mut()
            .insert(header::SET_COOKIE, cookie_header);
    }
    with_no_store(response)
}

fn authorize_with_cookie(
    state: &AppState,
    headers: &HeaderMap,
    remote_ip: IpAddr,
    params: &AuthorizeParams,
    now: i64,
) -> Option<(crate::store::sessions::AuthorizeMintOutcome, Secret)> {
    let secret = cookie_session_secret(headers)?;
    let fp = fingerprint_from_headers(headers, remote_ip);
    let peer = peer_from_request(headers, remote_ip);
    let on_owner_device = state.passkey.verify_owner_peer(&peer, now).is_ok();
    let minted = state
        .store
        .authorize_cookie_and_mint(
            &secret,
            &fp,
            on_owner_device,
            crate::store::sessions::AuthCodeMintReq {
                door: &params.door,
                return_to: &params.return_to,
                state: &params.state,
            },
            now,
        )
        .ok()?;
    Some((minted, secret))
}

fn render_authorize_login(message: Option<&str>, params: &AuthorizeParams) -> Response {
    with_no_store(html_response(
        StatusCode::OK,
        web::render_login_html_authorize(message, &params.door, &params.return_to, &params.state),
    ))
}

pub(super) async fn web_authorize(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return with_no_store(*response),
    };
    let query_map = parse_urlencoded(raw_query.as_deref().unwrap_or(""));
    let params = match validate_authorize_map(&query_map, &state.auth_callbacks) {
        Ok(params) => params,
        Err(response) => return *response,
    };
    let now = (state.clock)();
    let Some((minted, secret)) = authorize_with_cookie(&state, &headers, remote_ip, &params, now)
    else {
        let message = cookie_session_secret(&headers).map(|_| "owner passkey sign-in required");
        return render_authorize_login(message, &params);
    };
    let ttl_secs = (minted.session.until - now) / 1000;
    let cookie = session_cookie_value(secret.expose(), ttl_secs, is_https_request(&headers));
    authorize_redirect_response(
        &params.return_to,
        minted.code.expose(),
        &params.state,
        Some(&cookie),
    )
}

fn parse_auth_json_request(
    peer_addr: PeerAddr,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(Value, Vec<String>), Box<Response>> {
    let _remote_ip = remote_ip_or_refuse(peer_addr).map_err(|r| Box::new(with_no_store(*r)))?;
    let input = match parse_json_body(body) {
        Ok(input) => input,
        Err(error) => {
            let secrets = collect_secret_strings(headers, &Value::Null);
            return Err(Box::new(with_no_store(error_response(
                error, &secrets, true,
            ))));
        }
    };
    let secrets = collect_secret_strings(headers, &input);
    Ok((input, secrets))
}

fn require_non_empty_field<'a>(
    input: &'a Value,
    field: &str,
    fix: &str,
    secrets: &[String],
) -> Result<&'a str, Box<Response>> {
    input
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            Box::new(with_no_store(refusal_response(
                StatusCode::BAD_REQUEST,
                &Refusal::new("missing_field", format!("field '{field}' is required"), fix),
                secrets,
            )))
        })
}

pub(super) async fn auth_code_exchange(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (input, secrets) = match parse_auth_json_request(PeerAddr(peer_addr), &headers, &body) {
        Ok(parsed) => parsed,
        Err(response) => return *response,
    };
    let code = match require_non_empty_field(
        &input,
        "code",
        "supply the authorization code from the callback",
        &secrets,
    ) {
        Ok(code) => code,
        Err(response) => return *response,
    };
    let door = match validate_door(input.get("door").and_then(Value::as_str)) {
        Ok(door) => door,
        Err(response) => return *response,
    };
    let now = (state.clock)();
    match state
        .store
        .exchange_auth_code(&Secret::new(code), &door, now)
    {
        Ok(outcome) => with_no_store(
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "badge_id": outcome.badge_id,
                    "handle": outcome.handle,
                    "kind": outcome.kind,
                    "door": outcome.door,
                    "passkey_verified": outcome.passkey_verified,
                    "session_id": outcome.session_id,
                    "session_expires_at_ms": outcome.session_expires_at_ms,
                })),
            )
                .into_response(),
        ),
        Err(error) => with_no_store(error_response(error, &secrets, true)),
    }
}

pub(super) async fn auth_code_session_status(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (input, secrets) = match parse_auth_json_request(PeerAddr(peer_addr), &headers, &body) {
        Ok(parsed) => parsed,
        Err(response) => return *response,
    };
    let session_id = match require_non_empty_field(
        &input,
        "session_id",
        "supply the phone passkey session id",
        &secrets,
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let badge_id = match require_non_empty_field(
        &input,
        "badge_id",
        "supply the backing owner badge id",
        &secrets,
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let now = (state.clock)();
    match state
        .store
        .check_phone_session_live(session_id, badge_id, now)
    {
        Ok(until_ms) => with_no_store(
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "live": true,
                    "session_expires_at_ms": until_ms,
                })),
            )
                .into_response(),
        ),
        Err(error) => with_no_store(error_response(error, &secrets, true)),
    }
}

#[cfg(test)]
#[path = "authorize_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "session_status_tests.rs"]
mod session_status_tests;
