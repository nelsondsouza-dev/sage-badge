//! Caller credential, fingerprint, and peer extraction from request headers.

use std::net::{IpAddr, SocketAddr};

use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use serde_json::Value;

use super::http::refusal_response;
use super::{SECURE_SESSION_COOKIE, SESSION_COOKIE};
use crate::error::Refusal;
use crate::ops::CallerAuth;
use crate::passkey::{peer_from_headers, PasskeyAssertion, PeerContext, TAILNET_USER_LOGIN_HEADER};
use crate::secret::Secret;
use crate::types::Fingerprint;

const INIT_TOKEN_HEADER: &str = "x-badge-init-token";

pub(super) fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

pub(super) fn cookie_session_secret(headers: &HeaderMap) -> Option<Secret> {
    let cookies = header_str(headers, header::COOKIE.as_str())?;
    for part in cookies.split(';') {
        if let Some((name, value)) = part.trim().split_once('=') {
            let name = name.trim();
            if name == SESSION_COOKIE || name == SECURE_SESSION_COOKIE {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(Secret::new(value));
                }
            }
        }
    }
    None
}

pub(super) fn session_secret(headers: &HeaderMap) -> Option<Secret> {
    if let Some(raw) = header_str(headers, header::AUTHORIZATION.as_str()) {
        if let Some(token) = bearer_token(raw) {
            return Some(Secret::new(token));
        }
    }
    cookie_session_secret(headers)
}

fn bearer_token(raw: &str) -> Option<&str> {
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

pub(super) fn launcher_secret(headers: &HeaderMap) -> Option<Secret> {
    header_str(headers, "x-launcher-secret")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(Secret::new)
}

pub(super) fn fingerprint_from_headers(headers: &HeaderMap, peer_ip: IpAddr) -> Fingerprint {
    let fallback = default_fingerprint(peer_ip);
    let Some(raw) = header_str(headers, "x-badge-fingerprint") else {
        return fallback;
    };
    if let Ok(parsed) = serde_json::from_str::<Fingerprint>(raw) {
        return parsed;
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => fingerprint_from_value(&value, &fallback),
        Err(_) => fallback,
    }
}

/// Liberal fingerprint construction: every missing field falls back to the
/// server-side default instead of discarding the whole header.
fn fingerprint_from_value(value: &Value, fallback: &Fingerprint) -> Fingerprint {
    let Some(map) = value.as_object() else {
        return fallback.clone();
    };
    let string = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|key| map.get(*key).and_then(Value::as_str))
            .map(str::to_string)
    };
    Fingerprint {
        harness: string(&["harness"]).unwrap_or_else(|| fallback.harness.clone()),
        harness_session: string(&["harness_session", "harnessSession", "session_id"])
            .or_else(|| fallback.harness_session.clone()),
        host: string(&["host"]).unwrap_or_else(|| fallback.host.clone()),
        cwd: string(&["cwd"]).unwrap_or_else(|| fallback.cwd.clone()),
        pid: map
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .unwrap_or(fallback.pid),
        process_start: string(&["process_start", "processStart"])
            .unwrap_or_else(|| fallback.process_start.clone()),
    }
}

fn default_fingerprint(peer_ip: IpAddr) -> Fingerprint {
    Fingerprint {
        harness: "http".to_string(),
        harness_session: None,
        host: peer_ip.to_string(),
        cwd: "/".to_string(),
        pid: 0,
        process_start: "http".to_string(),
    }
}

pub(super) fn peer_from_request(headers: &HeaderMap, remote_ip: IpAddr) -> PeerContext {
    peer_from_headers(
        remote_ip,
        header_str(headers, TAILNET_USER_LOGIN_HEADER),
        header_str(headers, header::USER_AGENT.as_str()),
    )
}

pub(super) fn assertion_from(headers: &HeaderMap, body: &Value) -> Option<PasskeyAssertion> {
    if let Some(raw) = header_str(headers, "x-passkey-assertion") {
        if let Ok(assertion) = serde_json::from_str::<PasskeyAssertion>(raw) {
            return Some(assertion);
        }
    }
    crate::passkey::assertion_from_value(body)
}

pub(super) fn init_token_from(headers: &HeaderMap, body: &Value) -> Option<Secret> {
    if let Some(token) = header_str(headers, INIT_TOKEN_HEADER)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(Secret::new(token));
    }
    ["setup_token", "init_token", "initToken"]
        .iter()
        .find_map(|key| body.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(Secret::new)
}

pub(super) fn command_id_from(headers: &HeaderMap, body: &Value) -> Option<String> {
    header_str(headers, "idempotency-key")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            body.get("command_id")
                .or_else(|| body.get("idempotency_key"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        })
}

pub(super) fn build_caller_auth(
    headers: &HeaderMap,
    body: &Value,
    remote_ip: IpAddr,
) -> CallerAuth {
    CallerAuth {
        session_secret: session_secret(headers),
        launcher_secret: launcher_secret(headers),
        fingerprint: fingerprint_from_headers(headers, remote_ip),
        peer: Some(peer_from_request(headers, remote_ip)),
        passkey_assertion: assertion_from(headers, body),
        init_setup_token: init_token_from(headers, body),
    }
}

/// Collect every caller-supplied secret so refusal bodies can be scrubbed.
pub(super) fn collect_secret_strings(headers: &HeaderMap, body: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(secret) = session_secret(headers) {
        out.push(secret.expose().to_string());
    }
    if let Some(secret) = launcher_secret(headers) {
        out.push(secret.expose().to_string());
    }
    collect_body_secrets(body, &mut out);
    out
}

const BODY_SECRET_KEYS: &[&str] = &[
    "code",
    "invite_code",
    "credential",
    "token",
    "secret",
    "user_code",
    "userCode",
    "device_code",
    "password",
    "session_secret",
    "launcher_secret",
    "signature",
    "setup_token",
    "init_token",
];

fn collect_body_secrets(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if BODY_SECRET_KEYS.contains(&key.as_str()) {
                    if let Some(text) = value.as_str() {
                        if !text.is_empty() {
                            out.push(text.to_string());
                        }
                    }
                }
                collect_body_secrets(value, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_body_secrets(item, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

pub(super) fn remote_ip(connect: Option<SocketAddr>) -> Result<IpAddr, Refusal> {
    connect.map_or_else(
        || {
            Err(Refusal::new(
                "missing_connect_info",
                "the request has no connection peer address",
                "serve the router with ConnectInfo and retry",
            ))
        },
        |addr| Ok(addr.ip()),
    )
}

pub(super) fn remote_ip_or_refuse(peer_addr: PeerAddr) -> Result<IpAddr, Box<Response>> {
    remote_ip(peer_addr.0)
        .map_err(|refusal| Box::new(refusal_response(StatusCode::BAD_REQUEST, &refusal, &[])))
}

/// Whether the request arrived over HTTPS, via forwarding headers set by an
/// authenticated reverse proxy (for example Tailscale Serve).
pub(super) fn is_https_request(headers: &HeaderMap) -> bool {
    if let Some(proto) = header_str(headers, "x-forwarded-proto") {
        if proto.split(',').next().map(str::trim) == Some("https") {
            return true;
        }
    }
    header_str(headers, "forwarded")
        .map(str::to_ascii_lowercase)
        .is_some_and(|value| value.contains("proto=https"))
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;

/// Extract `ConnectInfo<SocketAddr>`. Callers must reject `None` through
/// [`remote_ip_or_refuse`] before processing a request.
#[derive(Clone, Copy)]
pub(super) struct PeerAddr(pub(super) Option<SocketAddr>);

impl<S> axum::extract::FromRequestParts<S> for PeerAddr
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        ))
    }
}
