//! Response builders and request body parsing.

use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

use super::auth::header_str;
use crate::error::{BadgeError, Refusal};
use crate::secret::redact_json;
use crate::web;

pub(super) fn refusal_response(
    status: StatusCode,
    refusal: &Refusal,
    secrets: &[String],
) -> Response {
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let mut body = json!({ "ok": false, "refusal": refusal });
    redact_json(&mut body, &refs);
    (status, Json(body)).into_response()
}

pub(super) fn error_response(
    error: BadgeError,
    secrets: &[String],
    auth_statuses: bool,
) -> Response {
    match error {
        BadgeError::Refused(refusal) => {
            let status = if auth_statuses {
                auth_refusal_status(&refusal.code)
            } else {
                operation_refusal_status(&refusal.code)
            };
            refusal_response(status, &refusal, secrets)
        }
        other => {
            tracing::warn!(error = %other, "badge operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "internal" })),
            )
                .into_response()
        }
    }
}

fn operation_refusal_status(code: &str) -> StatusCode {
    match code {
        "invalid_payload"
        | "missing_field"
        | "unknown_operation"
        | "invalid_slug"
        | "invalid_handle"
        | "invalid_ttl"
        | "invalid_until"
        | "invalid_limits"
        | "invalid_name"
        | "invalid_note"
        | "invalid_crew_kind"
        | "invalid_launcher_name"
        | "invalid_door"
        | "invalid_state" => StatusCode::BAD_REQUEST,
        _ => StatusCode::FORBIDDEN,
    }
}

fn auth_refusal_status(code: &str) -> StatusCode {
    match code {
        "missing_credential" | "invalid_credential" | "bad_credential" | "session_not_live"
        | "unknown_session" | "invalid_auth_code" => StatusCode::UNAUTHORIZED,
        _ => operation_refusal_status(code),
    }
}

pub(super) fn with_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

pub(super) fn login_html_response(message: Option<&str>, status: StatusCode) -> Response {
    html_response(status, web::render_login_html(message))
}

pub(super) fn parse_json_body(bytes: &Bytes) -> Result<Value, BadgeError> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes).map_err(|_| {
        BadgeError::refused(
            "invalid_payload",
            "request body must be valid JSON",
            "send a JSON object body",
        )
    })
}

pub(super) fn parse_form_or_json_body(
    headers: &HeaderMap,
    bytes: &Bytes,
) -> Result<Value, BadgeError> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        BadgeError::refused(
            "invalid_payload",
            "request body must be UTF-8",
            "send a JSON or form-encoded body",
        )
    })?;
    let content_type = header_str(headers, header::CONTENT_TYPE.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.contains("json") {
        return serde_json::from_str(text).map_err(|_| {
            BadgeError::refused(
                "invalid_payload",
                "request body must be valid JSON",
                "send a JSON object body",
            )
        });
    }
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        return Ok(value);
    }
    Ok(Value::Object(parse_urlencoded(text)))
}

pub(super) fn parse_urlencoded(text: &str) -> Map<String, Value> {
    let mut map = Map::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key);
        if !key.is_empty() {
            map.insert(key, Value::String(percent_decode(value)));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                match (hex_value(bytes[index + 1]), hex_value(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        out.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
