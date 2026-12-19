//! JSON API handlers: health, the operation table, dispatch, check, stream.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use super::auth::{
    build_caller_auth, collect_secret_strings, command_id_from, header_str, remote_ip_or_refuse,
    PeerAddr,
};
use super::http::{error_response, parse_json_body, refusal_response};
use super::AppState;
use crate::error::{BadgeError, Refusal};
use crate::ops;

pub(super) async fn health() -> Response {
    Json(json!({ "ok": true })).into_response()
}

pub(super) async fn list_ops() -> Response {
    Json(json!({ "ops": ops::op_specs() })).into_response()
}

pub(super) async fn passkey_challenge(State(state): State<AppState>) -> Response {
    let now = (state.clock)();
    match state.passkey.issue_challenge(now) {
        Ok(challenge) => Json(json!({
            "ok": true,
            "challenge": challenge,
            "ttl_ms": crate::passkey_store::PASSKEY_CHALLENGE_TTL_MS,
        }))
        .into_response(),
        Err(refusal) => refusal_response(StatusCode::FORBIDDEN, &refusal, &[]),
    }
}

pub(super) async fn dispatch_op(
    State(state): State<AppState>,
    Path(name): Path<String>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return *response,
    };
    let input = match parse_json_body(&body) {
        Ok(input) => input,
        Err(error) => {
            let secrets = collect_secret_strings(&headers, &Value::Null);
            return error_response(error, &secrets, false);
        }
    };
    let secrets = collect_secret_strings(&headers, &input);
    let auth = build_caller_auth(&headers, &input, remote_ip);
    let presented_token = auth
        .init_setup_token
        .as_ref()
        .map(crate::secret::Secret::expose);
    if name == "badge-init" && !state.setup_gate.verify(presented_token) {
        return refusal_response(StatusCode::FORBIDDEN, &setup_required(), &secrets);
    }
    let command_id = command_id_from(&headers, &input);
    let now = (state.clock)();

    match ops::dispatch(
        ops::DispatchEnv {
            store: state.store.as_ref(),
            passkey: state.passkey.as_ref(),
            setup_gate: state.setup_gate.as_ref(),
        },
        &name,
        &auth,
        &input,
        command_id.as_deref(),
        now,
    ) {
        Ok(value) => {
            if name == "badge-init" {
                state.setup_gate.consume();
            }
            (StatusCode::OK, Json(json!({ "ok": true, "result": value }))).into_response()
        }
        Err(error) => error_response(error, &secrets, false),
    }
}

fn setup_required() -> Refusal {
    Refusal::new(
        "setup_token_required",
        "owner initialization requires the one-time setup token",
        "supply SAGE_BADGE_INIT_TOKEN in the x-badge-init-token header or setup_token field",
    )
}

pub(super) async fn check_op(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return *response,
    };
    let input = match parse_json_body(&body) {
        Ok(input) => input,
        Err(error) => {
            let secrets = collect_secret_strings(&headers, &Value::Null);
            return error_response(error, &secrets, true);
        }
    };
    // The check endpoint defaults to the commons service when the caller
    // does not name one; an explicitly supplied service is preserved.
    let input = with_default_service(input);
    let secrets = collect_secret_strings(&headers, &input);
    let auth = build_caller_auth(&headers, &input, remote_ip);
    let command_id = command_id_from(&headers, &input);
    let now = (state.clock)();

    match ops::dispatch(
        ops::DispatchEnv {
            store: state.store.as_ref(),
            passkey: state.passkey.as_ref(),
            setup_gate: state.setup_gate.as_ref(),
        },
        "check",
        &auth,
        &input,
        command_id.as_deref(),
        now,
    ) {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error_response(error, &secrets, true),
    }
}

fn with_default_service(input: Value) -> Value {
    match input {
        Value::Object(mut map) => {
            if !map.contains_key("service") || map.get("service").is_some_and(Value::is_null) {
                map.insert("service".to_string(), json!("commons"));
            }
            Value::Object(map)
        }
        _ => json!({ "service": "commons" }),
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub(super) struct StreamQuery {
    pub(super) after: i64,
    pub(super) limit: usize,
}

impl Default for StreamQuery {
    fn default() -> Self {
        Self {
            after: 0,
            limit: 100,
        }
    }
}

pub(super) async fn stream_events(
    State(state): State<AppState>,
    Query(query): Query<StreamQuery>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let remote_ip = match remote_ip_or_refuse(PeerAddr(peer_addr)) {
        Ok(ip) => ip,
        Err(response) => return *response,
    };
    let empty = json!({});
    let secrets = collect_secret_strings(&headers, &empty);
    let auth = build_caller_auth(&headers, &empty, remote_ip);
    let now = (state.clock)();

    if let Err(error) = ops::dispatch(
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
        return error_response(error, &secrets, true);
    }

    let events = match state.store.read_stream(query.after, query.limit) {
        Ok(events) => events,
        Err(error) => return error_response(error, &secrets, true),
    };
    let last_seq = events.last().map_or(query.after, |event| event.seq);
    let accept = header_str(&headers, header::ACCEPT.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if accept.contains("text/event-stream") {
        match render_sse_body(&events) {
            Ok(body) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/event-stream"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                body,
            )
                .into_response(),
            Err(error) => error_response(error, &secrets, true),
        }
    } else {
        Json(json!({ "events": events, "next_seq": last_seq })).into_response()
    }
}

fn render_sse_body(events: &[crate::types::StreamEvent]) -> Result<String, BadgeError> {
    let mut body = String::new();
    for event in events {
        let data = serde_json::to_string(event)?;
        body.push_str("id: ");
        body.push_str(&event.seq.to_string());
        body.push_str("\nevent: ");
        body.push_str(&event.kind);
        body.push_str("\ndata: ");
        body.push_str(&data);
        body.push_str("\n\n");
    }
    Ok(body)
}
