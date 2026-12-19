//! Stdio MCP server (JSON-RPC 2.0, line-delimited).
//!
//! Tool availability is derived directly from [`crate::ops::op_specs`] so the
//! MCP surface can never drift from the CLI / HTTP operation table:
//! `Public` tools are always listed, `Session` tools require a valid live
//! session, `Admin` tools additionally require an owner or chief session, and
//! `Launcher` tools are never listed for a (session-based) MCP caller.
//! Authorization is still enforced by [`crate::ops::dispatch`] on every call.

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::error::BadgeError;
use crate::ops::{self, CallerAuth, OpAccess, OpSpec};
use crate::passkey::{PasskeyVerifier, PeerContext};
use crate::store::BadgeStore;
use crate::types::{Kind, Service};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

const INVALID_PARAMS_CAUSE: &str = "tools/call requires a tool name";
const INVALID_PARAMS_FIX: &str = "supply params.name with an operation name from tools/list";

/// Tools available to `auth`, resolved against the live store so the
/// caller's authenticated kind (not merely credential presence) decides
/// whether session and admin tools are advertised.
pub fn tools_for_caller(
    store: &BadgeStore,
    passkey: &dyn PasskeyVerifier,
    auth: &CallerAuth,
    now_ms: i64,
) -> Result<Vec<&'static OpSpec>, BadgeError> {
    let kind = authenticated_kind(store, passkey, auth, now_ms)?;
    Ok(ops::op_specs()
        .iter()
        .filter(|spec| match spec.access {
            OpAccess::Public => true,
            OpAccess::Session => kind.is_some(),
            OpAccess::Admin => kind.is_some_and(Kind::is_privileged),
            OpAccess::Launcher => false,
        })
        .collect())
}

/// Resolve the kind of the badge behind `auth`'s session credential.
/// An absent, expired, revoked, mis-bound, or otherwise invalid credential
/// resolves to `None` (unauthenticated: public tools only).
fn authenticated_kind(
    store: &BadgeStore,
    passkey: &dyn PasskeyVerifier,
    auth: &CallerAuth,
    now_ms: i64,
) -> Result<Option<Kind>, BadgeError> {
    let Some(secret) = auth.session_secret.as_ref() else {
        return Ok(None);
    };
    let on_owner_device = is_on_owner_device(passkey, auth, now_ms);
    match store.check_credential(
        secret,
        &auth.fingerprint,
        Service::Commons,
        on_owner_device,
        now_ms,
    ) {
        Ok(outcome) => Ok(Some(outcome.badge.kind)),
        Err(BadgeError::Refused(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn is_on_owner_device(passkey: &dyn PasskeyVerifier, auth: &CallerAuth, now_ms: i64) -> bool {
    // A stdio MCP caller is a local process. When no peer was supplied,
    // treat it as the loopback peer; a tailnet-login verifier still fails
    // closed on a missing login.
    let synthesized = loopback_peer();
    let peer = auth.peer.as_ref().unwrap_or(&synthesized);
    passkey.verify_owner_peer(peer, now_ms).is_ok()
}

fn loopback_peer() -> PeerContext {
    let login = std::env::var("TAILSCALE_USER_LOGIN").ok();
    crate::passkey::peer_from_headers(
        IpAddr::from([127, 0, 0, 1]),
        login.as_deref(),
        Some("sage-badge-mcp"),
    )
}

fn op_is_setup_gated(name: &str) -> bool {
    name == "badge-init"
}

fn setup_token_from(arguments: &Value) -> Option<crate::secret::Secret> {
    ["setup_token", "init_token", "initToken"]
        .iter()
        .find_map(|key| arguments.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(crate::secret::Secret::new)
}

/// Clone `auth`, synthesising the loopback peer for local stdio callers
/// that did not supply one.
fn effective_auth(auth: &CallerAuth) -> CallerAuth {
    let mut effective = auth.clone();
    if effective.peer.is_none() {
        effective.peer = Some(loopback_peer());
    }
    effective
}

/// Handle one JSON-RPC 2.0 request. Returns `None` for notifications
/// (which receive no response), notably `notifications/initialized`.
pub fn handle_jsonrpc(
    store: &BadgeStore,
    passkey: &dyn PasskeyVerifier,
    setup_gate: &crate::setup::SetupGate,
    auth: &CallerAuth,
    request: &Value,
    now_ms: i64,
) -> Option<Value> {
    let object = request.as_object()?;
    let method = object.get("method").and_then(Value::as_str).unwrap_or("");
    if method.is_empty() {
        let id = object.get("id").cloned().unwrap_or(Value::Null);
        return Some(json_rpc_error(
            &id,
            -32600,
            "invalid request: missing method",
        ));
    }
    if method.starts_with("notifications/") {
        return None;
    }
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    let auth = effective_auth(auth);
    let result = match method {
        "initialize" => Ok(initialize_result(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => tools_list_result(store, passkey, &auth, now_ms),
        "tools/call" => {
            tools_call_result(store, passkey, setup_gate, &auth, request, &params, now_ms)
        }
        _ => {
            return Some(json_rpc_error(
                &id,
                -32601,
                &format!("method not found: {method}"),
            ));
        }
    };
    match result {
        Ok(result) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
        Err(error) => Some(json_rpc_error(&id, -32603, &error.to_string())),
    }
}

fn initialize_result(params: &Value) -> Value {
    let protocol_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty())
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    json!({
        "protocolVersion": protocol_version,
        "capabilities": {
            "tools": { "listChanged": false },
        },
        "serverInfo": {
            "name": "sage-badge",
            "version": env!("CARGO_PKG_VERSION"),
        },
    })
}

fn tools_list_result(
    store: &BadgeStore,
    passkey: &dyn PasskeyVerifier,
    auth: &CallerAuth,
    now_ms: i64,
) -> Result<Value, BadgeError> {
    let specs = tools_for_caller(store, passkey, auth, now_ms)?;
    let tools: Vec<Value> = specs
        .iter()
        .map(|spec| {
            json!({
                "name": spec.name,
                "description": spec.summary,
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": true,
                },
            })
        })
        .collect();
    Ok(json!({ "tools": tools }))
}

/// The tool name for a `tools/call`, if one was supplied.
fn call_tool_name<'a>(request: &'a Value, params: &'a Value) -> Option<&'a str> {
    params
        .get("name")
        .or_else(|| params.get("tool"))
        .or_else(|| request.get("name"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
}

/// The argument object for a `tools/call`, defaulting to an empty object.
fn call_arguments(params: &Value) -> Value {
    params
        .get("arguments")
        .or_else(|| params.get("input"))
        .or_else(|| params.get("args"))
        .or_else(|| params.get("payload"))
        .cloned()
        .unwrap_or_else(|| json!({}))
}

/// The optional idempotency key for a `tools/call`.
fn call_command_id(params: &Value) -> Option<String> {
    params
        .get("command_id")
        .or_else(|| params.get("commandId"))
        .or_else(|| params.get("idempotency_key"))
        .or_else(|| params.get("idempotencyKey"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn tools_call_result(
    store: &BadgeStore,
    passkey: &dyn PasskeyVerifier,
    setup_gate: &crate::setup::SetupGate,
    auth: &CallerAuth,
    request: &Value,
    params: &Value,
    now_ms: i64,
) -> Result<Value, BadgeError> {
    let Some(name) = call_tool_name(request, params) else {
        return Ok(invalid_params_result());
    };
    let arguments = call_arguments(params);
    let command_id = call_command_id(params);
    let mut tool_auth = auth.clone();
    if tool_auth.passkey_assertion.is_none() {
        tool_auth.passkey_assertion = crate::passkey::assertion_from_value(&arguments);
    }
    if op_is_setup_gated(name) && tool_auth.init_setup_token.is_none() {
        tool_auth.init_setup_token = setup_token_from(&arguments);
    }
    match ops::dispatch(
        ops::DispatchEnv {
            store,
            passkey,
            setup_gate,
        },
        name,
        &tool_auth,
        &arguments,
        command_id.as_deref(),
        now_ms,
    ) {
        Ok(result) => Ok(success_result(&result)),
        Err(BadgeError::Refused(refusal)) => Ok(refusal_result(&refusal)),
        Err(error) => Ok(internal_error_result(&error)),
    }
}

fn invalid_params_result() -> Value {
    let structured = json!({
        "code": "invalid_params",
        "cause": INVALID_PARAMS_CAUSE,
        "fix": INVALID_PARAMS_FIX,
    });
    error_result(&structured)
}

fn error_result(structured: &Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": structured.to_string(),
        }],
        "structuredContent": structured,
        "isError": true,
    })
}

fn success_result(result: &Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": result.to_string(),
        }],
        "structuredContent": result,
        "isError": false,
    })
}

fn refusal_result(refusal: &crate::error::Refusal) -> Value {
    error_result(&json!({
        "code": refusal.code,
        "cause": refusal.cause,
        "fix": refusal.fix,
    }))
}

fn internal_error_result(error: &BadgeError) -> Value {
    error_result(&json!({
        "code": "internal_error",
        "cause": error.to_string(),
        "fix": "retry the call; if it persists, contact the badge office",
    }))
}

fn json_rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

/// Run the MCP server on stdin/stdout until EOF. Each line is one
/// JSON-RPC request; each response (notifications excepted) is one line.
pub async fn run_stdio_mcp(
    store: Arc<BadgeStore>,
    passkey: Arc<dyn PasskeyVerifier>,
    setup_gate: Arc<crate::setup::SetupGate>,
    auth: CallerAuth,
) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(line) {
            Ok(request) => {
                let now_ms = chrono::Utc::now().timestamp_millis();
                handle_jsonrpc(
                    &store,
                    passkey.as_ref(),
                    &setup_gate,
                    &auth,
                    &request,
                    now_ms,
                )
            }
            Err(_) => Some(json_rpc_error(
                &Value::Null,
                -32700,
                "parse error: invalid JSON",
            )),
        };
        if let Some(response) = response {
            stdout.write_all(format!("{response}\n").as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
