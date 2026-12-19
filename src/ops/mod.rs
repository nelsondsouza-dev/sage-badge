//! ADR-0054 Operation Table.
//!
//! [`OP_SPECS`] is the single source of truth used by CLI, HTTP, and MCP parity
//! checks. [`dispatch`] enforces caller authentication *before* any domain
//! payload is parsed (ADR-0054 §8), records one telemetry span per operation,
//! and exposes secret material only through the single returned JSON field
//! (`credential`, `code`, or `user_code`).

mod handlers;
mod parse;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::error::{BadgeError, Refusal};
use crate::passkey::{PasskeyAssertion, PasskeyVerifier, PeerContext};
use crate::secret::{redact_credentials, Secret};
use crate::store::BadgeStore;
use crate::telemetry;
use crate::types::Fingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpAccess {
    Public,
    Session,
    Admin,
    Launcher,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpSpec {
    pub name: &'static str,
    pub access: OpAccess,
    pub is_write: bool,
    pub summary: &'static str,
}

#[derive(Debug, Clone)]
pub struct CallerAuth {
    pub session_secret: Option<Secret>,
    pub launcher_secret: Option<Secret>,
    pub fingerprint: Fingerprint,
    pub peer: Option<PeerContext>,
    pub passkey_assertion: Option<PasskeyAssertion>,
    pub init_setup_token: Option<Secret>,
}

const fn op(name: &'static str, access: OpAccess, is_write: bool, summary: &'static str) -> OpSpec {
    OpSpec {
        name,
        access,
        is_write,
        summary,
    }
}

/// The canonical ADR-0054 operation table.
///
/// Keep this table in one place so every transport advertises identical names,
/// access classes, write/read classification, and summaries.
pub static OP_SPECS: &[OpSpec] = &[
    // Public (no session credential required).
    op(
        "badge-init",
        OpAccess::Public,
        true,
        "Initialize the owner badge on an empty store.",
    ),
    op(
        "passkey-challenge",
        OpAccess::Public,
        true,
        "Mint a single-use owner passkey challenge with a bounded TTL.",
    ),
    op(
        "join",
        OpAccess::Public,
        true,
        "Redeem an invite code for a badge and session credential.",
    ),
    op(
        "check",
        OpAccess::Public,
        false,
        "Validate a session credential for a service and return effective doors.",
    ),
    op(
        "device-start",
        OpAccess::Public,
        true,
        "Start the owner CLI passkey device-code flow.",
    ),
    op(
        "device-poll",
        OpAccess::Public,
        true,
        "Poll a pending owner CLI device-code approval.",
    ),
    op(
        "sweep",
        OpAccess::Public,
        true,
        "Lapse expired sessions and invites and retire ended terms.",
    ),
    // Launcher-authenticated.
    op(
        "session-open",
        OpAccess::Launcher,
        true,
        "Open a launcher-bound agent session. Returns the credential once.",
    ),
    op(
        "session-rejoin",
        OpAccess::Launcher,
        true,
        "Atomically replace a live agent session for a new client binding.",
    ),
    op(
        "launcher-crew-request",
        OpAccess::Launcher,
        true,
        "Request a time-boxed crew badge and session by launcher credential.",
    ),
    // Session-authenticated.
    op(
        "whoami",
        OpAccess::Session,
        false,
        "Return the caller's badge, session, doors, and live sessions.",
    ),
    op(
        "badge-show",
        OpAccess::Session,
        false,
        "Show one badge (self unless owner/chief).",
    ),
    op(
        "badge-list",
        OpAccess::Session,
        false,
        "List badges (self unless owner/chief).",
    ),
    op(
        "session-list",
        OpAccess::Session,
        false,
        "List sessions (self unless owner/chief).",
    ),
    op(
        "door-list",
        OpAccess::Session,
        false,
        "List doors (self unless owner/chief).",
    ),
    op(
        "session-renew",
        OpAccess::Session,
        true,
        "Renew the caller's session up to its maximum lifetime.",
    ),
    op(
        "session-end",
        OpAccess::Session,
        true,
        "End the caller's session (or a target session as owner/chief).",
    ),
    op(
        "crew-request",
        OpAccess::Session,
        true,
        "Request a time-boxed crew badge and session.",
    ),
    op(
        "link",
        OpAccess::Session,
        true,
        "Mint a one-time web sign-in link/session (never owner/chief).",
    ),
    op(
        "pool-free",
        OpAccess::Session,
        false,
        "List unused name-pool entries.",
    ),
    op(
        "device-approve",
        OpAccess::Session,
        true,
        "Approve an owner CLI device code with an owner session and passkey.",
    ),
    // Admin (owner or chief session; owner-only checks live in the handler).
    op(
        "badge-issue",
        OpAccess::Admin,
        true,
        "Issue a badge (admin only).",
    ),
    op(
        "door-grant",
        OpAccess::Admin,
        true,
        "Grant a door to a badge (admin only).",
    ),
    op(
        "door-revoke",
        OpAccess::Admin,
        true,
        "Revoke a door from a badge (admin only).",
    ),
    op(
        "badge-suspend",
        OpAccess::Admin,
        true,
        "Suspend a badge and revoke its live sessions (admin only).",
    ),
    op(
        "badge-reinstate",
        OpAccess::Admin,
        true,
        "Reinstate a suspended badge (admin only).",
    ),
    op(
        "badge-retire",
        OpAccess::Session,
        true,
        "Retire a badge and revoke its live sessions (owner/chief, or requester for own crew).",
    ),
    op(
        "term-renew",
        OpAccess::Admin,
        true,
        "Extend a time-boxed badge's term (admin only).",
    ),
    op(
        "limits-set",
        OpAccess::Admin,
        true,
        "Set a badge's crew and session limits (admin only).",
    ),
    op(
        "invite-mint",
        OpAccess::Admin,
        true,
        "Mint an invite (admin only). Returns the code once.",
    ),
    op(
        "invite-withdraw",
        OpAccess::Admin,
        true,
        "Withdraw a minted invite (admin only).",
    ),
    op(
        "session-revoke",
        OpAccess::Admin,
        true,
        "Revoke a session (admin only).",
    ),
    op(
        "launcher-register",
        OpAccess::Admin,
        true,
        "Register a named launcher credential (admin only). Returns it once.",
    ),
    op(
        "launcher-rotate",
        OpAccess::Admin,
        true,
        "Rotate a launcher credential (owner only). Returns it once.",
    ),
    op(
        "audit",
        OpAccess::Admin,
        false,
        "Read audit events (admin only).",
    ),
    op(
        "alerts",
        OpAccess::Admin,
        false,
        "Read session alerts (admin only).",
    ),
    op(
        "pool-add",
        OpAccess::Admin,
        true,
        "Add an entry to the name pool (admin only).",
    ),
];

pub fn op_specs() -> &'static [OpSpec] {
    OP_SPECS
}

/// Look up one operation specification by canonical name.
pub fn find_op_spec(name: &str) -> Option<&'static OpSpec> {
    OP_SPECS.iter().find(|spec| spec.name == name)
}

/// Dependencies required to dispatch an operation.
#[derive(Clone, Copy)]
pub struct DispatchEnv<'a> {
    pub store: &'a BadgeStore,
    pub passkey: &'a dyn PasskeyVerifier,
    pub setup_gate: &'a crate::setup::SetupGate,
}

pub fn dispatch(
    env: DispatchEnv<'_>,
    op_name: &str,
    auth: &CallerAuth,
    input: &serde_json::Value,
    command_id: Option<&str>,
    now_ms: i64,
) -> Result<serde_json::Value, BadgeError> {
    let mut known_secrets = known_secrets(auth);
    known_secrets.extend(input_secrets(op_name, input));
    let secret_refs: Vec<&str> = known_secrets.iter().map(Secret::expose).collect();

    let spec = match find_op_spec(op_name) {
        Some(spec) => spec,
        None => {
            let error = scrub_error(unknown_operation(op_name), &secret_refs);
            let outcome = error.to_string();
            telemetry::record_op_span(op_name, None, None, &outcome, &secret_refs);
            return Err(error);
        }
    };

    // Authentication presence is checked before any domain payload parse.
    if let Err(error) = preflight_auth(spec, auth) {
        let error = scrub_error(error, &secret_refs);
        let outcome = error.to_string();
        telemetry::record_op_span(op_name, None, None, &outcome, &secret_refs);
        return Err(error);
    }

    let ctx = handlers::Ctx {
        store: env.store,
        passkey: env.passkey,
        auth,
        command_id,
        now_ms,
        setup_gate: env.setup_gate,
    };
    match handlers::dispatch_inner(&ctx, spec.name, input) {
        Ok((value, badge, session)) => {
            telemetry::record_op_span(spec.name, badge, session, "ok", &secret_refs);
            Ok(value)
        }
        Err(error) => {
            let error = scrub_error(error, &secret_refs);
            let outcome = error.to_string();
            telemetry::record_op_span(spec.name, None, None, &outcome, &secret_refs);
            Err(error)
        }
    }
}

fn known_secrets(auth: &CallerAuth) -> Vec<Secret> {
    let mut secrets = Vec::new();
    if let Some(secret) = &auth.session_secret {
        secrets.push(secret.clone());
    }
    if let Some(secret) = &auth.launcher_secret {
        secrets.push(secret.clone());
    }
    if let Some(secret) = &auth.init_setup_token {
        secrets.push(secret.clone());
    }
    secrets
}

/// Collect caller-supplied secret material from operations that present one
/// (an invite code or a device user code) so it is scrubbed from any error and
/// from telemetry, not just from the one-time success response.
fn input_secrets(op_name: &str, input: &serde_json::Value) -> Vec<Secret> {
    let keys: &[&str] = match op_name {
        "badge-init" => &["setup_token", "init_token", "initToken"],
        "join" => &["code", "invite_code", "credential"],
        "device-approve" => &["user_code", "userCode", "device_code", "code"],
        _ => &[],
    };
    let Some(map) = input.as_object() else {
        return Vec::new();
    };
    keys.iter()
        .filter_map(|key| map.get(*key).and_then(serde_json::Value::as_str))
        .filter(|value| !value.is_empty())
        .map(Secret::new)
        .collect()
}

/// Reject missing credentials before payload parsing.
fn preflight_auth(spec: &OpSpec, auth: &CallerAuth) -> Result<(), BadgeError> {
    match spec.access {
        OpAccess::Public => {
            // `check` is public at the operation level but still authenticates a
            // session credential directly; require its presence before parsing.
            if spec.name == "check" && auth.session_secret.is_none() {
                return Err(missing_credential("session"));
            }
            if spec.name == "badge-init" && auth.init_setup_token.is_none() {
                return Err(missing_setup_token());
            }
            Ok(())
        }
        OpAccess::Session | OpAccess::Admin => {
            if auth.session_secret.is_none() {
                Err(missing_credential("session"))
            } else {
                Ok(())
            }
        }
        OpAccess::Launcher => {
            if auth.launcher_secret.is_none() {
                Err(missing_credential("launcher"))
            } else {
                Ok(())
            }
        }
    }
}

fn missing_credential(what: &str) -> BadgeError {
    BadgeError::refused(
        "missing_credential",
        format!("{what} credential is required for this operation"),
        format!("supply {what} credential in the caller authentication"),
    )
}

fn missing_setup_token() -> BadgeError {
    BadgeError::refused(
        "setup_token_required",
        "owner initialization requires the one-time setup token",
        "supply SAGE_BADGE_INIT_TOKEN in the x-badge-init-token header or setup_token field",
    )
}

fn unknown_operation(op_name: &str) -> BadgeError {
    BadgeError::refused(
        "unknown_operation",
        format!("operation '{op_name}' is not defined"),
        "use an operation from op_specs()",
    )
}

/// Scrub any authentication secret from an error before returning it or
/// recording telemetry.
fn scrub_error(error: BadgeError, secrets: &[&str]) -> BadgeError {
    match error {
        BadgeError::Refused(refusal) => BadgeError::Refused(scrub_refusal(refusal, secrets)),
        other => {
            let rendered = other.to_string();
            let redacted = redact_credentials(&rendered, secrets);
            if redacted == rendered {
                other
            } else {
                BadgeError::Internal(redacted)
            }
        }
    }
}

fn scrub_refusal(refusal: Refusal, secrets: &[&str]) -> Refusal {
    Refusal {
        code: refusal.code,
        cause: redact_credentials(&refusal.cause, secrets),
        fix: redact_credentials(&refusal.fix, secrets),
    }
}
