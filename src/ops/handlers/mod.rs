//! Operation handlers. Authentication (session / launcher / admin / owner)
//! always runs before domain payload parsing (ADR-0054 §8).

mod admin;
mod launcher;
mod public;
mod session;

use serde_json::{Map, Value};

use super::parse::{
    badge_id_field, has_field, invalid_payload, missing_field, not_found, refused, string_field,
};
use crate::error::BadgeError;
use crate::ops::CallerAuth;
use crate::passkey::{PasskeyAssertion, PasskeyVerifier};
use crate::secret::Secret;
use crate::setup::SetupGate;
use crate::store::BadgeStore;
use crate::types::{Badge, BadgeId, Door, Fingerprint, Kind, Service, SessionId, SessionRecord};

pub(crate) type HandlerResult = Result<(Value, Option<BadgeId>, Option<SessionId>), BadgeError>;

pub(crate) struct Ctx<'a> {
    pub(crate) store: &'a BadgeStore,
    pub(crate) passkey: &'a dyn PasskeyVerifier,
    pub(crate) auth: &'a CallerAuth,
    pub(crate) command_id: Option<&'a str>,
    pub(crate) now_ms: i64,
    pub(crate) setup_gate: &'a SetupGate,
}

impl Ctx<'_> {
    fn fp(&self) -> &Fingerprint {
        &self.auth.fingerprint
    }

    fn on_owner_device(&self) -> bool {
        self.auth
            .peer
            .as_ref()
            .is_some_and(|peer| self.passkey.verify_owner_peer(peer, self.now_ms).is_ok())
    }

    fn passkey_assertion(&self, map: &Map<String, Value>) -> Option<PasskeyAssertion> {
        self.auth
            .passkey_assertion
            .clone()
            .or_else(|| crate::passkey::assertion_from_value(&Value::Object(map.clone())))
    }

    fn init_token(&self, map: &Map<String, Value>) -> Option<String> {
        if let Some(token) = self.auth.init_setup_token.as_ref() {
            return Some(token.expose().to_string());
        }
        string_field(map, &["setup_token", "init_token", "initToken"])
    }
}

struct Caller {
    badge: Badge,
    session: SessionRecord,
    doors: Vec<Door>,
}

fn missing_credential(what: &str) -> BadgeError {
    refused(
        "missing_credential",
        format!("{what} credential is required for this operation"),
        format!("supply {what} credential in the caller authentication"),
    )
}

fn session_secret(auth: &CallerAuth) -> Result<&Secret, BadgeError> {
    auth.session_secret
        .as_ref()
        .ok_or_else(|| missing_credential("session"))
}

fn launcher_secret(auth: &CallerAuth) -> Result<&Secret, BadgeError> {
    auth.launcher_secret
        .as_ref()
        .ok_or_else(|| missing_credential("launcher"))
}

/// Authenticate a session credential. Runs before any payload parsing.
fn require_session(ctx: &Ctx<'_>) -> Result<Caller, BadgeError> {
    let secret = session_secret(ctx.auth)?;
    let outcome = ctx.store.check_credential(
        secret,
        ctx.fp(),
        Service::Commons,
        ctx.on_owner_device(),
        ctx.now_ms,
    )?;
    Ok(Caller {
        badge: outcome.badge,
        session: outcome.session,
        doors: outcome.doors,
    })
}

fn require_admin(caller: &Caller) -> Result<(), BadgeError> {
    if caller.badge.kind.is_privileged() {
        Ok(())
    } else {
        Err(refused(
            "admin_required",
            "this operation requires an owner or chief session",
            "call it with an owner or chief session credential",
        ))
    }
}

fn require_owner(caller: &Caller) -> Result<(), BadgeError> {
    if caller.badge.kind == Kind::Owner {
        Ok(())
    } else {
        Err(refused(
            "owner_required",
            "this operation requires the owner session",
            "call it with the owner session credential",
        ))
    }
}

fn require_admin_caller(ctx: &Ctx<'_>) -> Result<Caller, BadgeError> {
    let caller = require_session(ctx)?;
    require_admin(&caller)?;
    Ok(caller)
}

fn ensure_self_or_privileged(
    caller: &Caller,
    target: BadgeId,
    what: &str,
) -> Result<(), BadgeError> {
    if target == caller.badge.id || caller.badge.kind.is_privileged() {
        Ok(())
    } else {
        Err(refused(
            "forbidden",
            format!("callers may only access their own {what} unless owner or chief"),
            "call it with your own session or an owner/chief session",
        ))
    }
}

fn to_value<T: serde::Serialize>(value: &T) -> Result<Value, BadgeError> {
    Ok(serde_json::to_value(value)?)
}

fn ok(value: Value, badge: Option<BadgeId>, session: Option<SessionId>) -> HandlerResult {
    Ok((value, badge, session))
}

fn caller_meta(caller: &Caller) -> (Option<BadgeId>, Option<SessionId>) {
    (Some(caller.badge.id), Some(caller.session.id))
}

/// Resolve an admin target badge id from id fields, or via `handle`.
fn target_badge_id(ctx: &Ctx<'_>, map: &Map<String, Value>) -> Result<BadgeId, BadgeError> {
    const ID_KEYS: &[&str] = &[
        "badge_id",
        "target_badge_id",
        "badgeId",
        "target_id",
        "id",
        "badge",
    ];
    if has_field(map, ID_KEYS) {
        return badge_id_field(map, ID_KEYS)
            .flatten()
            .ok_or_else(|| invalid_payload("badge_id", "field 'badge_id' must be a badge id"));
    }
    if let Some(handle) = string_field(map, &["handle", "target_handle"]) {
        let badge = ctx
            .store
            .get_badge_by_handle(&handle)?
            .ok_or_else(|| not_found("badge"))?;
        return Ok(badge.id);
    }
    Err(missing_field("badge_id"))
}

/// Resolve an optional self-or-privileged target badge id.
fn optional_self_target(
    caller: &Caller,
    map: &Map<String, Value>,
    what: &str,
) -> Result<BadgeId, BadgeError> {
    const ID_KEYS: &[&str] = &["badge_id", "target_badge_id", "badgeId", "id", "badge"];
    if !has_field(map, ID_KEYS) {
        return Ok(caller.badge.id);
    }
    let target = badge_id_field(map, ID_KEYS)
        .flatten()
        .ok_or_else(|| invalid_payload("badge_id", "field 'badge_id' must be a badge id"))?;
    ensure_self_or_privileged(caller, target, what)?;
    Ok(target)
}

pub(crate) fn dispatch_inner(ctx: &Ctx<'_>, op_name: &str, input: &Value) -> HandlerResult {
    let empty = Map::new();
    let map = input.as_object().unwrap_or(&empty);
    match op_name {
        // Public
        "badge-init" => public::badge_init(ctx, map),
        "passkey-challenge" => public::passkey_challenge(ctx),
        "join" => public::join(ctx, map),
        "check" => public::check(ctx, map),
        "device-start" => public::device_start(ctx),
        "device-poll" => public::device_poll(ctx, map),
        "sweep" => public::sweep(ctx),
        // Launcher
        "session-open" => launcher::launcher_open_session(ctx, map, false),
        "session-rejoin" => launcher::launcher_open_session(ctx, map, true),
        "launcher-crew-request" => launcher::launcher_crew_request(ctx, map),
        // Session
        "whoami" => session::whoami(ctx),
        "badge-show" => session::badge_show(ctx, map),
        "badge-list" => session::badge_list(ctx, map),
        "session-list" => session::session_list(ctx, map),
        "door-list" => session::door_list(ctx, map),
        "session-renew" => session::session_renew(ctx, map),
        "session-end" => session::session_end(ctx, map),
        "crew-request" => session::crew_request(ctx, map),
        "link" => session::link(ctx, map),
        "pool-free" => session::pool_free(ctx),
        "device-approve" => session::device_approve(ctx, map),
        // Admin
        "badge-issue" => admin::badge_issue(ctx, map),
        "door-grant" => admin::door_grant(ctx, map),
        "door-revoke" => admin::door_revoke(ctx, map),
        "badge-suspend" => admin::badge_suspend(ctx, map),
        "badge-reinstate" => admin::badge_reinstate(ctx, map),
        "badge-retire" => admin::badge_retire(ctx, map),
        "term-renew" => admin::term_renew(ctx, map),
        "limits-set" => admin::limits_set(ctx, map),
        "invite-mint" => admin::invite_mint(ctx, map),
        "invite-withdraw" => admin::invite_withdraw(ctx, map),
        "session-revoke" => admin::session_revoke(ctx, map),
        "launcher-register" => admin::launcher_register(ctx, map),
        "launcher-rotate" => admin::launcher_rotate(ctx, map),
        "audit" => admin::audit(ctx, map),
        "alerts" => admin::alerts(ctx, map),
        "pool-add" => admin::pool_add(ctx, map),
        _ => Err(refused(
            "unknown_operation",
            format!("operation '{op_name}' is not defined"),
            "use an operation from op_specs()",
        )),
    }
}
