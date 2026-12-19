//! Session-authenticated operations.

use std::net::IpAddr;

use serde_json::{json, Map, Value};

use super::{
    caller_meta, ok, optional_self_target, require_owner, require_session, to_value, Ctx,
    HandlerResult,
};
use crate::error::{BadgeError, Refusal};
use crate::ops::parse::{
    badge_ids_field, bool_field, fingerprint_field, get, has_field, i64_field, invalid_payload,
    missing_field, not_found, parse_crew_req, refused, required_i64, required_string,
    service_field, string_field,
};
use crate::passkey::PeerContext;
use crate::secret::Secret;
use crate::types::{SessionId, SessionVia, MAX_SESSION_TTL_MS};

pub(super) fn whoami(ctx: &Ctx<'_>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let sessions = ctx
        .store
        .list_sessions(Some(caller.badge.id), true, ctx.now_ms)?;
    let value = json!({
        "badge": to_value(&caller.badge)?,
        "session": to_value(&caller.session)?,
        "sessions": to_value(&sessions)?,
        "doors": to_value(&caller.doors)?,
    });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

pub(super) fn badge_show(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let privileged = caller.badge.kind.is_privileged();
    let badge = if let Some(handle) = string_field(map, &["handle"]) {
        if !privileged && handle != caller.badge.handle {
            return Err(refused(
                "forbidden",
                "callers may only show their own badge unless owner or chief",
                "call it with your own handle or an owner/chief session",
            ));
        }
        ctx.store
            .get_badge_by_handle(&handle)?
            .ok_or_else(|| not_found("badge"))?
    } else {
        let target = optional_self_target(&caller, map, "badge")?;
        if target == caller.badge.id {
            caller.badge.clone()
        } else {
            ctx.store
                .get_badge(target)?
                .ok_or_else(|| not_found("badge"))?
        }
    };
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn badge_list(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    const ID_LIST_KEYS: &[&str] = &["ids", "badge_ids", "badgeIds"];
    if has_field(map, ID_LIST_KEYS) && badge_ids_field(map, ID_LIST_KEYS).is_none() {
        return Err(invalid_payload(
            "ids",
            "field 'ids' must be an array of badge ids",
        ));
    }
    let ids = badge_ids_field(map, ID_LIST_KEYS);
    let project = string_field(map, &["project"]);
    let badges = if caller.badge.kind.is_privileged() {
        ctx.store.list_badges(ids.as_deref(), project.as_deref())?
    } else {
        if let Some(requested) = &ids {
            if requested.iter().any(|id| *id != caller.badge.id) {
                return Err(refused(
                    "forbidden",
                    "callers may only list their own badge unless owner or chief",
                    "call it with your own badge id list or an owner/chief session",
                ));
            }
        }
        let own = vec![caller.badge.id];
        ctx.store.list_badges(Some(&own), project.as_deref())?
    };
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badges": to_value(&badges)? }), b, s)
}

pub(super) fn session_list(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let target = optional_self_target(&caller, map, "sessions")?;
    let only_live = bool_field(map, &["only_live", "onlyLive", "live"]).unwrap_or(false);
    let sessions = ctx
        .store
        .list_sessions(Some(target), only_live, ctx.now_ms)?;
    let (b, s) = caller_meta(&caller);
    ok(
        json!({ "sessions": to_value(&sessions)?, "badge_id": to_value(&target)? }),
        b,
        s,
    )
}

pub(super) fn door_list(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let target = optional_self_target(&caller, map, "doors")?;
    let doors = ctx.store.list_doors(target)?;
    let (b, s) = caller_meta(&caller);
    ok(
        json!({ "doors": to_value(&doors)?, "badge_id": to_value(&target)? }),
        b,
        s,
    )
}

pub(super) fn session_renew(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let renew_length_ms = required_i64(
        map,
        &["renew_length_ms", "renewLengthMs", "renew_ms", "ttl_ms"],
    )?;
    let session = ctx.store.renew_session(
        caller.session.id,
        ctx.fp(),
        renew_length_ms,
        ctx.on_owner_device(),
        ctx.now_ms,
    )?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "session": to_value(&session)? }), b, s)
}

fn parse_session_id(map: &Map<String, Value>) -> Option<SessionId> {
    const ID_KEYS: &[&str] = &["session_id", "sessionId", "id"];
    get(map, ID_KEYS)
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .map(SessionId)
}

pub(super) fn session_end(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    const ID_KEYS: &[&str] = &["session_id", "sessionId", "id"];
    let target = if has_field(map, ID_KEYS) {
        let parsed = parse_session_id(map).ok_or_else(|| {
            invalid_payload("session_id", "field 'session_id' must be a session id")
        })?;
        if parsed != caller.session.id && !caller.badge.kind.is_privileged() {
            return Err(refused(
                "forbidden",
                "callers may only end their own session unless owner or chief",
                "end your own session or call it with an owner/chief session",
            ));
        }
        parsed
    } else {
        caller.session.id
    };
    let ended = ctx.store.end_session(target, ctx.now_ms)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "session": to_value(&ended)? }), b, s)
}

pub(super) fn crew_request(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let req = parse_crew_req(map, ctx.fp(), ctx.now_ms)?;
    let (badge, session, credential) =
        ctx.store
            .crew_request(caller.badge.id, req, ctx.now_ms, ctx.command_id)?;
    let value = json!({
        "badge": to_value(&badge)?,
        "session": to_value(&session)?,
        "credential": credential.expose(),
    });
    ok(value, Some(badge.id), Some(session.id))
}

pub(super) fn link(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    // Finding #1: owner and chief can never use link sign-in.
    if caller.badge.kind.is_privileged() {
        return Err(refused(
            "link_forbidden",
            "owner and chief badges cannot use link sign-in",
            "owner sessions open via the passkey device flow and chief via its launcher",
        ));
    }
    let service = service_field(map, &["service"]).ok_or_else(|| {
        if has_field(map, &["service"]) {
            invalid_payload("service", "field 'service' must name a known service")
        } else {
            missing_field("service")
        }
    })?;
    let renew_length_ms = i64_field(map, &["renew_length_ms", "renewLengthMs", "renew_ms"])
        .unwrap_or(MAX_SESSION_TTL_MS);
    let fp = fingerprint_field(map, &["target_fingerprint", "fingerprint"], ctx.fp());
    let (session, credential) = ctx.store.open_session(
        caller.badge.id,
        SessionVia::Link,
        fp,
        renew_length_ms,
        false,
        None,
        ctx.now_ms,
    )?;
    let value = json!({
        "credential": credential.expose(),
        "code": credential.expose(),
        "session": to_value(&session)?,
        "expires_at": session.until,
        "badge_id": to_value(&caller.badge.id)?,
        "service": to_value(&service)?,
    });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

pub(super) fn pool_free(ctx: &Ctx<'_>) -> HandlerResult {
    let caller = require_session(ctx)?;
    let entries = ctx.store.pool_free()?;
    let entries_value = to_value(&entries)?;
    let value = json!({
        "entries": entries_value.clone(),
        "free": entries_value,
    });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

pub(super) fn device_approve(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_session(ctx)?;
    require_owner(&caller)?;
    // Passkey verification is part of authentication: it runs before the
    // domain payload (`user_code`) is parsed.
    let synthesized = PeerContext {
        remote_ip: IpAddr::from([127, 0, 0, 1]),
        tailnet_login: None,
        user_agent: None,
    };
    let peer = ctx.auth.peer.as_ref().unwrap_or(&synthesized);
    let assertion = ctx.passkey_assertion(map);
    ctx.passkey
        .verify_owner_assertion(
            peer,
            assertion
                .as_ref()
                .ok_or_else(assertion_required)
                .map_err(BadgeError::Refused)?,
            ctx.now_ms,
        )
        .map_err(BadgeError::Refused)?;
    let user_code = required_string(map, &["user_code", "userCode", "code", "device_code"])?;
    let presented = Secret::new(user_code);
    let device_id = ctx
        .store
        .approve_device_code(&presented, caller.badge.id, true, ctx.now_ms)?;
    let (b, s) = caller_meta(&caller);
    ok(
        json!({
            "device_id": device_id,
            "approved": true,
            "status": "approved",
        }),
        b,
        s,
    )
}

fn assertion_required() -> Refusal {
    Refusal::new(
        "passkey_assertion_required",
        "a signed passkey assertion is required to approve an owner device",
        "complete the passkey ceremony and retry with a signed assertion",
    )
}
