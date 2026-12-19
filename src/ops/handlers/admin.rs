//! Admin operations (owner or chief session; owner-only checks live in the
//! handler).

use serde_json::{json, Map, Value};

use super::{
    caller_meta, ok, require_admin_caller, require_owner, target_badge_id, to_value, Ctx,
    HandlerResult,
};
use crate::ops::parse::{
    get, has_field, i64_field, invalid_payload, missing_field, parse_allowed_kinds,
    parse_door_spec, parse_door_spec_value, parse_invite_offer, parse_issue_badge_req,
    parse_limits, parse_pool_entry, parse_term_value, required_i64, required_string, scope_field,
    service_field, string_field,
};
use crate::types::{SessionId, DEFAULT_INVITE_TTL_MS};

pub(super) fn badge_issue(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let req = parse_issue_badge_req(map, ctx.fp(), ctx.now_ms)?;
    let badge = ctx
        .store
        .issue_badge(caller.badge.id, req, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn door_grant(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let spec = if let Some(door_value) = get(map, &["door", "spec", "grant"]) {
        parse_door_spec_value(door_value)?
    } else {
        parse_door_spec(map)?
    };
    let door = ctx
        .store
        .grant_door(caller.badge.id, target, spec, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(
        json!({ "door": to_value(&door)?, "badge_id": to_value(&target)? }),
        b,
        s,
    )
}

pub(super) fn door_revoke(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let (service, scope, right) = if let Some(door_value) = get(map, &["door", "spec"]) {
        let spec_map = door_value
            .as_object()
            .ok_or_else(|| invalid_payload("door", "field 'door' must be an object"))?;
        let spec = parse_door_spec(spec_map)?;
        (spec.service, spec.scope, spec.right)
    } else {
        let service = service_field(map, &["service"]).ok_or_else(|| {
            if has_field(map, &["service"]) {
                invalid_payload("service", "field 'service' must name a known service")
            } else {
                missing_field("service")
            }
        })?;
        let scope = scope_field(map, &["scope"]).ok_or_else(|| missing_field("scope"))?;
        let right = required_string(map, &["right"])?;
        (service, scope, right)
    };
    ctx.store.revoke_door(
        caller.badge.id,
        target,
        service,
        &scope,
        &right,
        ctx.now_ms,
        ctx.command_id,
    )?;
    let (b, s) = caller_meta(&caller);
    ok(
        json!({ "revoked": true, "badge_id": to_value(&target)? }),
        b,
        s,
    )
}

pub(super) fn badge_suspend(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let reason = string_field(map, &["reason"]).unwrap_or_else(|| "suspended".to_string());
    let badge =
        ctx.store
            .suspend_badge(caller.badge.id, target, &reason, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn badge_reinstate(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let badge = ctx
        .store
        .reinstate_badge(caller.badge.id, target, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn badge_retire(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = super::require_session(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let reason = string_field(map, &["reason"]).unwrap_or_else(|| "retired".to_string());
    let badge =
        ctx.store
            .retire_badge(caller.badge.id, target, &reason, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn term_renew(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let until_ms = if let Some(term_value) = get(map, &["term", "new_term"]) {
        match parse_term_value(term_value) {
            Some(crate::types::Term::Until { until }) => until,
            _ => {
                return Err(invalid_payload(
                    "until_ms",
                    "field 'until_ms' must be a timestamp in milliseconds",
                ));
            }
        }
    } else {
        required_i64(
            map,
            &["until_ms", "untilMs", "until", "term_until", "new_until_ms"],
        )?
    };
    let badge = ctx.store.renew_term(
        caller.badge.id,
        target,
        until_ms,
        ctx.now_ms,
        ctx.command_id,
    )?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn limits_set(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let target = target_badge_id(ctx, map)?;
    let limits = parse_limits(map).ok_or_else(|| missing_field("limits"))?;
    let badge =
        ctx.store
            .set_limits(caller.badge.id, target, limits, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "badge": to_value(&badge)? }), b, s)
}

pub(super) fn invite_mint(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let offer = parse_invite_offer(map, ctx.now_ms)?;
    let ttl_ms = i64_field(map, &["ttl_ms", "ttlMs", "ttl", "expires_in_ms"])
        .unwrap_or(DEFAULT_INVITE_TTL_MS);
    let (invite_id, code, expires_at) =
        ctx.store
            .mint_invite(caller.badge.id, offer, ttl_ms, ctx.now_ms, ctx.command_id)?;
    let value = json!({
        "invite_id": invite_id,
        "id": invite_id,
        "code": code.expose(),
        "expires_at": expires_at,
    });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

pub(super) fn invite_withdraw(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let invite_id = required_string(map, &["invite_id", "inviteId", "id", "invite"])?;
    ctx.store
        .withdraw_invite(caller.badge.id, &invite_id, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "withdrawn": true, "invite_id": invite_id }), b, s)
}

pub(super) fn session_revoke(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    const ID_KEYS: &[&str] = &["session_id", "sessionId", "id"];
    let session_id = get(map, ID_KEYS)
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .map(SessionId)
        .ok_or_else(|| {
            if has_field(map, ID_KEYS) {
                invalid_payload("session_id", "field 'session_id' must be a session id")
            } else {
                missing_field("session_id")
            }
        })?;
    let session =
        ctx.store
            .revoke_session(caller.badge.id, session_id, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "session": to_value(&session)? }), b, s)
}

pub(super) fn launcher_register(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let name = required_string(map, &["name", "launcher", "launcher_name"])?;
    let allowed_kinds = parse_allowed_kinds(map)?;
    let credential = ctx.store.register_launcher(
        caller.badge.id,
        &name,
        allowed_kinds,
        ctx.now_ms,
        ctx.command_id,
    )?;
    let value = json!({
        "name": name,
        "launcher": name,
        "credential": credential.expose(),
    });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

pub(super) fn launcher_rotate(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    require_owner(&caller)?;
    let name = required_string(map, &["name", "launcher", "launcher_name"])?;
    let credential =
        ctx.store
            .rotate_launcher(caller.badge.id, &name, ctx.now_ms, ctx.command_id)?;
    let value = json!({
        "name": name,
        "launcher": name,
        "credential": credential.expose(),
    });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

fn parse_after_limit(map: &Map<String, Value>) -> (i64, usize) {
    let after_seq =
        i64_field(map, &["after_seq", "afterSeq", "after", "seq", "since"]).unwrap_or(0);
    let limit_raw = i64_field(map, &["limit", "count", "page_size"]).unwrap_or(100);
    let limit = usize::try_from(limit_raw.max(0)).unwrap_or(0);
    (after_seq, limit)
}

pub(super) fn audit(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let (after_seq, limit) = parse_after_limit(map);
    let events = ctx.store.list_audit(after_seq, limit)?;
    let events_value = to_value(&events)?;
    let value = json!({ "events": events_value.clone(), "audit": events_value });
    let (b, s) = caller_meta(&caller);
    ok(value, b, s)
}

pub(super) fn alerts(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let (after_seq, limit) = parse_after_limit(map);
    let alerts = ctx.store.list_alerts(after_seq, limit)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "alerts": to_value(&alerts)? }), b, s)
}

pub(super) fn pool_add(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let caller = require_admin_caller(ctx)?;
    let entry = parse_pool_entry(map)?;
    let added = ctx
        .store
        .pool_add(caller.badge.id, entry, ctx.now_ms, ctx.command_id)?;
    let (b, s) = caller_meta(&caller);
    ok(json!({ "entry": to_value(&added)? }), b, s)
}
