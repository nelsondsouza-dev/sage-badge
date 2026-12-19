//! Launcher-authenticated operations.

use serde_json::{json, Map, Value};

use super::{launcher_secret, ok, to_value, Ctx, HandlerResult};
use crate::ops::parse::{
    badge_id_field, fingerprint_field, has_field, invalid_payload, kind_field, missing_field,
    not_found, parse_crew_req, required_i64,
};
use crate::types::SessionVia;

pub(super) fn launcher_open_session(
    ctx: &Ctx<'_>,
    map: &Map<String, Value>,
    rejoin: bool,
) -> HandlerResult {
    // Presence of the launcher credential is checked before domain parsing.
    let secret = launcher_secret(ctx.auth)?;
    const ID_KEYS: &[&str] = &["badge_id", "target_badge_id", "badgeId", "badge", "id"];
    let badge_id = badge_id_field(map, ID_KEYS).flatten().ok_or_else(|| {
        if has_field(map, ID_KEYS) {
            invalid_payload("badge_id", "field 'badge_id' must be a badge id")
        } else {
            missing_field("badge_id")
        }
    })?;
    let target = ctx
        .store
        .get_badge(badge_id)?
        .ok_or_else(|| not_found("badge"))?;
    // Verify the launcher against the target kind before parsing the rest.
    let launcher_name = ctx.store.verify_launcher(secret, target.kind)?;
    let renew_length_ms = required_i64(
        map,
        &["renew_length_ms", "renewLengthMs", "renew_ms", "ttl_ms"],
    )?;
    let fp = fingerprint_field(map, &["target_fingerprint", "fingerprint"], ctx.fp());
    let (session, credential) = if rejoin {
        ctx.store.rejoin_session(
            badge_id,
            SessionVia::Launcher,
            fp,
            renew_length_ms,
            Some(&launcher_name),
            ctx.now_ms,
        )?
    } else {
        ctx.store.open_session(
            badge_id,
            SessionVia::Launcher,
            fp,
            renew_length_ms,
            ctx.on_owner_device(),
            Some(&launcher_name),
            ctx.now_ms,
        )?
    };
    let value = json!({
        "badge_id": to_value(&badge_id)?,
        "session": to_value(&session)?,
        "credential": credential.expose(),
        "launcher": launcher_name,
    });
    ok(value, Some(badge_id), Some(session.id))
}

pub(super) fn launcher_crew_request(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let secret = launcher_secret(ctx.auth)?;
    // The requested kind scopes the launcher credential, so it is the one
    // field parsed before verification.
    let kind = kind_field(map, &["kind"]).ok_or_else(|| missing_field("kind"))?;
    let launcher_name = ctx.store.verify_launcher(secret, kind)?;
    const REQ_KEYS: &[&str] = &[
        "requester_badge_id",
        "requester_id",
        "requester",
        "manager_id",
        "badge_id",
    ];
    let requester = match badge_id_field(map, REQ_KEYS).flatten() {
        Some(requester) => requester,
        None => {
            if has_field(map, REQ_KEYS) {
                return Err(invalid_payload(
                    "requester_badge_id",
                    "field 'requester_badge_id' must be a badge id",
                ));
            }
            // A launcher may itself be modelled as a badge handle; only then
            // is the missing requester recoverable without guessing.
            match ctx.store.get_badge_by_handle(&launcher_name)? {
                Some(badge) => badge.id,
                None => return Err(missing_field("requester_badge_id")),
            }
        }
    };
    let req = parse_crew_req(map, ctx.fp(), ctx.now_ms)?;
    let (badge, session, credential) =
        ctx.store
            .crew_request(requester, req, ctx.now_ms, ctx.command_id)?;
    let value = json!({
        "badge": to_value(&badge)?,
        "session": to_value(&session)?,
        "credential": credential.expose(),
    });
    ok(value, Some(badge.id), Some(session.id))
}
