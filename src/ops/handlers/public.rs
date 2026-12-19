//! Public operations: no session credential required (except `check`,
//! which authenticates a session credential before payload validation).

use serde_json::{json, Map, Value};

use super::{ok, session_secret, to_value, Ctx, HandlerResult};
use crate::error::BadgeError;
use crate::ops::parse::{
    has_field, i64_field, invalid_payload, missing_field, refused, required_string, service_field,
};
use crate::secret::Secret;
use crate::types::Service;

pub(super) fn badge_init(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let presented = ctx.init_token(map).map(Secret::new);
    let authorized = ctx
        .setup_gate
        .verify(presented.as_ref().map(Secret::expose));
    if !authorized {
        return Err(setup_token_required());
    }
    let handle = required_string(map, &["handle"])?;
    let name = required_string(map, &["name"])?;
    let badge = ctx
        .store
        .init_owner(&handle, &name, ctx.now_ms, ctx.command_id)?;
    ctx.setup_gate.consume();
    let meta = Some(badge.id);
    ok(json!({ "badge": to_value(&badge)? }), meta, None)
}

fn setup_token_required() -> BadgeError {
    refused(
        "setup_token_required",
        "owner initialization requires the one-time setup token",
        "supply SAGE_BADGE_INIT_TOKEN in the x-badge-init-token header or setup_token field",
    )
}

pub(super) fn passkey_challenge(ctx: &Ctx<'_>) -> HandlerResult {
    let challenge = ctx
        .passkey
        .issue_challenge(ctx.now_ms)
        .map_err(BadgeError::Refused)?;
    let ttl_ms = crate::passkey_store::PASSKEY_CHALLENGE_TTL_MS;
    ok(
        json!({ "challenge": challenge, "ttl_ms": ttl_ms }),
        None,
        None,
    )
}

pub(super) fn join(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let code = required_string(map, &["code", "invite_code", "credential"])?;
    let presented = Secret::new(code);
    let (badge, session, credential) =
        ctx.store
            .redeem_invite(&presented, ctx.fp().clone(), ctx.now_ms)?;
    let value = json!({
        "badge": to_value(&badge)?,
        "session": to_value(&session)?,
        "credential": credential.expose(),
    });
    ok(value, Some(badge.id), Some(session.id))
}

pub(super) fn check(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    // Authenticate before validating the domain payload (`service`).
    let secret = session_secret(ctx.auth)?;
    let has_service = has_field(map, &["service"]);
    let parsed_service = service_field(map, &["service"]);
    let service = parsed_service.unwrap_or(Service::Commons);
    let outcome =
        ctx.store
            .check_credential(secret, ctx.fp(), service, ctx.on_owner_device(), ctx.now_ms)?;
    if !has_service {
        return Err(missing_field("service"));
    }
    if parsed_service.is_none() {
        return Err(invalid_payload(
            "service",
            "field 'service' must name a known service",
        ));
    }
    let value = json!({
        "badge": to_value(&outcome.badge)?,
        "session": to_value(&outcome.session)?,
        "doors": to_value(&outcome.doors)?,
    });
    ok(value, Some(outcome.badge.id), Some(outcome.session.id))
}

pub(super) fn device_start(ctx: &Ctx<'_>) -> HandlerResult {
    let (device_id, user_code, expires_at) =
        ctx.store.start_device_code(ctx.fp().clone(), ctx.now_ms)?;
    let value = json!({
        "device_id": device_id,
        "user_code": user_code.expose(),
        "expires_at": expires_at,
        "status": "pending",
    });
    ok(value, None, None)
}

pub(super) fn device_poll(ctx: &Ctx<'_>, map: &Map<String, Value>) -> HandlerResult {
    let device_id = required_string(map, &["device_id", "deviceId", "id", "device"])?;
    let renew_length_ms =
        i64_field(map, &["renew_length_ms", "renewLengthMs", "renew_ms"]).unwrap_or(60 * 60 * 1000);
    match ctx
        .store
        .poll_device_code(&device_id, ctx.fp(), renew_length_ms, ctx.now_ms)?
    {
        None => ok(
            json!({
                "device_id": device_id,
                "status": "pending",
                "pending": true,
                "approved": false,
                "session": Value::Null,
                "credential": Value::Null,
            }),
            None,
            None,
        ),
        Some((session, credential)) => {
            let value = json!({
                "device_id": device_id,
                "status": "approved",
                "pending": false,
                "approved": true,
                "session": to_value(&session)?,
                "credential": credential.expose(),
            });
            ok(value, Some(session.badge), Some(session.id))
        }
    }
}

pub(super) fn sweep(ctx: &Ctx<'_>) -> HandlerResult {
    let report = ctx.store.sweep_expired(ctx.now_ms)?;
    ok(to_value(&report)?, None, None)
}
