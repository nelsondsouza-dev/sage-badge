//! Door grants, revocations, and per-badge door listings.

use rusqlite::params;
use rusqlite::Transaction;
use serde_json::json;

use crate::error::BadgeError;
use crate::store::badges::codec::service_str;
use crate::store::badges::helpers::{load_required_tx, refused, require_owner_chief};
use crate::store::badges::rows::{insert_door_tx, load_badge_tx, load_doors_tx};
use crate::store::badges::tx::{
    append_audit_tx, append_stream_tx, check_receipt_tx, save_receipt_tx, Audit,
};
use crate::store::BadgeStore;
use crate::types::{BadgeId, Door, DoorSpec, Scope, Service};

fn receipt_door(
    tx: &Transaction<'_>,
    command_id: Option<&str>,
) -> Result<Option<Door>, BadgeError> {
    if let Some(cmd) = command_id {
        if let Some(j) = check_receipt_tx(tx, cmd, "grant_door")? {
            return Ok(Some(serde_json::from_str(&j)?));
        }
    }
    Ok(None)
}

fn door_from_spec(target: BadgeId, spec: DoorSpec) -> Door {
    Door {
        badge: target,
        service: spec.service,
        scope: spec.scope,
        right: spec.right,
        max_live: spec.max_live,
    }
}

fn delete_door(
    tx: &Transaction<'_>,
    target: BadgeId,
    service: Service,
    scope: &Scope,
    right: &str,
) -> Result<usize, BadgeError> {
    let scope_json = serde_json::to_string(scope)?;
    Ok(tx.execute(
        "DELETE FROM doors WHERE badge_id=?1 AND service=?2 AND scope_json=?3 AND right_name=?4",
        params![
            target.0.to_string(),
            service_str(service),
            scope_json,
            right
        ],
    )?)
}

impl BadgeStore {
    pub fn grant_door(
        &self,
        actor: BadgeId,
        target: BadgeId,
        spec: DoorSpec,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Door, BadgeError> {
        self.with_immediate_tx(|tx, catalogue, _pool| {
            if let Some(door) = receipt_door(tx, command_id)? {
                return Ok(door);
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let target_b = load_required_tx(tx, target)?;
            catalogue
                .validate_grant(target_b.kind, target_b.audience, &spec)
                .map_err(BadgeError::Refused)?;
            insert_door_tx(tx, target, &spec)?;
            let door = door_from_spec(target, spec);
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "grant_door",
                &target.0.to_string(),
                "granted",
            )?;
            append_stream_tx(
                tx,
                now,
                "door.granted",
                target,
                &serde_json::to_value(&door).unwrap_or(serde_json::Value::Null),
            )?;
            if let Some(c) = command_id {
                save_receipt_tx(tx, c, "grant_door", &serde_json::to_string(&door)?, now)?;
            }
            Ok(door)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "public store contract fixes the argument list"
    )]
    pub fn revoke_door(
        &self,
        actor: BadgeId,
        target: BadgeId,
        service: Service,
        scope: &Scope,
        right: &str,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<(), BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            if let Some(cmd) = command_id {
                if check_receipt_tx(tx, cmd, "revoke_door")?.is_some() {
                    return Ok(());
                }
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let _target_b = load_required_tx(tx, target)?;
            if delete_door(tx, target, service, scope, right)? == 0 {
                return Err(refused(
                    "door_not_found",
                    "door not found for target badge",
                    "grant the door before revoking it",
                ));
            }
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "revoke_door",
                &target.0.to_string(),
                "revoked",
            )?;
            let payload = json!({
                "badge": target.0.to_string(),
                "service": service_str(service),
                "scope": scope,
                "right": right
            });
            append_stream_tx(tx, now, "door.revoked", target, &payload)?;
            if let Some(c) = command_id {
                save_receipt_tx(tx, c, "revoke_door", "null", now)?;
            }
            Ok(())
        })
    }

    pub fn list_doors(&self, badge: BadgeId) -> Result<Vec<Door>, BadgeError> {
        self.with_immediate_tx(|tx, catalogue, _| {
            let Some(b) = load_badge_tx(tx, badge)? else {
                return Err(refused(
                    "badge_not_found",
                    format!("badge {} not found", badge.0),
                    "use an existing badge id",
                ));
            };
            load_doors_tx(tx, catalogue, &b)
        })
    }
}
