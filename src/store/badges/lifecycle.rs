//! Badge lifecycle mutations: suspend, reinstate, retire, renew, and limits.

use rusqlite::{params, Transaction};

use crate::error::BadgeError;
use crate::machines::{badge_next, BadgeEvent};
use crate::store::badges::helpers::{
    badge_payload, load_required_tx, reason_payload, receipt_badge, refused, require_active,
    require_owner_chief, revoke_live_sessions_tx, save_badge_receipt, update_badge_life_tx,
};
use crate::store::badges::tx::{append_audit_tx, append_stream_tx, Audit};
use crate::store::BadgeStore;
use crate::types::{Badge, BadgeId, BadgeLife, Kind, Limits, Term};

fn authorize_retire(actor_b: &Badge, target_b: &Badge) -> Result<(), BadgeError> {
    if target_b.kind == Kind::Owner {
        return Err(refused(
            "OwnerNeverLockedOut",
            "the owner badge may never be retired",
            "retire a non-owner badge",
        ));
    }
    let authorized = match actor_b.kind {
        Kind::Owner => true,
        Kind::Chief => target_b.kind != Kind::Chief,
        _ => target_b.requested_by == Some(actor_b.id),
    };
    if !authorized {
        return Err(refused(
            "forbidden_actor",
            format!("badge {} may not retire this badge", actor_b.handle),
            "use the owner, a chief, or the requesting badge",
        ));
    }
    Ok(())
}

fn ensure_no_managed_badges(
    tx: &Transaction<'_>,
    target: BadgeId,
    handle: &str,
) -> Result<(), BadgeError> {
    let managing: i64 = tx.query_row(
        "SELECT COUNT(*) FROM badges WHERE manager=?1 AND life IN ('active','suspended')",
        params![target.0.to_string()],
        |r| r.get(0),
    )?;
    if managing > 0 {
        return Err(refused(
            "badge_manages_active_badges",
            format!("badge {handle} manages {managing} active/suspended badges"),
            "retire or reassign its managed badges first",
        ));
    }
    Ok(())
}

fn check_set_limits_actor(actor_b: &Badge, target_b: &Badge) -> Result<(), BadgeError> {
    let allowed = match actor_b.kind {
        Kind::Owner => matches!(
            target_b.kind,
            Kind::Chief | Kind::Session | Kind::Manager | Kind::Member
        ),
        Kind::Chief => matches!(target_b.kind, Kind::Manager | Kind::Member),
        _ => false,
    };
    if !allowed {
        return Err(refused(
            "forbidden_actor",
            format!(
                "badge {} may not set limits on a {:?} badge",
                actor_b.handle, target_b.kind
            ),
            "use the owner for chief/session/manager/member or the chief for manager/member",
        ));
    }
    Ok(())
}

impl BadgeStore {
    pub fn suspend_badge(
        &self,
        actor: BadgeId,
        target: BadgeId,
        reason: &str,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, _, _| {
            if let Some(b) = receipt_badge(tx, command_id, "suspend_badge")? {
                return Ok(b);
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let mut target_b = load_required_tx(tx, target)?;
            if target_b.kind == Kind::Owner {
                return Err(refused(
                    "OwnerNeverLockedOut",
                    "the owner badge may never be suspended",
                    "suspend a non-owner badge",
                ));
            }
            if target_b.kind == Kind::Chief && actor_b.kind != Kind::Owner {
                return Err(refused(
                    "forbidden_actor",
                    "only the owner may suspend a chief badge",
                    "use the owner badge to suspend a chief",
                ));
            }
            let next =
                badge_next(target_b.life, BadgeEvent::Suspend).map_err(BadgeError::Refused)?;
            update_badge_life_tx(tx, target, next)?;
            revoke_live_sessions_tx(tx, target)?;
            target_b.life = next;
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "suspend_badge",
                &target.0.to_string(),
                "suspended",
            )?;
            append_stream_tx(
                tx,
                now,
                "badge.suspended",
                target,
                &reason_payload(&target_b, reason),
            )?;
            save_badge_receipt(tx, command_id, "suspend_badge", &target_b, now)?;
            Ok(target_b)
        })
    }

    pub fn reinstate_badge(
        &self,
        actor: BadgeId,
        target: BadgeId,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, _, _| {
            if let Some(b) = receipt_badge(tx, command_id, "reinstate_badge")? {
                return Ok(b);
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let mut target_b = load_required_tx(tx, target)?;
            let next =
                badge_next(target_b.life, BadgeEvent::Reinstate).map_err(BadgeError::Refused)?;
            update_badge_life_tx(tx, target, next)?;
            target_b.life = next;
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "reinstate_badge",
                &target.0.to_string(),
                "active",
            )?;
            append_stream_tx(
                tx,
                now,
                "badge.reinstated",
                target,
                &badge_payload(&target_b),
            )?;
            save_badge_receipt(tx, command_id, "reinstate_badge", &target_b, now)?;
            Ok(target_b)
        })
    }

    pub fn retire_badge(
        &self,
        actor: BadgeId,
        target: BadgeId,
        reason: &str,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, _, _| {
            if let Some(b) = receipt_badge(tx, command_id, "retire_badge")? {
                return Ok(b);
            }
            let actor_b = load_required_tx(tx, actor)?;
            require_active(&actor_b, now)?;
            let mut target_b = load_required_tx(tx, target)?;
            authorize_retire(&actor_b, &target_b)?;
            ensure_no_managed_badges(tx, target, &target_b.handle)?;
            let next =
                badge_next(target_b.life, BadgeEvent::Retire).map_err(BadgeError::Refused)?;
            update_badge_life_tx(tx, target, next)?;
            revoke_live_sessions_tx(tx, target)?;
            target_b.life = next;
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "retire_badge",
                &target.0.to_string(),
                "retired",
            )?;
            append_stream_tx(
                tx,
                now,
                "badge.retired",
                target,
                &reason_payload(&target_b, reason),
            )?;
            save_badge_receipt(tx, command_id, "retire_badge", &target_b, now)?;
            Ok(target_b)
        })
    }

    pub fn renew_term(
        &self,
        actor: BadgeId,
        target: BadgeId,
        until_ms: i64,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, _, _| {
            if let Some(b) = receipt_badge(tx, command_id, "renew_term")? {
                return Ok(b);
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let mut target_b = load_required_tx(tx, target)?;
            if target_b.life != BadgeLife::Active {
                return Err(refused(
                    "badge_not_active",
                    format!("badge {} is not active", target_b.handle),
                    "renew the term of an active badge",
                ));
            }
            if !matches!(target_b.term, Term::Until { .. }) {
                return Err(refused(
                    "badge_not_time_boxed",
                    format!("badge {} has a standing term", target_b.handle),
                    "renew the term of a time-boxed badge",
                ));
            }
            if until_ms <= now {
                return Err(refused(
                    "invalid_until",
                    format!("until {until_ms} is not after now {now}"),
                    "supply a future until timestamp",
                ));
            }
            target_b.term = Term::Until { until: until_ms };
            tx.execute(
                "UPDATE badges SET term_json=?1 WHERE id=?2",
                params![serde_json::to_string(&target_b.term)?, target.0.to_string()],
            )?;
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "renew_term",
                &target.0.to_string(),
                "renewed",
            )?;
            append_stream_tx(
                tx,
                now,
                "badge.term_renewed",
                target,
                &badge_payload(&target_b),
            )?;
            save_badge_receipt(tx, command_id, "renew_term", &target_b, now)?;
            Ok(target_b)
        })
    }

    pub fn set_limits(
        &self,
        actor: BadgeId,
        target: BadgeId,
        limits: Limits,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, _, _| {
            if let Some(b) = receipt_badge(tx, command_id, "set_limits")? {
                return Ok(b);
            }
            let actor_b = load_required_tx(tx, actor)?;
            require_active(&actor_b, now)?;
            let mut target_b = load_required_tx(tx, target)?;
            check_set_limits_actor(&actor_b, &target_b)?;
            if limits.max_sessions == 0 {
                return Err(refused(
                    "invalid_limits",
                    "limits.max_sessions must be at least 1",
                    "set limits.max_sessions to 1 or more",
                ));
            }
            target_b.limits = limits;
            tx.execute(
                "UPDATE badges SET limits_json=?1 WHERE id=?2",
                params![serde_json::to_string(&limits)?, target.0.to_string()],
            )?;
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "set_limits",
                &target.0.to_string(),
                "updated",
            )?;
            append_stream_tx(
                tx,
                now,
                "badge.limits_updated",
                target,
                &badge_payload(&target_b),
            )?;
            save_badge_receipt(tx, command_id, "set_limits", &target_b, now)?;
            Ok(target_b)
        })
    }
}
