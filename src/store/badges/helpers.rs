//! Shared guards, payloads, receipts, and handle resolution for badge writes.

use std::collections::HashSet;

use rusqlite::{params, Transaction};
use serde_json::{json, Value};

use crate::error::BadgeError;
use crate::machines::{badge_next, is_badge_valid, BadgeEvent};
use crate::pool::{NamePool, PoolEntry};
use crate::store::badges::rows::load_badge_tx;
use crate::store::badges::tx::{check_receipt_tx, save_receipt_tx};
use crate::types::{Badge, BadgeId, BadgeLife, Kind};

pub(crate) use crate::store::badges::codec::refused;

pub(crate) fn load_required_tx(tx: &Transaction<'_>, id: BadgeId) -> Result<Badge, BadgeError> {
    load_badge_tx(tx, id)?.ok_or_else(|| {
        refused(
            "badge_not_found",
            format!("badge {} not found", id.0),
            "use an existing badge id",
        )
    })
}

pub(crate) fn require_active(b: &Badge, now: i64) -> Result<(), BadgeError> {
    if !is_badge_valid(b.life, b.term, now) {
        return Err(refused(
            "badge_not_active",
            format!("badge {} is not active", b.handle),
            "use an active badge",
        ));
    }
    Ok(())
}

pub(crate) fn require_owner_chief(
    tx: &Transaction<'_>,
    actor: BadgeId,
    now: i64,
) -> Result<Badge, BadgeError> {
    let a = load_required_tx(tx, actor)?;
    require_active(&a, now)?;
    if !matches!(a.kind, Kind::Owner | Kind::Chief) {
        return Err(refused(
            "forbidden_actor",
            format!("badge {} may not perform this operation", a.handle),
            "use an owner or chief badge",
        ));
    }
    Ok(a)
}

pub(crate) fn issue_life() -> Result<BadgeLife, BadgeError> {
    badge_next(BadgeLife::None, BadgeEvent::Issue).map_err(BadgeError::Refused)
}

pub(crate) fn badge_payload(b: &Badge) -> Value {
    serde_json::to_value(b).unwrap_or(Value::Null)
}

pub(crate) fn payload_with(b: &Badge, extra: &[(&str, Value)]) -> Value {
    let mut v = badge_payload(b);
    if let Value::Object(map) = &mut v {
        for (k, val) in extra {
            map.insert((*k).to_string(), val.clone());
        }
    }
    v
}

pub(crate) fn save_badge_receipt(
    tx: &Transaction<'_>,
    cmd: Option<&str>,
    op: &str,
    badge: &Badge,
    now: i64,
) -> Result<(), BadgeError> {
    if let Some(c) = cmd {
        save_receipt_tx(tx, c, op, &serde_json::to_string(badge)?, now)?;
    }
    Ok(())
}

pub(crate) fn receipt_badge(
    tx: &Transaction<'_>,
    cmd: Option<&str>,
    op: &str,
) -> Result<Option<Badge>, BadgeError> {
    if let Some(c) = cmd {
        if let Some(j) = check_receipt_tx(tx, c, op)? {
            let b: Badge = serde_json::from_str(&j)?;
            return Ok(Some(b));
        }
    }
    Ok(None)
}

pub(crate) fn resolve_handle(
    pool_v: &NamePool,
    extra: &[PoolEntry],
    used: &HashSet<String>,
    handle: Option<String>,
    name: Option<String>,
    note: Option<String>,
) -> Result<(String, String, String), BadgeError> {
    match handle {
        Some(h) => {
            let found = pool_v
                .entries
                .iter()
                .chain(extra.iter())
                .find(|e| e.handle == h);
            let n = name
                .or_else(|| found.map(|e| e.name.clone()))
                .unwrap_or_else(|| h.clone());
            let nt = note
                .or_else(|| found.map(|e| e.note.clone()))
                .unwrap_or_else(|| "issued badge".to_string());
            Ok((h, n, nt))
        }
        None => {
            let e = pool_v.next_free(used, extra).cloned().ok_or_else(|| {
                refused(
                    "pool_exhausted",
                    "no free handle in the name pool",
                    "add a pool entry",
                )
            })?;
            Ok((e.handle, name.unwrap_or(e.name), note.unwrap_or(e.note)))
        }
    }
}

pub(crate) fn revoke_live_sessions_tx(
    tx: &Transaction<'_>,
    badge: BadgeId,
) -> Result<(), BadgeError> {
    tx.execute(
        "UPDATE sessions SET life='revoked' WHERE badge_id=?1 AND life='live'",
        params![badge.0.to_string()],
    )?;
    Ok(())
}

pub(crate) fn reason_payload(badge: &Badge, reason: &str) -> Value {
    payload_with(badge, &[("reason", json!(reason))])
}

pub(crate) fn update_badge_life_tx(
    tx: &Transaction<'_>,
    target: BadgeId,
    next: BadgeLife,
) -> Result<(), BadgeError> {
    tx.execute(
        "UPDATE badges SET life=?1 WHERE id=?2",
        params![next.as_str(), target.0.to_string()],
    )?;
    Ok(())
}
