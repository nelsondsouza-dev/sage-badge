//! Audit, stream, alert, and receipt append helpers shared by the store.

use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::Value;

use crate::error::BadgeError;
use crate::store::badges::codec::alert_kind_str;
use crate::types::{AlertKind, BadgeId, Fingerprint, SessionId};

/// The actor, session, timestamp, and command an audit row records.
///
/// Grouping these keeps [`append_audit_tx`] within the argument-count limit
/// while every call site still states exactly who acted and under what command.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Audit<'a> {
    at: i64,
    actor: Option<BadgeId>,
    session: Option<SessionId>,
    command_id: Option<&'a str>,
}

impl<'a> Audit<'a> {
    pub(crate) fn new(at: i64) -> Self {
        Self {
            at,
            actor: None,
            session: None,
            command_id: None,
        }
    }

    pub(crate) fn actor(mut self, actor: BadgeId) -> Self {
        self.actor = Some(actor);
        self
    }

    pub(crate) fn session(mut self, session: SessionId) -> Self {
        self.session = Some(session);
        self
    }

    pub(crate) fn command(mut self, command_id: Option<&'a str>) -> Self {
        self.command_id = command_id;
        self
    }
}

pub(crate) fn append_audit_tx(
    tx: &Transaction<'_>,
    audit: Audit<'_>,
    operation: &str,
    target: &str,
    outcome: &str,
) -> Result<i64, BadgeError> {
    tx.execute(
        "INSERT INTO audit_events (at, actor_badge, session_id, operation, target, outcome, command_id) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            audit.at,
            audit.actor.map(|b| b.0.to_string()),
            audit.session.map(|s| s.0.to_string()),
            operation,
            target,
            outcome,
            audit.command_id
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

pub(crate) fn append_stream_tx(
    tx: &Transaction<'_>,
    at: i64,
    kind: &str,
    badge: BadgeId,
    payload: &Value,
) -> Result<i64, BadgeError> {
    tx.execute(
        "INSERT INTO event_stream (at, kind, badge_id, payload_json) VALUES (?1,?2,?3,?4)",
        params![
            at,
            kind,
            badge.0.to_string(),
            serde_json::to_string(payload)?
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

pub(crate) fn append_alert_tx(
    tx: &Transaction<'_>,
    badge: BadgeId,
    kind: AlertKind,
    first_fp: &Fingerprint,
    second_fp: &Fingerprint,
    at: i64,
) -> Result<i64, BadgeError> {
    tx.execute(
        "INSERT INTO alerts (badge_id, kind, first_fp_json, second_fp_json, at) VALUES (?1,?2,?3,?4,?5)",
        params![
            badge.0.to_string(),
            alert_kind_str(kind),
            serde_json::to_string(first_fp)?,
            serde_json::to_string(second_fp)?,
            at
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

pub(crate) fn check_receipt_tx(
    tx: &Transaction<'_>,
    command_id: &str,
    op: &str,
) -> Result<Option<String>, BadgeError> {
    let v = tx
        .query_row(
            "SELECT outcome_json FROM receipts WHERE command_id=?1 AND op=?2",
            params![command_id, op],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    Ok(v)
}

pub(crate) fn save_receipt_tx(
    tx: &Transaction<'_>,
    command_id: &str,
    op: &str,
    outcome_json: &str,
    at: i64,
) -> Result<(), BadgeError> {
    tx.execute(
        "INSERT INTO receipts (command_id, op, outcome_json, at) VALUES (?1,?2,?3,?4) ON CONFLICT(command_id, op) DO UPDATE SET outcome_json=excluded.outcome_json, at=excluded.at",
        params![command_id, op, outcome_json, at],
    )?;
    Ok(())
}
