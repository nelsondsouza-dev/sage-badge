//! Renewal, ending, revocation, credential checks, and session listing.

use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use serde_json::json;

use crate::error::BadgeError;
use crate::machines::{
    compute_renew_until, is_badge_valid, is_session_live, session_next, SessionEvent,
};
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_alert_tx, append_audit_tx, append_stream_tx, load_doors_conn};
use crate::store::sessions::{
    binding_mismatch_refusal, load_session_record, load_session_tx, refuse,
    require_active_privileged_tx, require_badge_conn, require_badge_tx, SESSION_COLUMNS,
};
use crate::store::{BadgeStore, CheckOutcome};
use crate::token::{hash_secret, verify_secret};
use crate::types::{
    AlertKind, Badge, BadgeId, Fingerprint, SessionChannel, SessionId, SessionRecord,
};

fn check_renewable(
    badge_row: &Badge,
    session: &SessionRecord,
    on_owner_device: bool,
    now: i64,
) -> Result<(), BadgeError> {
    if !is_badge_valid(badge_row.life, badge_row.term, now) {
        return Err(refuse(
            "badge_not_valid",
            format!(
                "badge '{}' is not active and within its term",
                session.badge.0
            ),
            "reinstate the badge or extend its term before renewing",
        ));
    }
    if !is_session_live(session.life, session.until, session.max_until, now) {
        return Err(refuse(
            "session_not_live",
            format!("session '{}' is not live", session.id.0),
            "open a new session instead of renewing a dead one",
        ));
    }
    if badge_row.kind.is_privileged()
        && session.via.channel() == SessionChannel::Web
        && !on_owner_device
    {
        return Err(refuse(
            "owner_device_required",
            "privileged web sessions may only renew on the owner's device",
            "renew this session on the owner's own device",
        ));
    }
    Ok(())
}

fn record_binding_mismatch(
    tx: &Transaction<'_>,
    session: &SessionRecord,
    fp: &Fingerprint,
    now: i64,
    op: &str,
) -> Result<BadgeError, BadgeError> {
    append_alert_tx(
        tx,
        session.badge,
        AlertKind::BindingMismatch,
        &session.fingerprint,
        fp,
        now,
    )?;
    append_audit_tx(
        tx,
        Audit::new(now).actor(session.badge).session(session.id),
        op,
        &session.badge.0.to_string(),
        "refused:binding_mismatch",
    )?;
    Ok(binding_mismatch_refusal(session.badge))
}

fn apply_renewal(
    tx: &Transaction<'_>,
    session: &SessionRecord,
    renew_length_ms: i64,
    now: i64,
) -> Result<SessionRecord, BadgeError> {
    let new_until = compute_renew_until(now, session.until, session.max_until, renew_length_ms)
        .map_err(BadgeError::Refused)?;
    let _ = session_next(session.life, SessionEvent::Renew).map_err(BadgeError::Refused)?;
    tx.execute(
        "UPDATE sessions SET until = ?1 WHERE id = ?2",
        params![new_until, session.id.0.to_string()],
    )?;
    let mut updated = session.clone();
    updated.until = new_until;
    append_audit_tx(
        tx,
        Audit::new(now).actor(session.badge).session(session.id),
        "session_renew",
        &session.badge.0.to_string(),
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "session.renewed",
        session.badge,
        &json!({
            "session_id": session.id.0.to_string(),
            "until": new_until,
            "max_until": updated.max_until,
        }),
    )?;
    Ok(updated)
}

fn load_presented_session(
    conn: &Connection,
    presented: &Secret,
) -> Result<(SessionRecord, String), BadgeError> {
    let cred_hash = hash_secret(presented);
    let found: Option<(SessionRecord, String)> = {
        let sql = format!("SELECT cred_hash, {SESSION_COLUMNS} FROM sessions WHERE cred_hash = ?1");
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params![cred_hash])?;
        match rows.next()? {
            Some(row) => {
                let hash: String = row.get("cred_hash")?;
                load_session_record(row)?.map(|record| (record, hash))
            }
            None => None,
        }
    };
    let (session, stored_hash) = found.ok_or_else(|| {
        refuse(
            "invalid_credential",
            "presented credential does not match any session",
            "present the session credential issued at open time",
        )
    })?;
    if !verify_secret(presented, &stored_hash) {
        return Err(refuse(
            "invalid_credential",
            "presented credential does not match any session",
            "present the session credential issued at open time",
        ));
    }
    Ok((session, stored_hash))
}

fn check_credential_usable(
    badge_row: &Badge,
    session: &SessionRecord,
    on_owner_device: bool,
    now: i64,
) -> Result<(), BadgeError> {
    if !is_session_live(session.life, session.until, session.max_until, now) {
        return Err(refuse(
            "session_not_live",
            format!("session '{}' is not live", session.id.0),
            "open or renew a live session before acting",
        ));
    }
    if !is_badge_valid(badge_row.life, badge_row.term, now) {
        return Err(refuse(
            "badge_not_valid",
            format!(
                "badge '{}' is not active and within its term",
                session.badge.0
            ),
            "reinstate the badge or extend its term before acting",
        ));
    }
    if badge_row.kind.is_privileged()
        && session.via.channel() == SessionChannel::Web
        && !on_owner_device
    {
        return Err(refuse(
            "owner_device_required",
            "privileged web sessions may only act on the owner's device",
            "act on the owner's own device or use an agent session",
        ));
    }
    Ok(())
}

impl BadgeStore {
    pub fn renew_session(
        &self,
        session_id: SessionId,
        fp: &Fingerprint,
        renew_length_ms: i64,
        on_owner_device: bool,
        now: i64,
    ) -> Result<SessionRecord, BadgeError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BadgeError::Internal("store mutex poisoned".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let session = load_session_tx(&tx, session_id)?.ok_or_else(|| {
            refuse(
                "unknown_session",
                format!("no session with id '{}'", session_id.0),
                "open a session before renewing it",
            )
        })?;
        let badge_row = require_badge_tx(&tx, session.badge)?;
        check_renewable(&badge_row, &session, on_owner_device, now)?;
        if fp.derive_binding() != session.binding {
            let err = record_binding_mismatch(&tx, &session, fp, now, "session_renew")?;
            tx.commit()?;
            return Err(err);
        }
        let updated = apply_renewal(&tx, &session, renew_length_ms, now)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn end_session(
        &self,
        session_id: SessionId,
        now: i64,
    ) -> Result<SessionRecord, BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let session = load_session_tx(tx, session_id)?.ok_or_else(|| {
                refuse(
                    "unknown_session",
                    format!("no session with id '{}'", session_id.0),
                    "open a session before ending it",
                )
            })?;
            let next =
                session_next(session.life, SessionEvent::End).map_err(BadgeError::Refused)?;
            tx.execute(
                "UPDATE sessions SET life = ?1 WHERE id = ?2 AND life = 'live'",
                params![next.as_str(), session_id.0.to_string()],
            )?;
            let mut updated = session.clone();
            updated.life = next;
            append_audit_tx(
                tx,
                Audit::new(now).actor(session.badge).session(session_id),
                "session_end",
                &session.badge.0.to_string(),
                "ok",
            )?;
            append_stream_tx(
                tx,
                now,
                "session.ended",
                session.badge,
                &json!({"session_id": session_id.0.to_string()}),
            )?;
            Ok(updated)
        })
    }

    pub fn revoke_session(
        &self,
        actor: BadgeId,
        session_id: SessionId,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<SessionRecord, BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            require_active_privileged_tx(tx, actor, now)?;
            let session = load_session_tx(tx, session_id)?.ok_or_else(|| {
                refuse(
                    "unknown_session",
                    format!("no session with id '{}'", session_id.0),
                    "open a session before revoking it",
                )
            })?;
            let next =
                session_next(session.life, SessionEvent::Revoke).map_err(BadgeError::Refused)?;
            tx.execute(
                "UPDATE sessions SET life = ?1 WHERE id = ?2 AND life = 'live'",
                params![next.as_str(), session_id.0.to_string()],
            )?;
            let mut updated = session.clone();
            updated.life = next;
            append_audit_tx(
                tx,
                Audit::new(now)
                    .actor(actor)
                    .session(session_id)
                    .command(command_id),
                "session_revoke",
                &session.badge.0.to_string(),
                "ok",
            )?;
            append_stream_tx(
                tx,
                now,
                "session.revoked",
                session.badge,
                &json!({
                    "session_id": session_id.0.to_string(),
                    "actor": actor.0.to_string(),
                }),
            )?;
            Ok(updated)
        })
    }

    pub fn check_credential(
        &self,
        presented: &Secret,
        fp: &Fingerprint,
        service: crate::types::Service,
        on_owner_device: bool,
        now: i64,
    ) -> Result<CheckOutcome, BadgeError> {
        let fast_outcome = self.with_read(|conn, catalogue, _| {
            let (session, _stored_hash) = load_presented_session(conn, presented)?;
            let badge_row = require_badge_conn(conn, session.badge)?;
            check_credential_usable(&badge_row, &session, on_owner_device, now)?;
            if fp.derive_binding() != session.binding {
                return Ok(None);
            }
            let explicit = load_doors_conn(conn, badge_row.id)?;
            let doors = catalogue.effective_doors(&badge_row, &explicit, service);
            Ok(Some(CheckOutcome {
                badge: badge_row,
                session,
                doors,
            }))
        })?;
        if let Some(outcome) = fast_outcome {
            return Ok(outcome);
        }
        // Only mismatch alerts escalate to a writer transaction; commit alert before returning refusal.
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BadgeError::Internal("store mutex poisoned".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (session, _stored_hash) = load_presented_session(&tx, presented)?;
        let badge_row = require_badge_tx(&tx, session.badge)?;
        check_credential_usable(&badge_row, &session, on_owner_device, now)?;
        let err = record_binding_mismatch(&tx, &session, fp, now, "credential_check")?;
        tx.commit()?;
        Err(err)
    }

    pub fn list_sessions(
        &self,
        badge: Option<BadgeId>,
        only_live: bool,
        now: i64,
    ) -> Result<Vec<SessionRecord>, BadgeError> {
        fn collect(rows: &mut rusqlite::Rows<'_>) -> Result<Vec<SessionRecord>, BadgeError> {
            let mut records = Vec::new();
            while let Some(row) = rows.next()? {
                records.extend(load_session_record(row)?);
            }
            Ok(records)
        }
        self.with_read(|conn, _, _| match (badge, only_live) {
            (Some(bid), true) => {
                let sql = format!(
                    "SELECT {SESSION_COLUMNS} FROM sessions \
                     WHERE badge_id = ?1 AND life = 'live' AND until > ?2 AND max_until > ?2 \
                     ORDER BY opened_at ASC, id ASC"
                );
                let mut stmt = conn.prepare_cached(&sql)?;
                let mut rows = stmt.query(params![bid.0.to_string(), now])?;
                collect(&mut rows)
            }
            (Some(bid), false) => {
                let sql = format!(
                    "SELECT {SESSION_COLUMNS} FROM sessions \
                     WHERE badge_id = ?1 ORDER BY opened_at ASC, id ASC"
                );
                let mut stmt = conn.prepare_cached(&sql)?;
                let mut rows = stmt.query(params![bid.0.to_string()])?;
                collect(&mut rows)
            }
            (None, true) => {
                let sql = format!(
                    "SELECT {SESSION_COLUMNS} FROM sessions \
                     WHERE life = 'live' AND until > ?1 AND max_until > ?1 \
                     ORDER BY opened_at ASC, id ASC"
                );
                let mut stmt = conn.prepare_cached(&sql)?;
                let mut rows = stmt.query(params![now])?;
                collect(&mut rows)
            }
            (None, false) => {
                let sql = format!(
                    "SELECT {SESSION_COLUMNS} FROM sessions ORDER BY opened_at ASC, id ASC"
                );
                let mut stmt = conn.prepare_cached(&sql)?;
                let mut rows = stmt.query([])?;
                collect(&mut rows)
            }
        })
    }
}
