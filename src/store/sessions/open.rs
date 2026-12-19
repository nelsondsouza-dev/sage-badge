//! Opening a session and atomically rejoining through a launcher or invite.

use rusqlite::{params, Transaction, TransactionBehavior};
use serde_json::json;
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{is_badge_valid, path_ok, session_next, SessionEvent};
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_alert_tx, append_audit_tx, append_stream_tx};
use crate::store::sessions::{
    channel_limit, count_live_tx, first_live_fingerprint_tx, insert_session_tx,
    open_session_record, refuse, require_badge_tx, session_channel_str, session_via_str,
};
use crate::store::BadgeStore;
use crate::token::hash_secret;
use crate::types::{
    AlertKind, Badge, BadgeId, Fingerprint, SessionChannel, SessionId, SessionLife, SessionRecord,
    SessionVia,
};

pub(super) struct OpenCheck {
    pub(super) badge: Badge,
    pub(super) channel: SessionChannel,
    pub(super) limit: u32,
    pub(super) live_now: i64,
}

pub(super) fn check_open_allowed(
    tx: &Transaction<'_>,
    badge: BadgeId,
    via: SessionVia,
    on_owner_device: bool,
    now: i64,
) -> Result<OpenCheck, BadgeError> {
    let badge_row = require_badge_tx(tx, badge)?;
    if !is_badge_valid(badge_row.life, badge_row.term, now) {
        return Err(refuse(
            "badge_not_valid",
            format!("badge '{}' is not active and within its term", badge.0),
            "reinstate the badge or extend its term before opening a session",
        ));
    }
    let channel = via.channel();
    let any_live = count_live_tx(tx, badge, None, now)? > 0;
    path_ok(badge_row.kind, via, on_owner_device, any_live).map_err(BadgeError::Refused)?;
    let limit = channel_limit(&badge_row, channel);
    let live_now = count_live_tx(tx, badge, Some(channel), now)?;
    Ok(OpenCheck {
        badge: badge_row,
        channel,
        limit,
        live_now,
    })
}

pub(super) fn record_second_session(
    tx: &Transaction<'_>,
    badge: BadgeId,
    via: SessionVia,
    check: &OpenCheck,
    fp: &Fingerprint,
    now: i64,
) -> Result<BadgeError, BadgeError> {
    let first_fp =
        first_live_fingerprint_tx(tx, badge, check.channel, now)?.unwrap_or_else(|| fp.clone());
    append_alert_tx(tx, badge, AlertKind::SecondSession, &first_fp, fp, now)?;
    append_audit_tx(
        tx,
        Audit::new(now).actor(badge),
        "session_open",
        &badge.0.to_string(),
        "refused:second_session",
    )?;
    append_stream_tx(
        tx,
        now,
        "session.second_session",
        badge,
        &json!({
            "channel": session_channel_str(check.channel),
            "via": session_via_str(via),
            "limit": check.limit,
        }),
    )?;
    Ok(refuse(
        "second_session",
        format!(
            "badge '{}' already has {} live session(s) on the '{}' channel",
            badge.0,
            check.live_now,
            session_channel_str(check.channel)
        ),
        "end or revoke the existing session, or rejoin atomically",
    ))
}

pub(super) fn record_opened(
    tx: &Transaction<'_>,
    badge: BadgeId,
    via: SessionVia,
    record: &SessionRecord,
    now: i64,
) -> Result<(), BadgeError> {
    append_audit_tx(
        tx,
        Audit::new(now).actor(badge).session(record.id),
        "session_open",
        &badge.0.to_string(),
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "session.opened",
        badge,
        &json!({
            "session_id": record.id.0.to_string(),
            "via": session_via_str(via),
            "channel": session_channel_str(via.channel()),
            "opened_at": record.opened_at,
            "until": record.until,
            "max_until": record.max_until,
            "launched_by": record.launched_by,
        }),
    )?;
    Ok(())
}

fn close_live_agent_sessions(
    tx: &Transaction<'_>,
    badge: BadgeId,
    now: i64,
) -> Result<(), BadgeError> {
    let ended = session_next(SessionLife::Live, SessionEvent::End).map_err(BadgeError::Refused)?;
    let mut stmt = tx.prepare(
        "SELECT id FROM sessions \
         WHERE badge_id = ?1 AND channel = 'agent' AND life = 'live' \
         ORDER BY opened_at ASC, id ASC",
    )?;
    let mut rows = stmt.query(params![badge.0.to_string()])?;
    let mut old_ids = Vec::new();
    while let Some(row) = rows.next()? {
        let text: String = row.get("id")?;
        if let Ok(parsed) = Uuid::parse_str(&text) {
            old_ids.push(SessionId(parsed));
        }
    }
    drop(rows);
    drop(stmt);
    for old_id in &old_ids {
        tx.execute(
            "UPDATE sessions SET life = ?1 WHERE id = ?2 AND life = 'live'",
            params![ended.as_str(), old_id.0.to_string()],
        )?;
        append_stream_tx(
            tx,
            now,
            "session.ended",
            badge,
            &json!({
                "session_id": old_id.0.to_string(),
                "reason": "rejoin",
            }),
        )?;
    }
    Ok(())
}

impl BadgeStore {
    // The eight-argument shape is fixed by the Wave 2 store contract.
    #[expect(
        clippy::too_many_arguments,
        reason = "public store contract fixes the argument list"
    )]
    pub fn open_session(
        &self,
        badge: BadgeId,
        via: SessionVia,
        fp: Fingerprint,
        renew_length_ms: i64,
        on_owner_device: bool,
        launched_by: Option<&str>,
        now: i64,
    ) -> Result<(SessionRecord, Secret), BadgeError> {
        // Explicit transaction: a second-session refusal must commit its
        // alert before returning Err.
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BadgeError::Internal("store mutex poisoned".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let check = check_open_allowed(&tx, badge, via, on_owner_device, now)?;
        if check.live_now >= i64::from(check.limit) {
            let err = record_second_session(&tx, badge, via, &check, &fp, now)?;
            tx.commit()?;
            return Err(err);
        }
        let (record, secret) =
            open_session_record(badge, via, fp, renew_length_ms, launched_by, now)?;
        insert_session_tx(&tx, &record, &hash_secret(&secret))?;
        record_opened(&tx, badge, via, &record, now)?;
        tx.commit()?;
        Ok((record, secret))
    }

    pub fn rejoin_session(
        &self,
        badge: BadgeId,
        via: SessionVia,
        fp: Fingerprint,
        renew_length_ms: i64,
        launched_by: Option<&str>,
        now: i64,
    ) -> Result<(SessionRecord, Secret), BadgeError> {
        if !matches!(via, SessionVia::Launcher | SessionVia::Invite) {
            return Err(refuse(
                "invalid_rejoin_path",
                format!(
                    "rejoin requires a launcher or invite session, not '{}'",
                    session_via_str(via)
                ),
                "rejoin through the launcher or invite path",
            ));
        }
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let badge_row = require_badge_tx(tx, badge)?;
            if !is_badge_valid(badge_row.life, badge_row.term, now) {
                return Err(refuse(
                    "badge_not_valid",
                    format!("badge '{}' is not active and within its term", badge.0),
                    "reinstate the badge or extend its term before rejoining",
                ));
            }
            let any_live = count_live_tx(tx, badge, None, now)? > 0;
            path_ok(badge_row.kind, via, false, any_live).map_err(BadgeError::Refused)?;
            close_live_agent_sessions(tx, badge, now)?;
            let (record, secret) =
                open_session_record(badge, via, fp, renew_length_ms, launched_by, now)?;
            insert_session_tx(tx, &record, &hash_secret(&secret))?;
            append_audit_tx(
                tx,
                Audit::new(now).actor(badge).session(record.id),
                "session_rejoin",
                &badge.0.to_string(),
                "ok",
            )?;
            append_stream_tx(
                tx,
                now,
                "session.opened",
                badge,
                &json!({
                    "session_id": record.id.0.to_string(),
                    "via": session_via_str(via),
                    "channel": session_channel_str(via.channel()),
                    "opened_at": record.opened_at,
                    "until": record.until,
                    "max_until": record.max_until,
                    "launched_by": record.launched_by,
                    "rejoined": true,
                }),
            )?;
            Ok((record, secret))
        })
    }
}
