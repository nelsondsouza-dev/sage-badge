//! Expiry sweeping for badges, sessions, and minted invites.

use rusqlite::params;
use rusqlite::Transaction;
use serde_json::json;
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{badge_next, session_next, BadgeEvent, SessionEvent};
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_audit_tx, append_stream_tx};
use crate::store::sessions::{parse_badge_life, SESSION_COLUMNS};
use crate::store::{BadgeStore, SweepReport};
use crate::types::{BadgeId, BadgeLife, SessionLife, Term};

fn collect_term_ended_badges(
    tx: &Transaction<'_>,
    now: i64,
) -> Result<Vec<(BadgeId, BadgeLife)>, BadgeError> {
    let mut badge_rows = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, life, term_json FROM badges \
             WHERE life IN ('active', 'suspended')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id_text: String = row.get("id")?;
            let life_text: String = row.get("life")?;
            let term_json: String = row.get("term_json")?;
            badge_rows.push((id_text, life_text, term_json));
        }
    }
    let mut due = Vec::new();
    for (id_text, life_text, term_json) in badge_rows {
        let Some(life) = parse_badge_life(&life_text) else {
            continue;
        };
        let Ok(term) = serde_json::from_str::<Term>(&term_json) else {
            continue;
        };
        let Term::Until { until } = term else {
            continue;
        };
        if until > now {
            continue;
        }
        if let Ok(parsed) = Uuid::parse_str(&id_text) {
            due.push((BadgeId(parsed), life));
        }
    }
    Ok(due)
}

fn revoke_live_sessions_of_badge(
    tx: &Transaction<'_>,
    badge_id: BadgeId,
) -> Result<usize, BadgeError> {
    let mut session_ids = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id FROM sessions \
             WHERE badge_id = ?1 AND life = 'live' \
             ORDER BY opened_at ASC, id ASC",
        )?;
        let mut rows = stmt.query(params![badge_id.0.to_string()])?;
        while let Some(row) = rows.next()? {
            session_ids.push(row.get::<_, String>("id")?);
        }
    }
    let revoked =
        session_next(SessionLife::Live, SessionEvent::Revoke).map_err(BadgeError::Refused)?;
    for sid in &session_ids {
        tx.execute(
            "UPDATE sessions SET life = ?1 WHERE id = ?2 AND life = 'live'",
            params![revoked.as_str(), sid],
        )?;
    }
    Ok(session_ids.len())
}

fn sweep_badge_terms(
    tx: &Transaction<'_>,
    now: i64,
    report: &mut SweepReport,
) -> Result<(), BadgeError> {
    for (badge_id, life) in collect_term_ended_badges(tx, now)? {
        let next = badge_next(life, BadgeEvent::TermEnd).map_err(BadgeError::Refused)?;
        tx.execute(
            "UPDATE badges SET life = ?1 WHERE id = ?2",
            params![next.as_str(), badge_id.0.to_string()],
        )?;
        report.badges_retired += 1;
        let revoked_count = revoke_live_sessions_of_badge(tx, badge_id)?;
        append_audit_tx(
            tx,
            Audit::new(now),
            "badge_term_end",
            &badge_id.0.to_string(),
            "ok",
        )?;
        append_stream_tx(
            tx,
            now,
            "badge.retired",
            badge_id,
            &json!({"reason": "term ended", "sessions_revoked": revoked_count}),
        )?;
    }
    Ok(())
}

fn sweep_sessions(
    tx: &Transaction<'_>,
    now: i64,
    report: &mut SweepReport,
) -> Result<(), BadgeError> {
    let mut lapsed_sessions = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, badge_id FROM sessions \
             WHERE life = 'live' AND (until <= ?1 OR max_until <= ?1) \
             ORDER BY opened_at ASC, id ASC",
        )?;
        let mut rows = stmt.query(params![now])?;
        while let Some(row) = rows.next()? {
            lapsed_sessions.push((
                row.get::<_, String>("id")?,
                row.get::<_, String>("badge_id")?,
            ));
        }
    }
    let _ = SESSION_COLUMNS;
    let lapsed =
        session_next(SessionLife::Live, SessionEvent::Lapse).map_err(BadgeError::Refused)?;
    for (sid, badge_text) in &lapsed_sessions {
        tx.execute(
            "UPDATE sessions SET life = ?1 WHERE id = ?2 AND life = 'live'",
            params![lapsed.as_str(), sid],
        )?;
        report.sessions_lapsed += 1;
        if let Ok(parsed) = Uuid::parse_str(badge_text) {
            append_stream_tx(
                tx,
                now,
                "session.lapsed",
                BadgeId(parsed),
                &json!({"session_id": sid, "reason": "session expired"}),
            )?;
        }
    }
    Ok(())
}

fn sweep_invites(
    tx: &Transaction<'_>,
    now: i64,
    report: &mut SweepReport,
) -> Result<(), BadgeError> {
    let mut invite_ids = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, minted_by FROM invites \
             WHERE life = 'minted' AND until <= ?1 \
             ORDER BY created_at ASC, id ASC",
        )?;
        let mut rows = stmt.query(params![now])?;
        while let Some(row) = rows.next()? {
            invite_ids.push((
                row.get::<_, String>("id")?,
                row.get::<_, String>("minted_by")?,
            ));
        }
    }
    for (invite_id, minted_by) in &invite_ids {
        tx.execute(
            "UPDATE invites SET life = 'lapsed' WHERE id = ?1 AND life = 'minted'",
            params![invite_id],
        )?;
        report.invites_lapsed += 1;
        if let Ok(parsed) = Uuid::parse_str(minted_by) {
            append_stream_tx(
                tx,
                now,
                "invite.lapsed",
                BadgeId(parsed),
                &json!({"invite_id": invite_id}),
            )?;
        }
    }
    Ok(())
}

impl BadgeStore {
    pub fn sweep_expired(&self, now: i64) -> Result<SweepReport, BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let mut report = SweepReport::default();
            sweep_badge_terms(tx, now, &mut report)?;
            sweep_sessions(tx, now, &mut report)?;
            sweep_invites(tx, now, &mut report)?;
            Ok(report)
        })
    }
}
