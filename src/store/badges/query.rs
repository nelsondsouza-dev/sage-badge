//! Read paths and the free-handle name pool.

use rusqlite::params;

use crate::error::BadgeError;
use crate::pool::PoolEntry;
use crate::store::badges::codec::{parse_alert_kind, parse_badge_id, parse_session_id};
use crate::store::badges::helpers::require_owner_chief;
use crate::store::badges::rows::{
    load_badge_by_handle_conn, load_badge_conn, load_badges_filtered_conn, pool_extra_conn,
    used_handles_conn,
};
use crate::store::badges::tx::{append_audit_tx, check_receipt_tx, save_receipt_tx, Audit};
use crate::store::BadgeStore;
use crate::types::{AlertRecord, AuditEvent, Badge, BadgeId, StreamEvent};

impl BadgeStore {
    pub fn get_badge(&self, id: BadgeId) -> Result<Option<Badge>, BadgeError> {
        self.with_read(|conn, _, _| load_badge_conn(conn, id))
    }

    pub fn get_badge_by_handle(&self, handle: &str) -> Result<Option<Badge>, BadgeError> {
        self.with_read(|conn, _, _| load_badge_by_handle_conn(conn, handle))
    }

    pub fn list_badges(
        &self,
        ids: Option<&[BadgeId]>,
        project: Option<&str>,
    ) -> Result<Vec<Badge>, BadgeError> {
        self.with_read(|conn, _, _| {
            let mut badges = load_badges_filtered_conn(conn, project)?;
            if let Some(list) = ids {
                badges.retain(|b| list.contains(&b.id));
            }
            Ok(badges)
        })
    }

    pub fn list_audit(&self, after_seq: i64, limit: usize) -> Result<Vec<AuditEvent>, BadgeError> {
        self.with_conn(|conn, _, _| {
            let mut stmt = conn.prepare(
                "SELECT seq,at,actor_badge,session_id,operation,target,outcome,command_id FROM audit_events WHERE seq>?1 ORDER BY seq LIMIT ?2",
            )?;
            let rows = stmt.query_map(
                params![after_seq, i64::try_from(limit).unwrap_or(i64::MAX)],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )?;
            let mut out = Vec::new();
            for r in rows {
                let (seq, at, actor, session, operation, target, outcome, command_id) = r?;
                out.push(AuditEvent {
                    seq,
                    at,
                    actor_badge: actor.map(|s| parse_badge_id(&s)).transpose()?,
                    session_id: session.map(|s| parse_session_id(&s)).transpose()?,
                    operation,
                    target,
                    outcome,
                    command_id,
                });
            }
            Ok(out)
        })
    }

    pub fn list_alerts(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<AlertRecord>, BadgeError> {
        self.with_conn(|conn, _, _| {
            let mut stmt = conn.prepare(
                "SELECT seq,badge_id,kind,first_fp_json,second_fp_json,at FROM alerts WHERE seq>?1 ORDER BY seq LIMIT ?2",
            )?;
            let rows = stmt.query_map(
                params![after_seq, i64::try_from(limit).unwrap_or(i64::MAX)],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )?;
            let mut out = Vec::new();
            for r in rows {
                let (seq, badge_s, kind_s, first, second, at) = r?;
                out.push(AlertRecord {
                    seq,
                    badge: parse_badge_id(&badge_s)?,
                    kind: parse_alert_kind(&kind_s)?,
                    first_fingerprint: serde_json::from_str(&first)?,
                    second_fingerprint: serde_json::from_str(&second)?,
                    at,
                });
            }
            Ok(out)
        })
    }

    pub fn read_stream(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<StreamEvent>, BadgeError> {
        self.with_conn(|conn, _, _| {
            let mut stmt = conn.prepare(
                "SELECT seq,at,kind,badge_id,payload_json FROM event_stream WHERE seq>?1 ORDER BY seq LIMIT ?2",
            )?;
            let rows = stmt.query_map(
                params![after_seq, i64::try_from(limit).unwrap_or(i64::MAX)],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )?;
            let mut out = Vec::new();
            for r in rows {
                let (seq, at, kind, badge_s, payload) = r?;
                out.push(StreamEvent {
                    seq,
                    at,
                    kind,
                    badge: parse_badge_id(&badge_s)?,
                    payload: serde_json::from_str(&payload)?,
                });
            }
            Ok(out)
        })
    }

    pub fn pool_free(&self) -> Result<Vec<PoolEntry>, BadgeError> {
        self.with_conn(|conn, _, pool| {
            let used = used_handles_conn(conn)?;
            let extra = pool_extra_conn(conn)?;
            Ok(pool
                .entries
                .iter()
                .chain(extra.iter())
                .filter(|e| !used.contains(&e.handle) && !pool.reserved.contains(&e.handle))
                .cloned()
                .collect())
        })
    }

    pub fn pool_add(
        &self,
        actor: BadgeId,
        entry: PoolEntry,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<PoolEntry, BadgeError> {
        self.with_immediate_tx(|tx, _, pool| {
            if let Some(cmd) = command_id {
                if let Some(j) = check_receipt_tx(tx, cmd, "pool_add")? {
                    let e: PoolEntry = serde_json::from_str(&j)?;
                    return Ok(e);
                }
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let used = used_handles_conn(tx)?;
            let extra = pool_extra_conn(tx)?;
            pool.validate_addition(&entry, &used, &extra)
                .map_err(BadgeError::Refused)?;
            tx.execute(
                "INSERT INTO pool_extra (handle,name,note,added_by,added_at) VALUES (?1,?2,?3,?4,?5)",
                params![
                    entry.handle,
                    entry.name,
                    entry.note,
                    actor_b.id.0.to_string(),
                    now
                ],
            )?;
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor_b.id).command(command_id),
                "pool_add",
                &entry.handle,
                "added",
            )?;
            if let Some(c) = command_id {
                save_receipt_tx(tx, c, "pool_add", &serde_json::to_string(&entry)?, now)?;
            }
            Ok(entry)
        })
    }
}
