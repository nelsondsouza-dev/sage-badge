//! Row decoding and the SQL statements that read and write badges and doors.

use std::collections::HashSet;

use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};

use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::pool::{NamePool, PoolEntry};
use crate::store::badges::codec::{
    audience_str, bearer_str, kind_str, parse_audience, parse_badge_id, parse_badge_life,
    parse_bearer, parse_kind, parse_service, refused, service_str,
};
use crate::types::{Badge, BadgeId, Door, DoorSpec, RuntimeInfo};

pub(crate) const BADGE_COLS: &str = "id,handle,name,note,kind,bearer,audience,project,manager,harness,model,term_json,limits_json,created_by,requested_by,created_at,life";

pub(crate) struct BadgeRow {
    id: String,
    handle: String,
    name: String,
    note: String,
    kind: String,
    bearer: String,
    audience: String,
    project: Option<String>,
    manager: Option<String>,
    harness: String,
    model: Option<String>,
    term_json: String,
    limits_json: String,
    created_by: String,
    requested_by: Option<String>,
    created_at: i64,
    life: String,
}

impl BadgeRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            handle: row.get(1)?,
            name: row.get(2)?,
            note: row.get(3)?,
            kind: row.get(4)?,
            bearer: row.get(5)?,
            audience: row.get(6)?,
            project: row.get(7)?,
            manager: row.get(8)?,
            harness: row.get(9)?,
            model: row.get(10)?,
            term_json: row.get(11)?,
            limits_json: row.get(12)?,
            created_by: row.get(13)?,
            requested_by: row.get(14)?,
            created_at: row.get(15)?,
            life: row.get(16)?,
        })
    }

    fn into_badge(self) -> Result<Badge, BadgeError> {
        let manager = self.manager.map(|s| parse_badge_id(&s)).transpose()?;
        let requested_by = self.requested_by.map(|s| parse_badge_id(&s)).transpose()?;
        Ok(Badge {
            schema_version: 2,
            id: parse_badge_id(&self.id)?,
            handle: self.handle,
            name: self.name,
            note: self.note,
            kind: parse_kind(&self.kind)?,
            bearer: parse_bearer(&self.bearer)?,
            audience: parse_audience(&self.audience)?,
            project: self.project,
            manager,
            runtime: RuntimeInfo {
                harness: self.harness,
                model: self.model,
            },
            term: serde_json::from_str(&self.term_json)?,
            limits: serde_json::from_str(&self.limits_json)?,
            created_by: parse_badge_id(&self.created_by)?,
            requested_by,
            created_at: self.created_at,
            life: parse_badge_life(&self.life)?,
        })
    }
}

fn collect_badges(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
) -> Result<Vec<Badge>, BadgeError> {
    let rows = stmt.query_map(params, BadgeRow::read)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?.into_badge()?);
    }
    Ok(out)
}

pub(crate) fn load_badge_conn(conn: &Connection, id: BadgeId) -> Result<Option<Badge>, BadgeError> {
    let sql = format!("SELECT {BADGE_COLS} FROM badges WHERE id=?1");
    let mut stmt = conn.prepare_cached(&sql)?;
    let row = stmt
        .query_row(params![id.0.to_string()], BadgeRow::read)
        .optional()?;
    row.map(BadgeRow::into_badge).transpose()
}

pub(crate) fn load_badge_by_handle_conn(
    conn: &Connection,
    handle: &str,
) -> Result<Option<Badge>, BadgeError> {
    let sql = format!("SELECT {BADGE_COLS} FROM badges WHERE handle=?1");
    let mut stmt = conn.prepare_cached(&sql)?;
    let row = stmt.query_row(params![handle], BadgeRow::read).optional()?;
    row.map(BadgeRow::into_badge).transpose()
}

pub(crate) fn load_all_badges_conn(conn: &Connection) -> Result<Vec<Badge>, BadgeError> {
    let sql = format!("SELECT {BADGE_COLS} FROM badges ORDER BY created_at, handle");
    let mut stmt = conn.prepare_cached(&sql)?;
    collect_badges(&mut stmt, [])
}

pub(crate) fn load_badges_filtered_conn(
    conn: &Connection,
    project: Option<&str>,
) -> Result<Vec<Badge>, BadgeError> {
    match project {
        Some(p) => {
            let sql = format!(
                "SELECT {BADGE_COLS} FROM badges WHERE project=?1 ORDER BY created_at, handle"
            );
            let mut stmt = conn.prepare_cached(&sql)?;
            collect_badges(&mut stmt, params![p])
        }
        None => load_all_badges_conn(conn),
    }
}

pub(crate) fn load_badge_tx(
    tx: &Transaction<'_>,
    id: BadgeId,
) -> Result<Option<Badge>, BadgeError> {
    load_badge_conn(tx, id)
}

/// Load the single active chief, if one exists.
pub(crate) fn load_active_chief_tx(tx: &Transaction<'_>) -> Result<Option<Badge>, BadgeError> {
    let sql =
        format!("SELECT {BADGE_COLS} FROM badges WHERE kind='chief' AND life='active' ORDER BY created_at LIMIT 1");
    let row = tx.query_row(&sql, [], BadgeRow::read).optional()?;
    row.map(BadgeRow::into_badge).transpose()
}

pub(crate) fn load_doors_conn(
    conn: &Connection,
    badge_id: BadgeId,
) -> Result<Vec<Door>, BadgeError> {
    let mut stmt = conn.prepare_cached(
        "SELECT badge_id,service,scope_json,right_name,max_live FROM doors WHERE badge_id=?1 ORDER BY service,scope_json,right_name",
    )?;
    let rows = stmt.query_map(params![badge_id.0.to_string()], |row| {
        let badge_s: String = row.get(0)?;
        let svc_s: String = row.get(1)?;
        let scope_s: String = row.get(2)?;
        let right: String = row.get(3)?;
        let max_live: Option<i64> = row.get(4)?;
        Ok((badge_s, svc_s, scope_s, right, max_live))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (badge_s, svc_s, scope_s, right, max_live) = r?;
        out.push(Door {
            badge: parse_badge_id(&badge_s)?,
            service: parse_service(&svc_s)?,
            scope: serde_json::from_str(&scope_s)?,
            right,
            max_live: max_live
                .map(|v| {
                    u32::try_from(v)
                        .map_err(|e| BadgeError::Internal(format!("invalid max_live {v}: {e}")))
                })
                .transpose()?,
        });
    }
    Ok(out)
}

pub(crate) fn load_doors_tx(
    tx: &Transaction<'_>,
    _catalogue: &DoorCatalogue,
    badge: &Badge,
) -> Result<Vec<Door>, BadgeError> {
    load_doors_conn(tx, badge.id)
}

pub(crate) fn used_handles_conn(conn: &Connection) -> Result<HashSet<String>, BadgeError> {
    let mut stmt = conn.prepare("SELECT handle FROM badges")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut s = HashSet::new();
    for r in rows {
        s.insert(r?);
    }
    Ok(s)
}

pub(crate) fn pool_extra_conn(conn: &Connection) -> Result<Vec<PoolEntry>, BadgeError> {
    let mut stmt = conn.prepare("SELECT handle,name,note FROM pool_extra ORDER BY rowid")?;
    let rows = stmt.query_map([], |r| {
        Ok(PoolEntry {
            handle: r.get(0)?,
            name: r.get(1)?,
            note: r.get(2)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub(crate) fn insert_badge_tx(
    tx: &Transaction<'_>,
    catalogue: &DoorCatalogue,
    _pool: &NamePool,
    badge: &Badge,
    doors: &[DoorSpec],
) -> Result<(), BadgeError> {
    badge.validate_invariants().map_err(BadgeError::Refused)?;
    let exists: Option<String> = tx
        .query_row(
            "SELECT id FROM badges WHERE handle=?1",
            params![badge.handle],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Err(refused(
            "duplicate_handle",
            format!("handle '{}' is already taken", badge.handle),
            "take an unused handle",
        ));
    }
    for spec in doors {
        catalogue
            .validate_grant(badge.kind, badge.audience, spec)
            .map_err(BadgeError::Refused)?;
    }
    tx.execute(
        "INSERT INTO badges (id,handle,name,note,kind,bearer,audience,project,manager,harness,model,term_json,limits_json,created_by,requested_by,created_at,life) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        params![
            badge.id.0.to_string(),
            badge.handle,
            badge.name,
            badge.note,
            kind_str(badge.kind),
            bearer_str(badge.bearer),
            audience_str(badge.audience),
            badge.project,
            badge.manager.map(|m| m.0.to_string()),
            badge.runtime.harness,
            badge.runtime.model,
            serde_json::to_string(&badge.term)?,
            serde_json::to_string(&badge.limits)?,
            badge.created_by.0.to_string(),
            badge.requested_by.map(|m| m.0.to_string()),
            badge.created_at,
            badge.life.as_str()
        ],
    )?;
    for spec in doors {
        insert_door_tx(tx, badge.id, spec)?;
    }
    Ok(())
}

pub(crate) fn insert_door_tx(
    tx: &Transaction<'_>,
    badge: BadgeId,
    spec: &DoorSpec,
) -> Result<(), BadgeError> {
    tx.execute(
        "INSERT OR REPLACE INTO doors (badge_id,service,scope_json,right_name,max_live) VALUES (?1,?2,?3,?4,?5)",
        params![
            badge.0.to_string(),
            service_str(spec.service),
            serde_json::to_string(&spec.scope)?,
            spec.right,
            spec.max_live.map(i64::from)
        ],
    )?;
    Ok(())
}
