//! CLI handler for `badge cutover-import` (one-shot import from a stopped `commons.db`).

use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cli::{default_db_path, print_value, CutoverImportArgs};
use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::pool::PoolEntry;
use crate::store::BadgeStore;
use crate::types::{
    Audience, Badge, BadgeId, BadgeLife, Bearer, Door, DoorSpec, Kind, Limits, RuntimeInfo, Scope,
    Service, Term,
};

const DEFAULT_TIMEBOXED_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CutoverSummary {
    pub imported_badges: usize,
    pub imported_doors: usize,
    pub imported_pool_extra: usize,
}

#[derive(Debug, Deserialize)]
struct CommonsLife {
    state: String,
    #[serde(default)]
    at: Option<i64>,
}

struct AgentRow {
    id: String,
    handle: String,
    name: String,
    note: String,
    kind: String,
    project: Option<String>,
    manager: Option<String>,
    harness: String,
    model: Option<String>,
    max_claims: i64,
    crew_limit: i64,
    created_by: String,
    created_at: i64,
    life: String,
}

pub fn run(args: &CutoverImportArgs) -> Result<()> {
    let now = chrono::Utc::now().timestamp_millis();
    let summary = execute(args, now)?;
    print_value(&serde_json::to_value(summary)?)
}

pub fn execute(args: &CutoverImportArgs, now: i64) -> Result<CutoverSummary> {
    if !args.commons_stopped {
        return Err(BadgeError::refused(
            "commons_not_stopped",
            "cutover import requires commons to be stopped",
            "stop commons before importing badges",
        )
        .into());
    }

    let catalogue = DoorCatalogue::load_default()?;
    let commons = Connection::open_with_flags(&args.commons_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("open commons db {}", args.commons_db.display()))?;

    let badges = read_badges(&commons, now)?;
    let doors = read_doors(&commons, &catalogue, &badges)?;
    let pool_extra = read_pool_extra(&commons)?;

    let imported_doors = doors.len();
    let imported_pool_extra = pool_extra.len();
    let db_path = args.db.clone().unwrap_or_else(default_db_path);
    let store = BadgeStore::open(&db_path)?;
    let imported_badges =
        store.cutover_import(args.commons_stopped, badges, doors, pool_extra, now)?;

    Ok(CutoverSummary {
        imported_badges,
        imported_doors,
        imported_pool_extra,
    })
}

fn read_badges(conn: &Connection, now: i64) -> Result<Vec<Badge>> {
    let mut stmt = conn.prepare(
        "SELECT id, handle, name, note, kind, project, manager, harness, model, \
         max_claims, crew_limit, created_by, created_at, life \
         FROM agents ORDER BY created_at, handle",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(AgentRow {
            id: row.get(0)?,
            handle: row.get(1)?,
            name: row.get(2)?,
            note: row.get(3)?,
            kind: row.get(4)?,
            project: row.get(5)?,
            manager: row.get(6)?,
            harness: row.get(7)?,
            model: row.get(8)?,
            max_claims: row.get(9)?,
            crew_limit: row.get(10)?,
            created_by: row.get(11)?,
            created_at: row.get(12)?,
            life: row.get(13)?,
        })
    })?;

    let mut badges = Vec::new();
    for row in rows {
        badges.push(map_agent_row(row?, now)?);
    }
    Ok(badges)
}

fn map_agent_row(row: AgentRow, now: i64) -> Result<Badge> {
    let id = parse_badge_id(&row.id, "id")?;
    let (kind, bearer, audience) = map_kind(&row.kind)?;
    let parsed_life: CommonsLife = serde_json::from_str(&row.life)
        .with_context(|| format!("parse life JSON for agent {}", row.handle))?;
    let life = map_life(&parsed_life.state)?;
    let term = map_term(kind, life, parsed_life.at, row.created_at, now);

    let (project, manager) = if kind.is_privileged() {
        (None, None)
    } else {
        let project = row.project.filter(|p| !p.trim().is_empty());
        let manager = row
            .manager
            .map(|m| parse_badge_id(&m, "manager"))
            .transpose()?;
        (project, manager)
    };

    let crew_limit = u32::try_from(row.crew_limit)
        .with_context(|| format!("invalid crew_limit for agent {}", row.handle))?;
    let max_sessions = u32::try_from(row.max_claims)
        .with_context(|| format!("invalid max_claims for agent {}", row.handle))?
        .max(1);
    let max_web_sessions = if kind == Kind::Owner { 4 } else { 1 };

    Ok(Badge {
        schema_version: 2,
        id,
        handle: row.handle.clone(),
        name: clamp_non_empty(&row.name, 80, &row.handle),
        note: clamp_non_empty(&row.note, 160, "imported from commons"),
        kind,
        bearer,
        audience,
        project,
        manager,
        runtime: RuntimeInfo {
            harness: clamp_non_empty(&row.harness, 80, "unknown"),
            model: row.model,
        },
        term,
        limits: Limits {
            crew_limit,
            max_sessions,
            max_web_sessions,
        },
        created_by: parse_badge_id(&row.created_by, "created_by")?,
        requested_by: None,
        created_at: row.created_at,
        life,
    })
}

fn map_kind(raw: &str) -> Result<(Kind, Bearer, Audience)> {
    match raw {
        "owner" => Ok((Kind::Owner, Bearer::Person, Audience::InHouse)),
        "chief" => Ok((Kind::Chief, Bearer::Agent, Audience::InHouse)),
        "manager" => Ok((Kind::Manager, Bearer::Agent, Audience::InHouse)),
        "member" => Ok((Kind::Member, Bearer::Agent, Audience::InHouse)),
        "session" => Ok((Kind::Session, Bearer::Agent, Audience::InHouse)),
        // sage-badge has no Bot kind; commons bot identities map to standing Member badges.
        "bot" => Ok((Kind::Member, Bearer::Agent, Audience::InHouse)),
        "worker" => Ok((Kind::Worker, Bearer::Agent, Audience::InHouse)),
        "reviewer" => Ok((Kind::Reviewer, Bearer::Agent, Audience::InHouse)),
        "visitor" => Ok((Kind::Visitor, Bearer::Agent, Audience::Guest)),
        other => bail!("unknown commons agent kind '{other}'"),
    }
}

fn map_life(state: &str) -> Result<BadgeLife> {
    match state {
        "issued" | "active" => Ok(BadgeLife::Active),
        "retired" => Ok(BadgeLife::Retired),
        other => bail!("unknown commons agent life state '{other}'"),
    }
}

fn map_term(kind: Kind, life: BadgeLife, life_at: Option<i64>, created_at: i64, now: i64) -> Term {
    if kind.is_standing() {
        return Term::Standing;
    }
    let until = if life == BadgeLife::Retired {
        life_at.unwrap_or(created_at)
    } else {
        now.saturating_add(DEFAULT_TIMEBOXED_TTL_MS)
    };
    Term::Until { until }
}

fn read_doors(conn: &Connection, catalogue: &DoorCatalogue, badges: &[Badge]) -> Result<Vec<Door>> {
    let by_id: HashMap<BadgeId, &Badge> = badges.iter().map(|b| (b.id, b)).collect();
    let mut stmt = conn.prepare(
        "SELECT agent, channel, grant_name FROM grants ORDER BY agent, channel, grant_name",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;

    let mut doors = Vec::new();
    for row in rows {
        let (agent_s, channel, grant_name) = row?;
        let badge_id = parse_badge_id(&agent_s, "grants.agent")?;
        let Some(badge) = by_id.get(&badge_id) else {
            continue;
        };
        if badge.kind.is_privileged() || !matches!(grant_name.as_str(), "read" | "post") {
            continue;
        }
        let spec = DoorSpec {
            service: Service::Commons,
            scope: Scope::Channel(channel),
            right: grant_name,
            max_live: None,
        };
        if catalogue
            .validate_grant(badge.kind, badge.audience, &spec)
            .is_ok()
        {
            doors.push(Door {
                badge: badge.id,
                service: spec.service,
                scope: spec.scope,
                right: spec.right,
                max_live: spec.max_live,
            });
        }
    }
    Ok(doors)
}

fn read_pool_extra(conn: &Connection) -> Result<Vec<PoolEntry>> {
    let has_table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pool_extra')",
        [],
        |row| row.get(0),
    )?;
    if !has_table {
        return Ok(Vec::new());
    }

    let mut stmt = conn.prepare("SELECT entry FROM pool_extra ORDER BY added_at, handle")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut entries = Vec::new();
    for row in rows {
        let json_str = row?;
        let entry: PoolEntry =
            serde_json::from_str(&json_str).context("parse pool_extra entry JSON")?;
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_badge_id(raw: &str, field: &str) -> Result<BadgeId> {
    let uuid = Uuid::parse_str(raw).with_context(|| format!("parse {field} uuid '{raw}'"))?;
    Ok(BadgeId(uuid))
}

fn clamp_non_empty(raw: &str, max_chars: usize, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.chars().take(max_chars).collect();
    }
    let clamped: String = trimmed.chars().take(max_chars).collect();
    let final_trimmed = clamped.trim();
    if final_trimmed.is_empty() {
        fallback.chars().take(max_chars).collect()
    } else {
        final_trimmed.to_string()
    }
}
