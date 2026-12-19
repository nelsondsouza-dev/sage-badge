//! Owner initialisation and direct badge issuance.

use rusqlite::{params, Transaction};

use crate::error::BadgeError;
use crate::store::badges::helpers::{
    badge_payload, issue_life, receipt_badge, refused, require_owner_chief, resolve_handle,
    save_badge_receipt,
};
use crate::store::badges::rows::{insert_badge_tx, pool_extra_conn, used_handles_conn};
use crate::store::badges::tx::{append_audit_tx, append_stream_tx, Audit};
use crate::store::{BadgeStore, IssueBadgeReq};
use crate::types::{Audience, Badge, BadgeId, Bearer, Kind, Limits, RuntimeInfo, Term};

fn count_live_managers(tx: &Transaction<'_>, project: &str) -> Result<i64, BadgeError> {
    Ok(tx.query_row(
        "SELECT COUNT(*) FROM badges WHERE kind='manager' AND project=?1 AND life IN ('active','suspended')",
        params![project],
        |r| r.get(0),
    )?)
}

fn check_issue_kind(
    kind: Kind,
    project: &Option<String>,
    tx: &Transaction<'_>,
) -> Result<(), BadgeError> {
    if kind == Kind::Owner {
        return Err(refused(
            "owner_issue_forbidden",
            "an owner badge may not be issued via issue_badge",
            "use init_owner for the owner badge",
        ));
    }
    if kind == Kind::Manager {
        if let Some(proj) = project {
            if count_live_managers(tx, proj)? > 0 {
                return Err(refused(
                    "duplicate_manager",
                    format!("project '{proj}' already has a live manager"),
                    "use the existing manager for this project",
                ));
            }
        }
    }
    Ok(())
}

fn owner_badge(handle: &str, name: &str, now: i64) -> Result<Badge, BadgeError> {
    let id = BadgeId::new_v7();
    Ok(Badge {
        schema_version: 2,
        id,
        handle: handle.to_string(),
        name: name.to_string(),
        note: "owner badge".to_string(),
        kind: Kind::Owner,
        bearer: Bearer::Person,
        audience: Audience::InHouse,
        project: None,
        manager: None,
        runtime: RuntimeInfo {
            harness: "passkey".to_string(),
            model: None,
        },
        term: Term::Standing,
        limits: Limits {
            crew_limit: u32::MAX,
            max_sessions: 4,
            max_web_sessions: 4,
        },
        created_by: id,
        requested_by: None,
        created_at: now,
        life: issue_life()?,
    })
}

fn audit_issue(
    tx: &Transaction<'_>,
    now: i64,
    actor: BadgeId,
    badge: &Badge,
    op: &str,
    command_id: Option<&str>,
) -> Result<(), BadgeError> {
    append_audit_tx(
        tx,
        Audit::new(now).actor(actor).command(command_id),
        op,
        &badge.id.0.to_string(),
        "active",
    )?;
    append_stream_tx(tx, now, "badge.issued", badge.id, &badge_payload(badge))?;
    save_badge_receipt(tx, command_id, op, badge, now)
}

impl BadgeStore {
    pub fn init_owner(
        &self,
        handle: &str,
        name: &str,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, catalogue, pool| {
            if let Some(b) = receipt_badge(tx, command_id, "init_owner")? {
                return Ok(b);
            }
            let count: i64 =
                tx.query_row("SELECT COUNT(*) FROM badges WHERE kind='owner'", [], |r| {
                    r.get(0)
                })?;
            if count > 0 {
                return Err(refused(
                    "owner_already_initialized",
                    "an owner badge already exists",
                    "use the existing owner badge",
                ));
            }
            let badge = owner_badge(handle, name, now)?;
            insert_badge_tx(tx, catalogue, pool, &badge, &[])?;
            audit_issue(tx, now, badge.id, &badge, "init_owner", command_id)?;
            Ok(badge)
        })
    }

    pub fn issue_badge(
        &self,
        actor: BadgeId,
        req: IssueBadgeReq,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Badge, BadgeError> {
        self.with_immediate_tx(|tx, catalogue, pool| {
            if let Some(b) = receipt_badge(tx, command_id, "issue_badge")? {
                return Ok(b);
            }
            let actor_b = require_owner_chief(tx, actor, now)?;
            let IssueBadgeReq {
                handle,
                name,
                note,
                kind,
                bearer,
                audience,
                project,
                manager,
                harness,
                model,
                term,
                limits,
                doors,
            } = req;
            check_issue_kind(kind, &project, tx)?;
            let used = used_handles_conn(tx)?;
            let extra = pool_extra_conn(tx)?;
            let (handle, bname, note) = resolve_handle(pool, &extra, &used, handle, name, note)?;
            let badge = Badge {
                schema_version: 2,
                id: BadgeId::new_v7(),
                handle,
                name: bname,
                note,
                kind,
                bearer,
                audience,
                project,
                manager,
                runtime: RuntimeInfo { harness, model },
                term,
                limits,
                created_by: actor_b.id,
                requested_by: None,
                created_at: now,
                life: issue_life()?,
            };
            insert_badge_tx(tx, catalogue, pool, &badge, &doors)?;
            audit_issue(tx, now, actor_b.id, &badge, "issue_badge", command_id)?;
            Ok(badge)
        })
    }
}
