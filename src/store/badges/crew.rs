//! Crew requests: a manager or session badge asks the chief to issue a worker.

use rusqlite::{params, Transaction};
use serde_json::Value;

use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::machines::compute_open_bounds;
use crate::pool::NamePool;
use crate::secret::Secret;
use crate::store::badges::helpers::{
    issue_life, load_required_tx, payload_with, refused, require_active, resolve_handle,
};
use crate::store::badges::rows::{
    insert_badge_tx, load_active_chief_tx, pool_extra_conn, used_handles_conn,
};
use crate::store::badges::tx::{
    append_audit_tx, append_stream_tx, check_receipt_tx, save_receipt_tx, Audit,
};
use crate::store::{BadgeStore, CrewReq};
use crate::token::{hash_secret, mint_secret};
use crate::types::{
    Badge, BadgeId, Bearer, DoorSpec, Fingerprint, Kind, Limits, RuntimeInfo, Scope, SessionId,
    SessionLife, SessionRecord, SessionVia, Term,
};

fn check_crew_receipt(tx: &Transaction<'_>, command_id: Option<&str>) -> Result<(), BadgeError> {
    if let Some(cmd) = command_id {
        if check_receipt_tx(tx, cmd, "crew_request")?.is_some() {
            return Err(refused(
                "command_already_applied",
                "crew_request already committed; original session secret was shown once",
                "use the session secret returned on the initial call or session-rejoin",
            ));
        }
    }
    Ok(())
}

fn check_crew_requester(req_b: &Badge, req: &CrewReq) -> Result<String, BadgeError> {
    if !matches!(req_b.kind, Kind::Manager | Kind::Session) {
        return Err(refused(
            "forbidden_actor",
            format!("badge {} may not request crew", req_b.handle),
            "use a manager or session badge",
        ));
    }
    if req_b.limits.crew_limit == 0 {
        return Err(refused(
            "crew_limit_zero",
            "requester has a crew limit of zero",
            "raise the requester's crew limit first",
        ));
    }
    if !matches!(req.kind, Kind::Worker | Kind::Reviewer) {
        return Err(refused(
            "invalid_crew_kind",
            format!("crew kind {:?} is not worker or reviewer", req.kind),
            "request a worker or reviewer badge",
        ));
    }
    req_b.project.clone().ok_or_else(|| {
        refused(
            "missing_project",
            "requester has no project for crew scope",
            "use a requester that belongs to a project",
        )
    })
}

fn check_crew_limit_count(
    tx: &Transaction<'_>,
    req_b: &Badge,
    requester: BadgeId,
) -> Result<(), BadgeError> {
    let count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM badges WHERE requested_by=?1 AND kind IN ('worker','reviewer') AND life IN ('active','suspended')",
        params![requester.0.to_string()],
        |r| r.get(0),
    )?;
    if count >= i64::from(req_b.limits.crew_limit) {
        return Err(refused(
            "crew_limit_exceeded",
            format!("requester already has {count} live crew badges"),
            "retire crew or raise the crew limit",
        ));
    }
    Ok(())
}

fn require_chief_badge(tx: &Transaction<'_>) -> Result<Badge, BadgeError> {
    load_active_chief_tx(tx)?.ok_or_else(|| {
        refused(
            "no_active_chief",
            "no active chief badge exists",
            "issue a chief badge first",
        )
    })
}

struct PreparedCrew {
    badge: Badge,
    doors: Vec<DoorSpec>,
    renew_length_ms: i64,
    fingerprint: Fingerprint,
}

fn prepare_crew(
    tx: &Transaction<'_>,
    catalogue: &DoorCatalogue,
    pool: &NamePool,
    requester: BadgeId,
    req: CrewReq,
    now: i64,
) -> Result<PreparedCrew, BadgeError> {
    let req_b = load_required_tx(tx, requester)?;
    require_active(&req_b, now)?;
    let project = check_crew_requester(&req_b, &req)?;
    check_crew_limit_count(tx, &req_b, requester)?;
    let chief = require_chief_badge(tx)?;
    let scope = Scope::Project(project.clone());
    let doors = catalogue
        .default_doors(req.kind, req_b.audience, &scope)
        .map_err(BadgeError::Refused)?;
    compute_open_bounds(now, req.renew_length_ms).map_err(BadgeError::Refused)?;
    let CrewReq {
        kind,
        handle,
        name,
        note,
        until_ms,
        renew_length_ms,
        fingerprint,
        harness,
        model,
    } = req;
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
        bearer: Bearer::Agent,
        audience: req_b.audience,
        project: Some(project),
        manager: Some(requester),
        runtime: RuntimeInfo { harness, model },
        term: Term::Until { until: until_ms },
        limits: Limits {
            crew_limit: 0,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        created_by: chief.id,
        requested_by: Some(requester),
        created_at: now,
        life: issue_life()?,
    };
    Ok(PreparedCrew {
        badge,
        doors,
        renew_length_ms,
        fingerprint,
    })
}

fn insert_crew_session(
    tx: &Transaction<'_>,
    badge: &Badge,
    fingerprint: &Fingerprint,
    renew_length_ms: i64,
    now: i64,
) -> Result<(SessionRecord, Secret), BadgeError> {
    let (until, max_until) =
        compute_open_bounds(now, renew_length_ms).map_err(BadgeError::Refused)?;
    let secret = mint_secret();
    let session = SessionRecord {
        id: SessionId::new_v7(),
        badge: badge.id,
        binding: fingerprint.derive_binding(),
        fingerprint: fingerprint.clone(),
        via: SessionVia::Launcher,
        opened_at: now,
        until,
        max_until,
        launched_by: None,
        life: SessionLife::Live,
    };
    tx.execute(
        "INSERT INTO sessions (id,badge_id,cred_hash,binding,fingerprint_json,via,channel,opened_at,until,max_until,launched_by,life) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            session.id.0.to_string(),
            badge.id.0.to_string(),
            hash_secret(&secret),
            session.binding,
            serde_json::to_string(&session.fingerprint)?,
            "launcher",
            "agent",
            session.opened_at,
            session.until,
            session.max_until,
            session.launched_by,
            "live"
        ],
    )?;
    Ok((session, secret))
}

fn audit_crew(
    tx: &Transaction<'_>,
    now: i64,
    requester: BadgeId,
    badge: &Badge,
    session: &SessionRecord,
    command_id: Option<&str>,
) -> Result<(), BadgeError> {
    append_audit_tx(
        tx,
        Audit::new(now)
            .actor(requester)
            .session(session.id)
            .command(command_id),
        "crew_request",
        &badge.id.0.to_string(),
        "active",
    )?;
    let payload = payload_with(
        badge,
        &[(
            "session",
            serde_json::to_value(session).unwrap_or(Value::Null),
        )],
    );
    append_stream_tx(tx, now, "badge.issued", badge.id, &payload)?;
    if let Some(c) = command_id {
        let outcome = serde_json::to_string(&(badge.clone(), session.clone()))?;
        save_receipt_tx(tx, c, "crew_request", &outcome, now)?;
    }
    Ok(())
}

impl BadgeStore {
    pub fn crew_request(
        &self,
        requester: BadgeId,
        req: CrewReq,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<(Badge, SessionRecord, Secret), BadgeError> {
        self.with_immediate_tx(|tx, catalogue, pool| {
            check_crew_receipt(tx, command_id)?;
            let prepared = prepare_crew(tx, catalogue, pool, requester, req, now)?;
            insert_badge_tx(tx, catalogue, pool, &prepared.badge, &prepared.doors)?;
            let (session, secret) = insert_crew_session(
                tx,
                &prepared.badge,
                &prepared.fingerprint,
                prepared.renew_length_ms,
                now,
            )?;
            audit_crew(tx, now, requester, &prepared.badge, &session, command_id)?;
            Ok((prepared.badge, session, secret))
        })
    }
}
