//! Redeeming an invite into a new badge or a new session.

use std::collections::HashSet;

use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::json;

use crate::error::BadgeError;
use crate::machines::{is_badge_valid, path_ok};
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_alert_tx, append_audit_tx, append_stream_tx, insert_badge_tx};
use crate::store::invites::shared::{
    bearer_of, consume_invite_minted_tx, load_invite_row_by_hash, make_session, refuse_invite,
    InviteRow, ONE_HOUR_MS,
};
use crate::store::sessions::{
    count_live_tx, insert_session_tx, require_badge_tx, session_channel_str,
};
use crate::store::BadgeStore;
use crate::token::hash_secret;
use crate::types::{
    validate_handle_refusal, AlertKind, Badge, BadgeId, Fingerprint, InviteOffer, Kind,
    RuntimeInfo, SessionRecord, SessionVia,
};

fn peek_invite(
    store: &BadgeStore,
    code: &Secret,
    now: i64,
) -> Result<Option<InviteRow>, BadgeError> {
    let code_hash = hash_secret(code);
    store.with_conn(|conn, _, _| load_invite_row_by_hash(conn, code, &code_hash, now))
}

fn first_live_fingerprint(
    tx: &Transaction<'_>,
    target_id: BadgeId,
    channel: crate::types::SessionChannel,
    now: i64,
    fallback: &Fingerprint,
) -> Fingerprint {
    let found = tx
        .query_row(
            "SELECT fingerprint_json FROM sessions \
             WHERE badge_id = ?1 AND channel = ?2 AND life = 'live' \
             AND until > ?3 AND max_until > ?3 \
             ORDER BY opened_at ASC, id ASC LIMIT 1",
            params![target_id.0.to_string(), session_channel_str(channel), now],
            |row| row.get::<_, String>(0),
        )
        .optional();
    match found {
        Ok(Some(text)) => {
            serde_json::from_str::<Fingerprint>(&text).unwrap_or_else(|_| fallback.clone())
        }
        _ => fallback.clone(),
    }
}

fn check_session_limit(
    tx: &Transaction<'_>,
    target_id: BadgeId,
    target: &Badge,
    fp: &Fingerprint,
    invite: &InviteRow,
    now: i64,
) -> Result<Option<BadgeError>, BadgeError> {
    let channel = SessionVia::Invite.channel();
    let live_now = count_live_tx(tx, target_id, Some(channel), now)?;
    let limit = i64::from(target.limits.max_sessions);
    if live_now < limit {
        return Ok(None);
    }
    let first_fp = first_live_fingerprint(tx, target_id, channel, now, fp);
    append_alert_tx(tx, target_id, AlertKind::SecondSession, &first_fp, fp, now)?;
    append_audit_tx(
        tx,
        Audit::new(now).actor(target_id),
        "invite_redeem",
        &invite.id,
        "refused:second_session",
    )?;
    Ok(Some(refuse_invite(
        "second_session",
        format!(
            "badge '{}' already has {} live session(s) on the agent channel",
            target_id.0, live_now
        ),
        "end or revoke the existing session, or rejoin atomically",
    )))
}

fn load_invite_target(
    tx: &Transaction<'_>,
    target_id: BadgeId,
    now: i64,
) -> Result<Badge, BadgeError> {
    let target = require_badge_tx(tx, target_id)?;
    if !is_badge_valid(target.life, target.term, now) {
        return Err(refuse_invite(
            "badge_not_valid",
            format!("badge '{}' is not active and within its term", target_id.0),
            "reinstate the badge or extend its term before redeeming",
        ));
    }
    path_ok(target.kind, SessionVia::Invite, false, false).map_err(BadgeError::Refused)?;
    Ok(target)
}

fn finish_new_session(
    tx: &Transaction<'_>,
    target: &Badge,
    invite: &InviteRow,
    fp: Fingerprint,
    renew_length_ms: i64,
    now: i64,
) -> Result<(Badge, SessionRecord, Secret), BadgeError> {
    consume_invite_minted_tx(tx, invite)?;
    let renew_ms = if renew_length_ms > 0 {
        renew_length_ms
    } else {
        ONE_HOUR_MS
    };
    let (record, secret) = make_session(target.id, SessionVia::Invite, fp, renew_ms, None, now)?;
    insert_session_tx(tx, &record, &hash_secret(&secret))?;
    append_audit_tx(
        tx,
        Audit::new(now).actor(target.id).session(record.id),
        "invite_redeem",
        &invite.id,
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "session.opened",
        target.id,
        &json!({
            "session_id": record.id.0.to_string(),
            "via": "invite",
            "channel": session_channel_str(SessionVia::Invite.channel()),
            "until": record.until,
            "max_until": record.max_until,
            "invite_id": invite.id,
        }),
    )?;
    Ok((target.clone(), record, secret))
}

struct NewBadgeOffer {
    kind: Kind,
    audience: crate::types::Audience,
    project: Option<String>,
    manager: Option<BadgeId>,
    handle: Option<String>,
    name: Option<String>,
    note: Option<String>,
    doors: Vec<crate::types::DoorSpec>,
    limits: crate::types::Limits,
    term: crate::types::Term,
}

fn unpack_new_badge(offer: InviteOffer) -> Result<NewBadgeOffer, BadgeError> {
    let InviteOffer::NewBadge {
        kind,
        audience,
        project,
        manager,
        handle,
        name,
        note,
        doors,
        limits,
        term,
    } = offer
    else {
        return Err(BadgeError::Internal(
            "invite offer changed variant".to_string(),
        ));
    };
    Ok(NewBadgeOffer {
        kind,
        audience,
        project,
        manager,
        handle,
        name,
        note,
        doors,
        limits,
        term,
    })
}

fn used_handles_tx(tx: &Transaction<'_>) -> Result<HashSet<String>, BadgeError> {
    let mut used: HashSet<String> = HashSet::new();
    let mut stmt = tx.prepare("SELECT handle FROM badges")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        used.insert(row.get::<_, String>("handle")?);
    }
    Ok(used)
}

fn resolve_invited_identity(
    offer: &NewBadgeOffer,
    used: &HashSet<String>,
    pool: &crate::pool::NamePool,
) -> Result<(String, String, String), BadgeError> {
    let pool_entry = if offer.handle.is_none() {
        Some(pool.next_free(used, &[]).ok_or_else(|| {
            refuse_invite(
                "pool_exhausted",
                "no free handle remains in the name pool",
                "add pool entries before redeeming this invite",
            )
        })?)
    } else {
        None
    };
    let final_handle = match &offer.handle {
        Some(handle) => {
            if used.contains(handle) {
                return Err(refuse_invite(
                    "duplicate_handle",
                    format!("handle '{handle}' is already taken"),
                    "pick an unused handle for this invite",
                ));
            }
            handle.clone()
        }
        None => pool_entry
            .map(|entry| entry.handle.clone())
            .ok_or_else(|| {
                refuse_invite(
                    "pool_exhausted",
                    "no free handle remains in the name pool",
                    "add pool entries before redeeming this invite",
                )
            })?,
    };
    validate_handle_refusal(&final_handle, false).map_err(BadgeError::Refused)?;
    let final_name = offer
        .name
        .clone()
        .or_else(|| pool_entry.map(|entry| entry.name.clone()))
        .unwrap_or_else(|| final_handle.clone());
    let final_note = offer
        .note
        .clone()
        .or_else(|| pool_entry.map(|entry| entry.note.clone()))
        .unwrap_or_else(|| "invited badge".to_string());
    Ok((final_handle, final_name, final_note))
}

fn build_invited_badge(
    offer: &NewBadgeOffer,
    identity: (String, String, String),
    invite: &InviteRow,
    fp: &Fingerprint,
    now: i64,
) -> Badge {
    let (handle, name, note) = identity;
    Badge {
        schema_version: 2,
        id: BadgeId::new_v7(),
        handle,
        name,
        note,
        kind: offer.kind,
        bearer: bearer_of(offer.kind),
        audience: offer.audience,
        project: offer.project.clone(),
        manager: offer.manager,
        runtime: RuntimeInfo {
            harness: fp.harness.clone(),
            model: None,
        },
        term: offer.term,
        limits: offer.limits,
        created_by: invite.minted_by,
        requested_by: None,
        created_at: now,
        life: crate::types::BadgeLife::Active,
    }
}

fn redeem_new_badge_tx(
    tx: &Transaction<'_>,
    catalogue: &crate::doors::DoorCatalogue,
    pool: &crate::pool::NamePool,
    invite: &InviteRow,
    fp: Fingerprint,
    now: i64,
) -> Result<(Badge, SessionRecord, Secret), BadgeError> {
    let offer = unpack_new_badge(invite.offer.clone())?;
    if matches!(offer.kind, Kind::Owner | Kind::Chief) {
        return Err(refuse_invite(
            "invite_forbidden_for_privileged_kind",
            format!("invites may not offer a badge of kind {:?}", offer.kind),
            "owner uses passkey and chief uses its launcher",
        ));
    }
    for spec in &offer.doors {
        catalogue
            .validate_grant(offer.kind, offer.audience, spec)
            .map_err(BadgeError::Refused)?;
    }
    let used = used_handles_tx(tx)?;
    let identity = resolve_invited_identity(&offer, &used, pool)?;
    let new_badge = build_invited_badge(&offer, identity, invite, &fp, now);
    new_badge
        .validate_invariants()
        .map_err(BadgeError::Refused)?;
    consume_invite_minted_tx(tx, invite)?;
    insert_badge_tx(tx, catalogue, pool, &new_badge, &offer.doors)?;
    let (record, secret) =
        make_session(new_badge.id, SessionVia::Invite, fp, ONE_HOUR_MS, None, now)?;
    insert_session_tx(tx, &record, &hash_secret(&secret))?;
    append_audit_tx(
        tx,
        Audit::new(now).actor(invite.minted_by).session(record.id),
        "invite_redeem",
        &invite.id,
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "badge.issued",
        new_badge.id,
        &json!({
            "handle": new_badge.handle,
            "kind": format!("{:?}", offer.kind),
            "invite_id": invite.id,
        }),
    )?;
    append_stream_tx(
        tx,
        now,
        "session.opened",
        new_badge.id,
        &json!({
            "session_id": record.id.0.to_string(),
            "via": "invite",
            "channel": "agent",
            "until": record.until,
            "max_until": record.max_until,
            "invite_id": invite.id,
        }),
    )?;
    Ok((new_badge, record, secret))
}

impl BadgeStore {
    pub fn redeem_invite(
        &self,
        code: &Secret,
        fp: Fingerprint,
        now: i64,
    ) -> Result<(Badge, SessionRecord, Secret), BadgeError> {
        let Some(invite) = peek_invite(self, code, now)? else {
            return Err(refuse_invite(
                "invalid_invite",
                "invite code does not match any invite",
                "present the invite code shown once at mint time",
            ));
        };
        match invite.offer.clone() {
            InviteOffer::NewSession {
                badge: target_id,
                renew_length_ms,
            } => self.redeem_new_session(target_id, &invite, fp, renew_length_ms, now),
            InviteOffer::NewBadge { .. } => self.with_immediate_tx(|tx, catalogue, pool| {
                redeem_new_badge_tx(tx, catalogue, pool, &invite, fp, now)
            }),
        }
    }
}

impl BadgeStore {
    fn redeem_new_session(
        &self,
        target_id: BadgeId,
        invite: &InviteRow,
        fp: Fingerprint,
        renew_length_ms: i64,
        now: i64,
    ) -> Result<(Badge, SessionRecord, Secret), BadgeError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BadgeError::Internal("store mutex poisoned".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target = load_invite_target(&tx, target_id, now)?;
        if let Some(err) = check_session_limit(&tx, target_id, &target, &fp, invite, now)? {
            tx.commit()?;
            return Err(err);
        }
        let result = finish_new_session(&tx, &target, invite, fp, renew_length_ms, now);
        if result.is_ok() {
            tx.commit()?;
        }
        result
    }
}
