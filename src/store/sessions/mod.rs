//! Session opening, renewal, credential checks, and expiry sweeping.
//!
//! Every operation reads live state from SQLite (there is deliberately no
//! `check` cache). Mutating paths run in `BEGIN IMMEDIATE` transactions and
//! append audit, stream, and alert rows alongside the state change. Refusals
//! that must leave an alert behind (a second session or a binding mismatch)
//! commit that alert in an explicit transaction before returning the
//! refusal, because `with_immediate_tx` rolls back on `Err`.

mod manage;
mod open;
mod phone;
mod sweep;

pub use phone::{AuthCodeExchangeOutcome, AuthCodeMintReq, AuthorizeMintOutcome};

#[cfg(test)]
#[path = "../sessions_tests.rs"]
mod tests;

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{compute_open_bounds, is_badge_valid, session_next, SessionEvent};
use crate::secret::Secret;
use crate::store::badges::load_badge_conn;
use crate::token::mint_secret;
use crate::types::{
    Badge, BadgeId, BadgeLife, Fingerprint, InviteLife, Kind, SessionChannel, SessionId,
    SessionLife, SessionRecord, SessionVia,
};

const SESSION_COLUMNS: &str =
    "id, badge_id, binding, fingerprint_json, via, opened_at, until, max_until, launched_by, life";

pub(crate) fn require_badge_conn(conn: &Connection, id: BadgeId) -> Result<Badge, BadgeError> {
    load_badge_conn(conn, id)?.ok_or_else(|| {
        BadgeError::refused(
            "unknown_badge",
            format!("no badge with id '{}'", id.0),
            "issue the badge before using it",
        )
    })
}

pub(crate) fn require_badge_tx(tx: &Transaction<'_>, id: BadgeId) -> Result<Badge, BadgeError> {
    require_badge_conn(tx, id)
}

pub(crate) fn session_via_str(via: SessionVia) -> &'static str {
    match via {
        SessionVia::Passkey => "passkey",
        SessionVia::Link => "link",
        SessionVia::Invite => "invite",
        SessionVia::Launcher => "launcher",
    }
}

pub(crate) fn parse_session_via(text: &str) -> Option<SessionVia> {
    match text.to_ascii_lowercase().as_str() {
        "passkey" => Some(SessionVia::Passkey),
        "link" => Some(SessionVia::Link),
        "invite" => Some(SessionVia::Invite),
        "launcher" => Some(SessionVia::Launcher),
        _ => None,
    }
}

pub(crate) fn session_channel_str(channel: SessionChannel) -> &'static str {
    match channel {
        SessionChannel::Agent => "agent",
        SessionChannel::Web => "web",
    }
}

pub(crate) fn parse_session_life(text: &str) -> Option<SessionLife> {
    match text.to_ascii_lowercase().as_str() {
        "none" => Some(SessionLife::None),
        "live" => Some(SessionLife::Live),
        "ended" => Some(SessionLife::Ended),
        "revoked" => Some(SessionLife::Revoked),
        "lapsed" => Some(SessionLife::Lapsed),
        _ => None,
    }
}

pub(crate) fn parse_badge_life(text: &str) -> Option<BadgeLife> {
    match text.to_ascii_lowercase().as_str() {
        "none" => Some(BadgeLife::None),
        "active" => Some(BadgeLife::Active),
        "suspended" => Some(BadgeLife::Suspended),
        "retired" => Some(BadgeLife::Retired),
        _ => None,
    }
}

pub(crate) fn parse_invite_life(text: &str) -> Option<InviteLife> {
    match text.to_ascii_lowercase().as_str() {
        "none" => Some(InviteLife::None),
        "minted" => Some(InviteLife::Minted),
        "redeemed" => Some(InviteLife::Redeemed),
        "withdrawn" => Some(InviteLife::Withdrawn),
        "lapsed" => Some(InviteLife::Lapsed),
        _ => None,
    }
}

pub(crate) fn refuse(code: &str, cause: impl Into<String>, fix: &str) -> BadgeError {
    BadgeError::refused(code, cause.into(), fix)
}

pub(crate) fn load_session_record(
    row: &rusqlite::Row<'_>,
) -> Result<Option<SessionRecord>, BadgeError> {
    let id_text: String = row.get("id")?;
    let badge_text: String = row.get("badge_id")?;
    let binding: String = row.get("binding")?;
    let fingerprint_json: String = row.get("fingerprint_json")?;
    let via_text: String = row.get("via")?;
    let opened_at: i64 = row.get("opened_at")?;
    let until: i64 = row.get("until")?;
    let max_until: i64 = row.get("max_until")?;
    let launched_by: Option<String> = row.get("launched_by")?;
    let life_text: String = row.get("life")?;
    let fingerprint: Fingerprint = serde_json::from_str(&fingerprint_json)?;
    let Some(via) = parse_session_via(&via_text) else {
        return Ok(None);
    };
    let Some(life) = parse_session_life(&life_text) else {
        return Ok(None);
    };
    let Ok(id) = Uuid::parse_str(&id_text) else {
        return Ok(None);
    };
    let Ok(badge) = Uuid::parse_str(&badge_text) else {
        return Ok(None);
    };
    Ok(Some(SessionRecord {
        id: SessionId(id),
        badge: BadgeId(badge),
        binding,
        fingerprint,
        via,
        opened_at,
        until,
        max_until,
        launched_by,
        life,
    }))
}

pub(crate) fn load_session_conn(
    conn: &Connection,
    id: SessionId,
) -> Result<Option<SessionRecord>, BadgeError> {
    let sql = format!("SELECT {SESSION_COLUMNS} FROM sessions WHERE id = ?1");
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut rows = stmt.query(params![id.0.to_string()])?;
    match rows.next()? {
        Some(row) => load_session_record(row),
        None => Ok(None),
    }
}

pub(crate) fn load_session_tx(
    tx: &Transaction<'_>,
    id: SessionId,
) -> Result<Option<SessionRecord>, BadgeError> {
    load_session_conn(tx, id)
}

pub(crate) fn insert_session_tx(
    tx: &Transaction<'_>,
    session: &SessionRecord,
    cred_hash: &str,
) -> Result<(), BadgeError> {
    let fingerprint_json = serde_json::to_string(&session.fingerprint)?;
    tx.execute(
        "INSERT INTO sessions \
         (id, badge_id, cred_hash, binding, fingerprint_json, via, channel, \
          opened_at, until, max_until, launched_by, life) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            session.id.0.to_string(),
            session.badge.0.to_string(),
            cred_hash,
            session.binding,
            fingerprint_json,
            session_via_str(session.via),
            session_channel_str(session.via.channel()),
            session.opened_at,
            session.until,
            session.max_until,
            session.launched_by,
            session.life.as_str(),
        ],
    )?;
    Ok(())
}

pub(crate) fn count_live_tx(
    tx: &Transaction<'_>,
    badge: BadgeId,
    channel: Option<SessionChannel>,
    now: i64,
) -> Result<i64, BadgeError> {
    let count = match channel {
        Some(channel) => tx.query_row(
            "SELECT COUNT(*) FROM sessions \
             WHERE badge_id = ?1 AND channel = ?2 AND life = 'live' \
             AND until > ?3 AND max_until > ?3",
            params![badge.0.to_string(), session_channel_str(channel), now],
            |row| row.get::<_, i64>(0),
        )?,
        None => tx.query_row(
            "SELECT COUNT(*) FROM sessions \
             WHERE badge_id = ?1 AND life = 'live' \
             AND until > ?2 AND max_until > ?2",
            params![badge.0.to_string(), now],
            |row| row.get::<_, i64>(0),
        )?,
    };
    Ok(count)
}

pub(crate) fn first_live_fingerprint_tx(
    tx: &Transaction<'_>,
    badge: BadgeId,
    channel: SessionChannel,
    now: i64,
) -> Result<Option<Fingerprint>, BadgeError> {
    let found = tx
        .query_row(
            "SELECT fingerprint_json FROM sessions \
             WHERE badge_id = ?1 AND channel = ?2 AND life = 'live' \
             AND until > ?3 AND max_until > ?3 \
             ORDER BY opened_at ASC, id ASC LIMIT 1",
            params![badge.0.to_string(), session_channel_str(channel), now],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    match found {
        Some(text) => Ok(serde_json::from_str(&text).ok()),
        None => Ok(None),
    }
}

pub(crate) fn channel_limit(badge: &Badge, channel: SessionChannel) -> u32 {
    match channel {
        SessionChannel::Agent => badge.limits.max_sessions,
        SessionChannel::Web => badge.limits.max_web_sessions,
    }
}

pub(crate) fn require_active_privileged_tx(
    tx: &Transaction<'_>,
    actor: BadgeId,
    now: i64,
) -> Result<Badge, BadgeError> {
    let badge = require_badge_tx(tx, actor)?;
    if !matches!(badge.kind, Kind::Owner | Kind::Chief)
        || !is_badge_valid(badge.life, badge.term, now)
    {
        return Err(refuse(
            "actor_not_privileged",
            format!("actor '{}' is not an active owner or chief", actor.0),
            "act as the active owner or chief badge",
        ));
    }
    Ok(badge)
}

pub(crate) fn require_active_owner_tx(
    tx: &Transaction<'_>,
    actor: BadgeId,
    now: i64,
) -> Result<Badge, BadgeError> {
    let badge = require_badge_tx(tx, actor)?;
    if badge.kind != Kind::Owner || !is_badge_valid(badge.life, badge.term, now) {
        return Err(refuse(
            "actor_not_owner",
            format!("actor '{}' is not an active owner", actor.0),
            "act as the active owner badge",
        ));
    }
    Ok(badge)
}

pub(crate) fn binding_mismatch_refusal(badge: BadgeId) -> BadgeError {
    refuse(
        "binding_mismatch",
        format!(
            "client fingerprint does not match the binding of the session for badge '{}'",
            badge.0
        ),
        "retry from the same bound client, or open a new bound session",
    )
}

pub(crate) fn open_session_record(
    badge: BadgeId,
    via: SessionVia,
    fingerprint: Fingerprint,
    renew_length_ms: i64,
    launched_by: Option<&str>,
    now: i64,
) -> Result<(SessionRecord, Secret), BadgeError> {
    let (until, max_until) =
        compute_open_bounds(now, renew_length_ms).map_err(BadgeError::Refused)?;
    let binding = fingerprint.derive_binding();
    let _ = session_next(SessionLife::None, SessionEvent::Open).map_err(BadgeError::Refused)?;
    let secret = mint_secret();
    let record = SessionRecord {
        id: SessionId::new_v7(),
        badge,
        binding,
        fingerprint,
        via,
        opened_at: now,
        until,
        max_until,
        launched_by: launched_by.map(ToString::to_string),
        life: SessionLife::Live,
    };
    Ok((record, secret))
}
