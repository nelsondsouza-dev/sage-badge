//! 30-day sliding owner phone/web passkey sessions and single-use auth codes.

use rusqlite::{params, Transaction, TransactionBehavior};
use serde_json::json;
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{is_badge_valid, is_session_live, session_next, SessionEvent};
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_audit_tx, append_stream_tx};
use crate::store::sessions::open::{check_open_allowed, record_opened, record_second_session};
use crate::store::sessions::{
    insert_session_tx, load_session_conn, load_session_tx, refuse, require_badge_conn,
    require_badge_tx, session_channel_str, session_via_str,
};
use crate::store::BadgeStore;
use crate::token::{hash_secret, mint_auth_code, mint_secret, verify_secret};
use crate::types::{
    Badge, BadgeId, Fingerprint, Kind, Service, SessionId, SessionLife, SessionRecord, SessionVia,
    Term, AUTH_CODE_TTL_MS, PHONE_SESSION_TTL_MS,
};

#[derive(Debug, Clone, Copy)]
pub struct AuthCodeMintReq<'a> {
    pub door: &'a str,
    pub return_to: &'a str,
    pub state: &'a str,
}

#[derive(Debug, Clone)]
pub struct AuthorizeMintOutcome {
    pub code: Secret,
    pub session: SessionRecord,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCodeExchangeOutcome {
    pub badge_id: BadgeId,
    pub handle: String,
    pub kind: Kind,
    pub door: String,
    pub passkey_verified: bool,
    pub session_id: SessionId,
    pub session_expires_at_ms: i64,
}

struct AuthCodeRow {
    code_hash: String,
    badge_id: BadgeId,
    session_id: SessionId,
    door: String,
    expires_at_ms: i64,
    used_at_ms: Option<i64>,
}

fn checked_deadline(now: i64, ttl_ms: i64) -> Result<i64, BadgeError> {
    now.checked_add(ttl_ms).ok_or_else(|| {
        refuse(
            "session_bounds_overflow",
            "timestamp overflow",
            "use a realistic clock",
        )
    })
}

fn compute_sliding_until(now: i64, term: Term, ttl_ms: i64) -> Result<i64, BadgeError> {
    let candidate = checked_deadline(now, ttl_ms)?;
    Ok(match term {
        Term::Standing => candidate,
        Term::Until { until } => candidate.min(until),
    })
}

fn load_required_session_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<SessionRecord, BadgeError> {
    load_session_tx(tx, session_id)?.ok_or_else(|| {
        refuse(
            "unknown_session",
            format!("no session with id '{}'", session_id.0),
            "sign in again to open a session",
        )
    })
}

fn slide_owner_passkey_session_tx(
    tx: &Transaction<'_>,
    badge: &Badge,
    session: &SessionRecord,
    now: i64,
) -> Result<SessionRecord, BadgeError> {
    if badge.kind != Kind::Owner {
        return Err(refuse(
            "passkey_requires_owner",
            "phone passkey sessions require the owner badge",
            "sign in with the owner badge",
        ));
    }
    if session.via != SessionVia::Passkey {
        return Err(refuse(
            "passkey_session_required",
            "authorization requires a passkey-verified web session",
            "sign in again with a passkey",
        ));
    }
    if !is_badge_valid(badge.life, badge.term, now) {
        return Err(refuse(
            "badge_not_valid",
            format!("badge '{}' is not active and within its term", badge.id.0),
            "reinstate the badge or extend its term before continuing",
        ));
    }
    if !is_session_live(session.life, session.until, session.max_until, now) {
        return Err(refuse(
            "session_not_live",
            format!("session '{}' is not live", session.id.0),
            "sign in again with a passkey",
        ));
    }
    let new_until = compute_sliding_until(now, badge.term, PHONE_SESSION_TTL_MS)?;
    tx.execute(
        "UPDATE sessions SET until = ?1, max_until = ?2 WHERE id = ?3 AND life = 'live'",
        params![new_until, new_until, session.id.0.to_string()],
    )?;
    let mut updated = session.clone();
    updated.until = new_until;
    updated.max_until = new_until;
    Ok(updated)
}

fn load_auth_code_tx(tx: &Transaction<'_>, code: &Secret) -> Result<AuthCodeRow, BadgeError> {
    let code_hash = hash_secret(code);
    let mut stmt = tx.prepare_cached(
        "SELECT code_hash, badge_id, session_id, door, expires_at_ms, used_at_ms \
         FROM auth_codes WHERE code_hash = ?1",
    )?;
    let mut rows = stmt.query(params![code_hash])?;
    let found = match rows.next()? {
        Some(row) => Some((
            row.get::<_, String>("code_hash")?,
            row.get::<_, String>("badge_id")?,
            row.get::<_, String>("session_id")?,
            row.get::<_, String>("door")?,
            row.get::<_, i64>("expires_at_ms")?,
            row.get::<_, Option<i64>>("used_at_ms")?,
        )),
        None => None,
    }
    .filter(|(stored_hash, ..)| verify_secret(code, stored_hash));
    let Some((stored_hash, badge_text, session_text, door, expires_at_ms, used_at_ms)) = found
    else {
        return Err(refuse(
            "invalid_auth_code",
            "authorization code is unknown",
            "restart sign-in to obtain a fresh authorization code",
        ));
    };
    let badge_uuid = Uuid::parse_str(&badge_text)
        .map_err(|_| BadgeError::Internal("auth_code badge_id is not a uuid".to_string()))?;
    let session_uuid = Uuid::parse_str(&session_text)
        .map_err(|_| BadgeError::Internal("auth_code session_id is not a uuid".to_string()))?;
    Ok(AuthCodeRow {
        code_hash: stored_hash,
        badge_id: BadgeId(badge_uuid),
        session_id: SessionId(session_uuid),
        door,
        expires_at_ms,
        used_at_ms,
    })
}

fn validate_auth_code_row(row: &AuthCodeRow, door: &str, now: i64) -> Result<(), BadgeError> {
    if row.used_at_ms.is_some() {
        return Err(refuse(
            "auth_code_replayed",
            "authorization code has already been used",
            "restart sign-in to obtain a fresh authorization code",
        ));
    }
    if now >= row.expires_at_ms {
        return Err(refuse(
            "auth_code_expired",
            "authorization code has expired",
            "restart sign-in and exchange the code within 60 seconds",
        ));
    }
    if row.door != door {
        return Err(refuse(
            "door_mismatch",
            "authorization code is bound to a different door",
            "request an authorization code for the target door",
        ));
    }
    Ok(())
}

impl BadgeStore {
    pub fn open_phone_passkey_session(
        &self,
        badge: BadgeId,
        fp: Fingerprint,
        now: i64,
    ) -> Result<(SessionRecord, Secret), BadgeError> {
        let mut conn = match self.conn.lock() {
            Ok(conn) => conn,
            Err(_) => return Err(BadgeError::Internal("store mutex poisoned".to_string())),
        };
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let check = check_open_allowed(&tx, badge, SessionVia::Passkey, true, now)?;
        if check.live_now >= i64::from(check.limit) {
            let err = record_second_session(&tx, badge, SessionVia::Passkey, &check, &fp, now)?;
            tx.commit()?;
            return Err(err);
        }
        let until = compute_sliding_until(now, check.badge.term, PHONE_SESSION_TTL_MS)?;
        let _ = session_next(SessionLife::None, SessionEvent::Open).map_err(BadgeError::Refused)?;
        let secret = mint_secret();
        let record = SessionRecord {
            id: SessionId::new_v7(),
            badge,
            binding: fp.derive_binding(),
            fingerprint: fp,
            via: SessionVia::Passkey,
            opened_at: now,
            until,
            max_until: until,
            launched_by: None,
            life: SessionLife::Live,
        };
        insert_session_tx(&tx, &record, &hash_secret(&secret))?;
        record_opened(&tx, badge, SessionVia::Passkey, &record, now)?;
        tx.commit()?;
        Ok((record, secret))
    }

    pub fn touch_owner_passkey_session(
        &self,
        session_id: SessionId,
        now: i64,
    ) -> Result<SessionRecord, BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let session = load_required_session_tx(tx, session_id)?;
            let badge = require_badge_tx(tx, session.badge)?;
            slide_owner_passkey_session_tx(tx, &badge, &session, now)
        })
    }

    pub fn issue_auth_code_for_session(
        &self,
        session_id: SessionId,
        door: &str,
        return_to: &str,
        state: &str,
        now: i64,
    ) -> Result<AuthorizeMintOutcome, BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let session = load_required_session_tx(tx, session_id)?;
            let badge = require_badge_tx(tx, session.badge)?;
            let updated_session = slide_owner_passkey_session_tx(tx, &badge, &session, now)?;
            let expires_at_ms = checked_deadline(now, AUTH_CODE_TTL_MS)?;
            let (code, code_hash) = mint_auth_code();
            tx.execute(
                "INSERT INTO auth_codes \
                 (code_hash, badge_id, session_id, door, return_to, state, expires_at_ms, used_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                params![
                    code_hash,
                    badge.id.0.to_string(),
                    updated_session.id.0.to_string(),
                    door,
                    return_to,
                    state,
                    expires_at_ms,
                ],
            )?;
            append_audit_tx(
                tx,
                Audit::new(now).actor(badge.id).session(updated_session.id),
                "auth_code_issue",
                door,
                "ok",
            )?;
            append_stream_tx(
                tx,
                now,
                "auth_code.issued",
                badge.id,
                &json!({
                    "door": door,
                    "session_id": updated_session.id.0.to_string(),
                    "expires_at_ms": expires_at_ms,
                    "session_channel": session_channel_str(updated_session.via.channel()),
                    "session_via": session_via_str(updated_session.via),
                }),
            )?;
            Ok(AuthorizeMintOutcome {
                code,
                session: updated_session,
                expires_at_ms,
            })
        })
    }

    pub fn authorize_cookie_and_mint(
        &self,
        presented: &Secret,
        fp: &Fingerprint,
        on_owner_device: bool,
        req: AuthCodeMintReq<'_>,
        now: i64,
    ) -> Result<AuthorizeMintOutcome, BadgeError> {
        let outcome =
            self.check_credential(presented, fp, Service::Commons, on_owner_device, now)?;
        if outcome.badge.kind != Kind::Owner || outcome.session.via != SessionVia::Passkey {
            return Err(refuse(
                "passkey_requires_owner",
                "authorization codes require an owner passkey session",
                "sign in with the owner badge and passkey",
            ));
        }
        self.issue_auth_code_for_session(
            outcome.session.id,
            req.door,
            req.return_to,
            req.state,
            now,
        )
    }

    pub fn exchange_auth_code(
        &self,
        code: &Secret,
        door: &str,
        now: i64,
    ) -> Result<AuthCodeExchangeOutcome, BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let row = load_auth_code_tx(tx, code)?;
            validate_auth_code_row(&row, door, now)?;
            let session = load_required_session_tx(tx, row.session_id)?;
            let badge = require_badge_tx(tx, row.badge_id)?;
            let updated_session = slide_owner_passkey_session_tx(tx, &badge, &session, now)?;
            let updated = tx.execute(
                "UPDATE auth_codes SET used_at_ms = ?1 WHERE code_hash = ?2 AND used_at_ms IS NULL",
                params![now, row.code_hash],
            )?;
            if updated != 1 {
                return Err(refuse(
                    "auth_code_replayed",
                    "authorization code has already been used",
                    "restart sign-in to obtain a fresh authorization code",
                ));
            }
            append_audit_tx(
                tx,
                Audit::new(now).actor(badge.id).session(updated_session.id),
                "auth_code_exchange",
                &row.door,
                "ok",
            )?;
            append_stream_tx(
                tx,
                now,
                "auth_code.exchanged",
                badge.id,
                &json!({
                    "door": row.door,
                    "session_id": updated_session.id.0.to_string(),
                    "session_expires_at_ms": updated_session.until,
                }),
            )?;
            Ok(AuthCodeExchangeOutcome {
                badge_id: badge.id,
                handle: badge.handle,
                kind: badge.kind,
                door: row.door,
                passkey_verified: true,
                session_id: updated_session.id,
                session_expires_at_ms: updated_session.until,
            })
        })
    }

    pub fn check_phone_session_live(
        &self,
        session_id: &str,
        badge_id: &str,
        now_ms: i64,
    ) -> Result<i64, BadgeError> {
        self.with_read(|conn, _, _| {
            let session = match Uuid::parse_str(session_id) {
                Ok(uuid) => load_session_conn(conn, SessionId(uuid))?,
                Err(_) => None,
            }
            .ok_or_else(|| {
                refuse(
                    "unknown_session",
                    format!("no session with id '{session_id}'"),
                    "sign in again to open a session",
                )
            })?;
            let expected_badge = Uuid::parse_str(badge_id).ok().map(BadgeId);
            if expected_badge != Some(session.badge) {
                return Err(refuse(
                    "session_badge_mismatch",
                    format!(
                        "session '{}' does not belong to badge '{badge_id}'",
                        session.id.0
                    ),
                    "sign in again to obtain a matching session",
                ));
            }
            if session.via != SessionVia::Passkey {
                return Err(refuse(
                    "passkey_session_required",
                    "phone session requires a passkey-verified web session",
                    "sign in again with a passkey",
                ));
            }
            if !is_session_live(session.life, session.until, session.max_until, now_ms) {
                return Err(refuse(
                    "session_not_live",
                    format!("session '{}' is not live", session.id.0),
                    "sign in again with a passkey",
                ));
            }
            let badge = require_badge_conn(conn, session.badge)?;
            if badge.kind != Kind::Owner {
                return Err(refuse(
                    "passkey_requires_owner",
                    "phone passkey sessions require the owner badge",
                    "sign in with the owner badge",
                ));
            }
            if !is_badge_valid(badge.life, badge.term, now_ms) {
                return Err(refuse(
                    "badge_not_valid",
                    format!("badge '{}' is not active and within its term", badge.id.0),
                    "reinstate the badge or extend its term before continuing",
                ));
            }
            Ok(session.until)
        })
    }
}

#[cfg(test)]
#[path = "../phone_tests.rs"]
mod tests;
