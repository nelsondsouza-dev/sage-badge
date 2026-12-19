//! Owner device-code start, approval, and polling.

use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::json;
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{is_badge_valid, path_ok};
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_audit_tx, append_stream_tx};
use crate::store::invites::shared::{make_session, refuse_invite, DEVICE_CODE_TTL_MS, ONE_HOUR_MS};
use crate::store::sessions::{insert_session_tx, require_badge_tx};
use crate::store::BadgeStore;
use crate::token::{hash_secret, mint_device_code, verify_secret};
use crate::types::{BadgeId, Fingerprint, Kind, SessionRecord, SessionVia};

fn fingerprint_json(fp: Fingerprint) -> Result<String, BadgeError> {
    Ok(serde_json::to_value(fp)?.to_string())
}

struct DeviceCodeRow {
    device_id: String,
    stored_hash: String,
    until: i64,
    status: String,
}

fn load_by_hash(
    tx: &Transaction<'_>,
    code_hash: &str,
) -> Result<Option<DeviceCodeRow>, BadgeError> {
    let found = tx
        .query_row(
            "SELECT device_id, code_hash, until, status FROM device_codes \
             WHERE code_hash = ?1",
            params![code_hash],
            |row| {
                Ok((
                    row.get::<_, String>("device_id")?,
                    row.get::<_, String>("code_hash")?,
                    row.get::<_, i64>("until")?,
                    row.get::<_, String>("status")?,
                ))
            },
        )
        .optional()?;
    Ok(
        found.map(|(device_id, stored_hash, until, status)| DeviceCodeRow {
            device_id,
            stored_hash,
            until,
            status,
        }),
    )
}

fn check_pending_code(row: &DeviceCodeRow, user_code: &Secret, now: i64) -> Result<(), BadgeError> {
    if !verify_secret(user_code, &row.stored_hash) {
        return Err(refuse_invite(
            "invalid_device_code",
            "user code does not match any device code",
            "present the user code shown by device-start",
        ));
    }
    if row.status != "pending" || now >= row.until {
        return Err(refuse_invite(
            "device_code_not_pending",
            "device code is not pending or has expired",
            "start a fresh device code",
        ));
    }
    Ok(())
}

fn approve_row_tx(
    tx: &Transaction<'_>,
    row: &DeviceCodeRow,
    owner_badge: BadgeId,
    now: i64,
) -> Result<String, BadgeError> {
    let updated = tx.execute(
        "UPDATE device_codes SET status = 'approved', owner_badge = ?1 \
         WHERE device_id = ?2 AND status = 'pending'",
        params![owner_badge.0.to_string(), row.device_id],
    )?;
    if updated == 0 {
        return Err(refuse_invite(
            "device_code_not_pending",
            "device code is not pending or has expired",
            "start a fresh device code",
        ));
    }
    append_audit_tx(
        tx,
        Audit::new(now).actor(owner_badge),
        "device_code_approve",
        &row.device_id,
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "device_code.approved",
        owner_badge,
        &json!({"device_id": row.device_id}),
    )?;
    Ok(row.device_id.clone())
}

struct PollRow {
    stored_fp: Fingerprint,
    until: i64,
    status: String,
    owner_text: Option<String>,
}

fn load_poll_row(tx: &Transaction<'_>, device_id: &str) -> Result<PollRow, BadgeError> {
    let found = tx
        .query_row(
            "SELECT fingerprint_json, until, status, owner_badge FROM device_codes \
             WHERE device_id = ?1",
            params![device_id],
            |row| {
                Ok((
                    row.get::<_, String>("fingerprint_json")?,
                    row.get::<_, i64>("until")?,
                    row.get::<_, String>("status")?,
                    row.get::<_, Option<String>>("owner_badge")?,
                ))
            },
        )
        .optional()?;
    let Some((stored_fp_json, until, status, owner_text)) = found else {
        return Err(refuse_invite(
            "unknown_device_code",
            format!("no device code with id '{device_id}'"),
            "start a fresh device code",
        ));
    };
    Ok(PollRow {
        stored_fp: serde_json::from_str(&stored_fp_json)?,
        until,
        status,
        owner_text,
    })
}

fn check_poll_binding(row: &PollRow, fp: &Fingerprint) -> Result<(), BadgeError> {
    if fp.derive_binding() != row.stored_fp.derive_binding() {
        return Err(refuse_invite(
            "binding_mismatch",
            "polling fingerprint does not match the device-code binding",
            "poll from the same client that started the device code",
        ));
    }
    Ok(())
}

enum PollPhase {
    Waiting,
    Ready,
}

fn check_poll_status(row: &PollRow, now: i64) -> Result<PollPhase, BadgeError> {
    if row.status == "pending" {
        if now >= row.until {
            return Err(refuse_invite(
                "device_code_expired",
                "device code has expired",
                "start a fresh device code",
            ));
        }
        return Ok(PollPhase::Waiting);
    }
    if row.status == "consumed" {
        return Ok(PollPhase::Waiting);
    }
    if row.status != "approved" {
        return Err(refuse_invite(
            "device_code_not_pending",
            format!("device code is in status '{}'", row.status),
            "start a fresh device code",
        ));
    }
    if now >= row.until {
        return Err(refuse_invite(
            "device_code_expired",
            "device code has expired",
            "start a fresh device code",
        ));
    }
    Ok(PollPhase::Ready)
}

fn require_poll_owner(
    tx: &Transaction<'_>,
    row: &PollRow,
    now: i64,
) -> Result<BadgeId, BadgeError> {
    let Some(owner_text) = &row.owner_text else {
        return Err(BadgeError::Internal(
            "approved device code has no owner badge".to_string(),
        ));
    };
    let owner_uuid = Uuid::parse_str(owner_text)
        .map_err(|_| BadgeError::Internal("device-code owner_badge is not a uuid".to_string()))?;
    let owner_id = BadgeId(owner_uuid);
    let owner = require_badge_tx(tx, owner_id)?;
    if owner.kind != Kind::Owner || !is_badge_valid(owner.life, owner.term, now) {
        return Err(refuse_invite(
            "actor_not_owner",
            format!("badge '{}' is not an active owner", owner_id.0),
            "approve with the active owner badge",
        ));
    }
    Ok(owner_id)
}

fn consume_poll(
    tx: &Transaction<'_>,
    device_id: &str,
    owner_id: BadgeId,
    fp: &Fingerprint,
    renew_ms: i64,
    now: i64,
) -> Result<Option<(SessionRecord, Secret)>, BadgeError> {
    path_ok(Kind::Owner, SessionVia::Passkey, true, false).map_err(BadgeError::Refused)?;
    let updated = tx.execute(
        "UPDATE device_codes SET status = 'consumed' \
         WHERE device_id = ?1 AND status = 'approved'",
        params![device_id],
    )?;
    if updated == 0 {
        return Err(refuse_invite(
            "device_code_not_pending",
            "device code is not approved",
            "approve the device code before polling it",
        ));
    }
    let (record, secret) = make_session(
        owner_id,
        SessionVia::Passkey,
        fp.clone(),
        renew_ms,
        None,
        now,
    )?;
    insert_session_tx(tx, &record, &hash_secret(&secret))?;
    append_audit_tx(
        tx,
        Audit::new(now).actor(owner_id).session(record.id),
        "device_code_poll",
        device_id,
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "session.opened",
        owner_id,
        &json!({
            "session_id": record.id.0.to_string(),
            "via": "passkey",
            "channel": "web",
            "until": record.until,
            "max_until": record.max_until,
            "device_id": device_id,
        }),
    )?;
    Ok(Some((record, secret)))
}

impl BadgeStore {
    pub fn start_device_code(
        &self,
        fp: Fingerprint,
        now: i64,
    ) -> Result<(String, Secret, i64), BadgeError> {
        let device_id = Uuid::now_v7().to_string();
        let (user_code, code_hash) = mint_device_code();
        let until = now
            .checked_add(DEVICE_CODE_TTL_MS)
            .ok_or_else(|| BadgeError::Internal("device code until overflows".to_string()))?;
        let fingerprint_json = fingerprint_json(fp)?;
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            tx.execute(
                "INSERT INTO device_codes \
                 (device_id, code_hash, fingerprint_json, until, status, owner_badge, created_at) \
                 VALUES (?1, ?2, ?3, ?4, 'pending', NULL, ?5)",
                params![device_id, code_hash, fingerprint_json, until, now],
            )?;
            Ok((device_id, user_code, until))
        })
    }

    pub fn approve_device_code(
        &self,
        user_code: &Secret,
        owner_badge: BadgeId,
        on_owner_device: bool,
        now: i64,
    ) -> Result<String, BadgeError> {
        if !on_owner_device {
            return Err(refuse_invite(
                "passkey_requires_owner_device",
                "device-code approval must happen on the owner's device",
                "retry the approval on the owner's own device",
            ));
        }
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let owner = require_badge_tx(tx, owner_badge)?;
            if owner.kind != Kind::Owner || !is_badge_valid(owner.life, owner.term, now) {
                return Err(refuse_invite(
                    "actor_not_owner",
                    format!("badge '{}' is not an active owner", owner_badge.0),
                    "approve with the active owner badge on the owner's device",
                ));
            }
            let code_hash = hash_secret(user_code);
            let Some(row) = load_by_hash(tx, &code_hash)? else {
                return Err(refuse_invite(
                    "invalid_device_code",
                    "user code does not match any device code",
                    "present the user code shown by device-start",
                ));
            };
            check_pending_code(&row, user_code, now)?;
            approve_row_tx(tx, &row, owner_badge, now)
        })
    }

    pub fn poll_device_code(
        &self,
        device_id: &str,
        fp: &Fingerprint,
        renew_length_ms: i64,
        now: i64,
    ) -> Result<Option<(SessionRecord, Secret)>, BadgeError> {
        let renew_ms = if renew_length_ms > 0 {
            renew_length_ms
        } else {
            ONE_HOUR_MS
        };
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            let row = load_poll_row(tx, device_id)?;
            check_poll_binding(&row, fp)?;
            if matches!(check_poll_status(&row, now)?, PollPhase::Waiting) {
                return Ok(None);
            }
            let owner_id = require_poll_owner(tx, &row, now)?;
            consume_poll(tx, device_id, owner_id, fp, renew_ms, now)
        })
    }
}
