//! Invite minting/redemption and the owner device-code flow (Findings #1, #10).
//!
//! Invites minting a badge or a session for owner/chief are always refused:
//! owner sessions open only via passkey on the owner's device and chief
//! sessions only via its launcher.

use rusqlite::{params, OptionalExtension, Transaction};
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{compute_open_bounds, invite_next, is_invite_live, InviteEvent};
use crate::secret::Secret;
use crate::store::badges::check_receipt_tx;
use crate::store::sessions::parse_invite_life;
use crate::token::{mint_secret, verify_secret};
use crate::types::{
    BadgeId, Bearer, Fingerprint, InviteLife, InviteOffer, Kind, SessionId, SessionLife,
    SessionRecord, SessionVia,
};

pub(crate) const DEVICE_CODE_TTL_MS: i64 = 10 * 60 * 1000;
pub(crate) const ONE_HOUR_MS: i64 = 60 * 60 * 1000;

pub(crate) struct InviteRow {
    pub(crate) id: String,
    pub(crate) minted_by: BadgeId,
    pub(crate) offer: InviteOffer,
    pub(crate) life: InviteLife,
}

pub(crate) fn receipt_outcome(
    tx: &Transaction<'_>,
    command_id: Option<&str>,
    op: &str,
) -> Result<Option<String>, BadgeError> {
    match command_id {
        Some(id) => check_receipt_tx(tx, id, op),
        None => Ok(None),
    }
}

pub(crate) fn save_receipt(
    tx: &Transaction<'_>,
    command_id: Option<&str>,
    op: &str,
    outcome: &str,
    now: i64,
) -> Result<(), BadgeError> {
    if let Some(id) = command_id {
        crate::store::badges::save_receipt_tx(tx, id, op, outcome, now)?;
    }
    Ok(())
}

pub(crate) fn make_session(
    badge: BadgeId,
    via: SessionVia,
    fp: Fingerprint,
    renew_ms: i64,
    launched_by: Option<&str>,
    now: i64,
) -> Result<(SessionRecord, Secret), BadgeError> {
    let (until, max_until) = compute_open_bounds(now, renew_ms).map_err(BadgeError::Refused)?;
    let secret = mint_secret();
    Ok((
        SessionRecord {
            id: SessionId::new_v7(),
            badge,
            binding: fp.derive_binding(),
            fingerprint: fp,
            via,
            opened_at: now,
            until,
            max_until,
            launched_by: launched_by.map(ToString::to_string),
            life: SessionLife::Live,
        },
        secret,
    ))
}

fn bearer_for(kind: Kind) -> Bearer {
    if kind == Kind::Owner {
        Bearer::Person
    } else {
        Bearer::Agent
    }
}

pub(crate) fn bearer_of(kind: Kind) -> Bearer {
    bearer_for(kind)
}

pub(crate) fn refuse_invite(code: &str, cause: impl Into<String>, fix: &str) -> BadgeError {
    crate::store::sessions::refuse(code, cause, fix)
}

pub(crate) fn load_invite_row_by_hash(
    conn: &rusqlite::Connection,
    code: &Secret,
    code_hash: &str,
    now: i64,
) -> Result<Option<InviteRow>, BadgeError> {
    let found = conn
        .query_row(
            "SELECT id, minted_by, offer_json, until, life, code_hash FROM invites \
             WHERE code_hash = ?1",
            params![code_hash],
            |row| {
                Ok((
                    row.get::<_, String>("id")?,
                    row.get::<_, String>("minted_by")?,
                    row.get::<_, String>("offer_json")?,
                    row.get::<_, i64>("until")?,
                    row.get::<_, String>("life")?,
                    row.get::<_, String>("code_hash")?,
                ))
            },
        )
        .optional()?;
    let Some((id, minted_by, offer_json, until, life_text, stored_hash)) = found else {
        return Ok(None);
    };
    if !verify_secret(code, &stored_hash) {
        return Err(refuse_invite(
            "invalid_invite",
            "invite code does not match any invite",
            "present the invite code shown once at mint time",
        ));
    }
    let Some(life) = parse_invite_life(&life_text) else {
        return Err(refuse_invite(
            "invalid_invite",
            "invite has an unknown life",
            "mint a fresh invite",
        ));
    };
    invite_next(life, InviteEvent::Redeem).map_err(BadgeError::Refused)?;
    if !is_invite_live(life, until, now) {
        return Err(refuse_invite(
            "invite_expired",
            "invite is no longer live",
            "ask for a fresh invite",
        ));
    }
    let offer: InviteOffer = serde_json::from_str(&offer_json)?;
    let minted = Uuid::parse_str(&minted_by)
        .map_err(|_| BadgeError::Internal("invite minted_by is not a uuid".to_string()))?;
    Ok(Some(InviteRow {
        id,
        minted_by: BadgeId(minted),
        offer,
        life,
    }))
}

pub(crate) fn consume_invite_minted_tx(
    tx: &Transaction<'_>,
    invite: &InviteRow,
) -> Result<(), BadgeError> {
    let redeemed = invite_next(invite.life, InviteEvent::Redeem).map_err(BadgeError::Refused)?;
    let updated = tx.execute(
        "UPDATE invites SET life = ?1 WHERE id = ?2 AND life = 'minted'",
        params![redeemed.as_str(), invite.id],
    )?;
    if updated == 0 {
        return Err(refuse_invite(
            "invite_not_minted",
            "invite was already redeemed or withdrawn",
            "mint a fresh invite",
        ));
    }
    Ok(())
}
