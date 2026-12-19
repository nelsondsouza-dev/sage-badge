//! Minting and withdrawing invites.

use rusqlite::{params, Transaction};
use serde_json::json;
use uuid::Uuid;

use crate::error::BadgeError;
use crate::machines::{invite_next, InviteEvent};
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_audit_tx, append_stream_tx};
use crate::store::invites::shared::{receipt_outcome, refuse_invite, save_receipt};
use crate::store::sessions::{parse_invite_life, require_active_privileged_tx, require_badge_tx};
use crate::store::BadgeStore;
use crate::token::{hash_secret, mint_invite_code};
use crate::types::{validate_handle_refusal, BadgeId, InviteLife, InviteOffer, Kind};

fn validate_new_badge_offer(
    tx: &Transaction<'_>,
    catalogue: &crate::doors::DoorCatalogue,
    kind: Kind,
    audience: crate::types::Audience,
    handle: &Option<String>,
    doors: &[crate::types::DoorSpec],
) -> Result<(), BadgeError> {
    if matches!(kind, Kind::Owner | Kind::Chief) {
        return Err(refuse_invite(
            "invite_forbidden_for_privileged_kind",
            format!("invites may not offer a badge of kind {kind:?} (owner/chief)"),
            "owner uses passkey and chief uses its launcher; mint no invite for them",
        ));
    }
    if let Some(handle) = handle {
        validate_handle_refusal(handle, false).map_err(BadgeError::Refused)?;
    }
    for spec in doors {
        catalogue
            .validate_grant(kind, audience, spec)
            .map_err(BadgeError::Refused)?;
    }
    let _ = tx;
    Ok(())
}

fn validate_offer(
    tx: &Transaction<'_>,
    catalogue: &crate::doors::DoorCatalogue,
    offer: InviteOffer,
) -> Result<(), BadgeError> {
    match offer {
        InviteOffer::NewBadge {
            kind,
            audience,
            handle,
            doors,
            ..
        } => validate_new_badge_offer(tx, catalogue, kind, audience, &handle, &doors),
        InviteOffer::NewSession { badge, .. } => {
            let target = require_badge_tx(tx, badge)?;
            if matches!(target.kind, Kind::Owner | Kind::Chief) {
                return Err(refuse_invite(
                    "invite_forbidden_for_privileged_kind",
                    format!(
                        "invites may not offer a session for a {:?} badge (owner/chief)",
                        target.kind
                    ),
                    "owner uses passkey and chief uses its launcher; mint no invite for them",
                ));
            }
            Ok(())
        }
    }
}

struct MintInsert<'a> {
    actor: BadgeId,
    invite_id: &'a str,
    code_hash: &'a str,
    offer_json: &'a str,
    until: i64,
    now: i64,
    command_id: Option<&'a str>,
}

fn insert_invite_tx(tx: &Transaction<'_>, insert: &MintInsert<'_>) -> Result<(), BadgeError> {
    tx.execute(
        "INSERT INTO invites (id, code_hash, minted_by, offer_json, until, life, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            insert.invite_id,
            insert.code_hash,
            insert.actor.0.to_string(),
            insert.offer_json,
            insert.until,
            InviteLife::Minted.as_str(),
            insert.now
        ],
    )?;
    append_audit_tx(
        tx,
        Audit::new(insert.now)
            .actor(insert.actor)
            .command(insert.command_id),
        "invite_mint",
        insert.invite_id,
        "ok",
    )?;
    append_stream_tx(
        tx,
        insert.now,
        "invite.minted",
        insert.actor,
        &json!({"invite_id": insert.invite_id, "until": insert.until}),
    )?;
    save_receipt(
        tx,
        insert.command_id,
        "invite_mint",
        &json!({"invite_id": insert.invite_id, "until": insert.until}).to_string(),
        insert.now,
    )?;
    Ok(())
}

impl BadgeStore {
    pub fn mint_invite(
        &self,
        actor: BadgeId,
        offer: InviteOffer,
        ttl_ms: i64,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<(String, Secret, i64), BadgeError> {
        if ttl_ms <= 0 {
            return Err(refuse_invite(
                "invalid_ttl",
                format!("invite ttl must be positive, got {ttl_ms}"),
                "pass a positive ttl in milliseconds",
            ));
        }
        let until = now.checked_add(ttl_ms).ok_or_else(|| {
            BadgeError::Internal("invite until overflows i64 timestamps".to_string())
        })?;
        let offer_json = serde_json::to_string(&offer)?;
        self.with_immediate_tx(|tx, catalogue, _pool| {
            require_active_privileged_tx(tx, actor, now)?;
            if receipt_outcome(tx, command_id, "invite_mint")?.is_some() {
                return Err(refuse_invite(
                    "command_already_applied",
                    "this command already minted an invite; the code was shown once",
                    "retry with a fresh command id to mint another invite",
                ));
            }
            validate_offer(tx, catalogue, offer)?;
            let _ =
                invite_next(InviteLife::None, InviteEvent::Mint).map_err(BadgeError::Refused)?;
            let code = mint_invite_code();
            let code_hash = hash_secret(&code);
            let invite_id = Uuid::now_v7().to_string();
            insert_invite_tx(
                tx,
                &MintInsert {
                    actor,
                    invite_id: &invite_id,
                    code_hash: &code_hash,
                    offer_json: &offer_json,
                    until,
                    now,
                    command_id,
                },
            )?;
            Ok((invite_id, code, until))
        })
    }

    pub fn withdraw_invite(
        &self,
        actor: BadgeId,
        invite_id: &str,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<(), BadgeError> {
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            require_active_privileged_tx(tx, actor, now)?;
            if receipt_outcome(tx, command_id, "invite_withdraw")?.is_some() && command_id.is_some()
            {
                return Ok(());
            }
            use rusqlite::OptionalExtension;
            let life_text: Option<String> = tx
                .query_row(
                    "SELECT life FROM invites WHERE id = ?1",
                    params![invite_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(life_text) = life_text else {
                return Err(refuse_invite(
                    "unknown_invite",
                    format!("no invite with id '{invite_id}'"),
                    "mint a fresh invite instead",
                ));
            };
            let Some(life) = parse_invite_life(&life_text) else {
                return Err(refuse_invite(
                    "invalid_invite",
                    "invite has an unknown life",
                    "mint a fresh invite",
                ));
            };
            let next = invite_next(life, InviteEvent::Withdraw).map_err(BadgeError::Refused)?;
            let updated = tx.execute(
                "UPDATE invites SET life = ?1 WHERE id = ?2 AND life = 'minted'",
                params![next.as_str(), invite_id],
            )?;
            if updated == 0 {
                return Err(refuse_invite(
                    "invite_not_minted",
                    "invite was already redeemed or withdrawn",
                    "mint a fresh invite",
                ));
            }
            append_audit_tx(
                tx,
                Audit::new(now).actor(actor).command(command_id),
                "invite_withdraw",
                invite_id,
                "ok",
            )?;
            append_stream_tx(
                tx,
                now,
                "invite.withdrawn",
                actor,
                &json!({"invite_id": invite_id}),
            )?;
            save_receipt(tx, command_id, "invite_withdraw", "{}", now)?;
            Ok(())
        })
    }
}
