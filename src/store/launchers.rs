//! Named launcher credentials (Finding #2).
//!
//! Launchers hold a 32-byte random secret stored only as its SHA-256 hash,
//! may be registered by an active owner or chief, rotated only by the active
//! owner, and may never launch owner badges.

use rusqlite::Transaction;
use rusqlite::{params, OptionalExtension};

use crate::error::BadgeError;
use crate::secret::Secret;
use crate::store::badges::tx::Audit;
use crate::store::badges::{append_audit_tx, append_stream_tx, check_receipt_tx, save_receipt_tx};
use crate::store::sessions::{refuse, require_active_owner_tx, require_active_privileged_tx};
use crate::store::BadgeStore;
use crate::token::{hash_secret, mint_secret, verify_secret};
use crate::types::{BadgeId, Kind};

fn kind_str(kind: Kind) -> &'static str {
    match kind {
        Kind::Owner => "owner",
        Kind::Chief => "chief",
        Kind::Manager => "manager",
        Kind::Member => "member",
        Kind::Session => "session",
        Kind::Worker => "worker",
        Kind::Reviewer => "reviewer",
        Kind::Visitor => "visitor",
    }
}

fn parse_kind(text: &str) -> Option<Kind> {
    match text.to_ascii_lowercase().as_str() {
        "owner" => Some(Kind::Owner),
        "chief" => Some(Kind::Chief),
        "manager" => Some(Kind::Manager),
        "member" => Some(Kind::Member),
        "session" => Some(Kind::Session),
        "worker" => Some(Kind::Worker),
        "reviewer" => Some(Kind::Reviewer),
        "visitor" => Some(Kind::Visitor),
        _ => None,
    }
}

fn validate_allowed_kinds(allowed_kinds: &[Kind]) -> Result<(), BadgeError> {
    if allowed_kinds.is_empty() {
        return Err(refuse(
            "empty_allowed_kinds",
            "a launcher must allow at least one badge kind",
            "supply at least one allowed kind (never owner)",
        ));
    }
    if allowed_kinds.contains(&Kind::Owner) {
        return Err(refuse(
            "launcher_forbidden_for_owner",
            "launchers may never launch owner badges",
            "remove owner from the launcher's allowed kinds",
        ));
    }
    Ok(())
}

fn validate_launcher_name(name: &str) -> Result<&str, BadgeError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(refuse(
            "invalid_launcher_name",
            "launcher name must be non-empty",
            "supply a non-empty launcher name",
        ));
    }
    Ok(trimmed)
}

fn ensure_absent_tx(tx: &Transaction<'_>, name: &str) -> Result<(), BadgeError> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT secret_hash FROM launchers WHERE name = ?1",
            params![name],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if existing.is_some() {
        return Err(refuse(
            "launcher_exists",
            format!("launcher '{name}' already exists"),
            "rotate the existing launcher or choose a new name",
        ));
    }
    Ok(())
}

fn insert_launcher_tx(
    tx: &Transaction<'_>,
    actor: BadgeId,
    name: &str,
    secret_hash: &str,
    allowed_json: &str,
    now: i64,
) -> Result<(), BadgeError> {
    tx.execute(
        "INSERT INTO launchers \
         (name, secret_hash, allowed_kinds_json, created_by, created_at, rotated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        params![name, secret_hash, allowed_json, actor.0.to_string(), now],
    )?;
    Ok(())
}

fn record_registration(
    tx: &Transaction<'_>,
    actor: BadgeId,
    name: &str,
    allowed_kinds: Vec<Kind>,
    now: i64,
    command_id: Option<&str>,
) -> Result<(), BadgeError> {
    append_audit_tx(
        tx,
        Audit::new(now).actor(actor).command(command_id),
        "launcher_register",
        name,
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "launcher.registered",
        actor,
        &serde_json::json!({
            "launcher": name,
            "allowed_kinds": allowed_kinds.into_iter().map(kind_str).collect::<Vec<_>>(),
        }),
    )?;
    if let Some(command) = command_id {
        save_receipt_tx(tx, command, "launcher_register", "ok", now)?;
    }
    Ok(())
}

fn record_rotation(
    tx: &Transaction<'_>,
    actor: BadgeId,
    name: &str,
    now: i64,
    command_id: Option<&str>,
) -> Result<(), BadgeError> {
    append_audit_tx(
        tx,
        Audit::new(now).actor(actor).command(command_id),
        "launcher_rotate",
        name,
        "ok",
    )?;
    append_stream_tx(
        tx,
        now,
        "launcher.rotated",
        actor,
        &serde_json::json!({"launcher": name}),
    )?;
    if let Some(command) = command_id {
        save_receipt_tx(tx, command, "launcher_rotate", "ok", now)?;
    }
    Ok(())
}

fn stored_allowed_kinds(allowed_json: &str) -> Vec<Kind> {
    match serde_json::from_str::<Vec<Kind>>(allowed_json) {
        Ok(value) => value,
        Err(_) => allowed_kinds_from_strings(allowed_json),
    }
}

impl BadgeStore {
    pub fn register_launcher(
        &self,
        actor: BadgeId,
        name: &str,
        allowed_kinds: Vec<Kind>,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Secret, BadgeError> {
        let trimmed = validate_launcher_name(name)?;
        validate_allowed_kinds(&allowed_kinds)?;
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            require_active_privileged_tx(tx, actor, now)?;
            if let Some(command) = command_id {
                if check_receipt_tx(tx, command, "launcher_register")?.is_some() {
                    // The secret was shown once; a replay must not mint a
                    // second credential and silently overwrite the first.
                    return Err(refuse(
                        "command_already_applied",
                        "this command already registered a launcher",
                        "retry with a fresh command id to register another launcher",
                    ));
                }
            }
            let secret = mint_secret();
            let allowed_json = serde_json::to_string(&allowed_kinds)?;
            ensure_absent_tx(tx, trimmed)?;
            let secret_hash = hash_secret(&secret);
            insert_launcher_tx(tx, actor, trimmed, &secret_hash, &allowed_json, now)?;
            record_registration(tx, actor, trimmed, allowed_kinds, now, command_id)?;
            Ok(secret)
        })
    }

    pub fn rotate_launcher(
        &self,
        actor: BadgeId,
        name: &str,
        now: i64,
        command_id: Option<&str>,
    ) -> Result<Secret, BadgeError> {
        let trimmed = name.trim();
        self.with_immediate_tx(|tx, _catalogue, _pool| {
            require_active_owner_tx(tx, actor, now)?;
            if let Some(command) = command_id {
                if check_receipt_tx(tx, command, "launcher_rotate")?.is_some() {
                    return Err(refuse(
                        "command_already_applied",
                        "this command already rotated a launcher",
                        "retry with a fresh command id to rotate again",
                    ));
                }
            }
            let secret = mint_secret();
            let secret_hash = hash_secret(&secret);
            let updated = tx.execute(
                "UPDATE launchers SET secret_hash = ?1, rotated_at = ?2 WHERE name = ?3",
                params![secret_hash, now, trimmed],
            )?;
            if updated == 0 {
                return Err(refuse(
                    "unknown_launcher",
                    format!("no launcher named '{trimmed}'"),
                    "register the launcher before rotating it",
                ));
            }
            record_rotation(tx, actor, trimmed, now, command_id)?;
            Ok(secret)
        })
    }

    pub fn verify_launcher(
        &self,
        secret: &Secret,
        target_kind: Kind,
    ) -> Result<String, BadgeError> {
        if target_kind == Kind::Owner {
            return Err(refuse(
                "launcher_forbidden_for_owner",
                "launchers may never launch owner badges",
                "owner sessions open only via passkey on the owner's device",
            ));
        }
        self.with_conn(|conn, _catalogue, _pool| {
            let presented_hash = hash_secret(secret);
            let mut stmt = conn.prepare(
                "SELECT name, secret_hash, allowed_kinds_json FROM launchers \
                 WHERE secret_hash = ?1",
            )?;
            let mut rows = stmt.query(params![presented_hash])?;
            let mut matched: Option<String> = None;
            while let Some(row) = rows.next()? {
                let name: String = row.get("name")?;
                let stored_hash: String = row.get("secret_hash")?;
                let allowed_json: String = row.get("allowed_kinds_json")?;
                if !verify_secret(secret, &stored_hash) {
                    continue;
                }
                let allowed = stored_allowed_kinds(&allowed_json);
                if allowed.contains(&Kind::Owner) {
                    return Err(refuse(
                        "launcher_forbidden_for_owner",
                        format!("launcher '{name}' is configured to launch owner badges"),
                        "remove owner from the launcher's allowed kinds",
                    ));
                }
                if !allowed.contains(&target_kind) {
                    continue;
                }
                matched = Some(name);
                break;
            }
            matched.ok_or_else(|| {
                refuse(
                    "invalid_launcher",
                    "launcher credential is not authorized for this badge kind",
                    "present a launcher credential allowed to launch this kind",
                )
            })
        })
    }
}

fn allowed_kinds_from_strings(allowed_json: &str) -> Vec<Kind> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(allowed_json) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| item.as_str())
        .filter_map(parse_kind)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_is_always_refused_for_launchers() {
        assert!(validate_allowed_kinds(&[Kind::Owner]).is_err());
        assert!(validate_allowed_kinds(&[Kind::Chief, Kind::Owner]).is_err());
        assert!(validate_allowed_kinds(&[]).is_err());
        assert!(validate_allowed_kinds(&[Kind::Chief, Kind::Worker]).is_ok());
        assert_eq!(parse_kind("chief"), Some(Kind::Chief));
        assert_eq!(kind_str(Kind::Worker), "worker");
    }

    #[test]
    fn full_launcher_lifecycle_when_store_available() {
        let store = BadgeStore::open_in_memory().expect("open memory store");
        let owner = store
            .init_owner("ownerhandle", "Owner", 1_000, None)
            .expect("init owner");
        let secret = store
            .register_launcher(owner.id, "gateway", vec![Kind::Chief], 2_000, None)
            .expect("register launcher");
        let name = store
            .verify_launcher(&secret, Kind::Chief)
            .expect("verify launcher");
        assert_eq!(name, "gateway");
        assert!(store.verify_launcher(&secret, Kind::Owner).is_err());
        assert!(store.verify_launcher(&secret, Kind::Worker).is_err());
    }
}
