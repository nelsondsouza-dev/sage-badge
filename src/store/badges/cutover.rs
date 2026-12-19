//! One-shot import of an existing commons badge store into a fresh store.

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Transaction};

use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::pool::{NamePool, PoolEntry};
use crate::store::badges::helpers::{badge_payload, refused};
use crate::store::badges::rows::insert_badge_tx;
use crate::store::badges::tx::{append_audit_tx, append_stream_tx, Audit};
use crate::store::BadgeStore;
use crate::types::{Badge, BadgeId, Door, DoorSpec};

fn ensure_empty_tx(tx: &Transaction<'_>) -> Result<(), BadgeError> {
    let count: i64 = tx.query_row("SELECT COUNT(*) FROM badges", [], |r| r.get(0))?;
    if count != 0 {
        return Err(refused(
            "cutover_store_not_empty",
            format!("badge store already has {count} badges"),
            "import into a completely empty badge store only",
        ));
    }
    Ok(())
}

fn group_door_specs(
    badges: &[Badge],
    doors: Vec<Door>,
) -> Result<HashMap<BadgeId, Vec<DoorSpec>>, BadgeError> {
    let known: HashSet<BadgeId> = badges.iter().map(|b| b.id).collect();
    let mut by_badge: HashMap<BadgeId, Vec<DoorSpec>> = HashMap::new();
    for door in doors {
        if !known.contains(&door.badge) {
            return Err(refused(
                "cutover_unknown_badge",
                format!("door references unknown badge {}", door.badge.0),
                "import the badge before its doors",
            ));
        }
        by_badge.entry(door.badge).or_default().push(DoorSpec {
            service: door.service,
            scope: door.scope,
            right: door.right,
            max_live: door.max_live,
        });
    }
    Ok(by_badge)
}

fn import_badge_tx(
    tx: &Transaction<'_>,
    catalogue: &DoorCatalogue,
    pool: &NamePool,
    badge: &Badge,
    specs: &[DoorSpec],
    now: i64,
) -> Result<(), BadgeError> {
    insert_badge_tx(tx, catalogue, pool, badge, specs)?;
    append_audit_tx(
        tx,
        Audit::new(now),
        "cutover_import",
        &badge.id.0.to_string(),
        "imported",
    )?;
    append_stream_tx(tx, now, "badge.issued", badge.id, &badge_payload(badge))?;
    Ok(())
}

fn import_pool_entries_tx(
    tx: &Transaction<'_>,
    pool_extra: Vec<PoolEntry>,
    now: i64,
) -> Result<(), BadgeError> {
    for entry in pool_extra {
        tx.execute(
            "INSERT OR REPLACE INTO pool_extra (handle,name,note,added_by,added_at) VALUES (?1,?2,?3,'cutover',?4)",
            params![entry.handle, entry.name, entry.note, now],
        )?;
    }
    Ok(())
}

impl BadgeStore {
    pub fn cutover_import(
        &self,
        commons_stopped: bool,
        badges: Vec<Badge>,
        doors: Vec<Door>,
        pool_extra: Vec<PoolEntry>,
        now: i64,
    ) -> Result<usize, BadgeError> {
        if !commons_stopped {
            return Err(refused(
                "commons_not_stopped",
                "cutover import requires commons to be stopped",
                "stop commons before importing badges",
            ));
        }
        self.with_immediate_tx(|tx, catalogue, pool| {
            ensure_empty_tx(tx)?;
            let mut specs_by_badge = group_door_specs(&badges, doors)?;
            let mut inserted = 0usize;
            for badge in badges {
                let specs = specs_by_badge.remove(&badge.id).unwrap_or_default();
                import_badge_tx(tx, catalogue, pool, &badge, &specs, now)?;
                inserted += 1;
            }
            import_pool_entries_tx(tx, pool_extra, now)?;
            Ok(inserted)
        })
    }
}
