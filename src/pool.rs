//! Name-pool loading, allocation, and validated additions.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::{BadgeError, Refusal};
use crate::types::validate_handle;

/// Maximum length of a pool-entry name, in characters.
pub const MAX_NAME_CHARS: usize = 80;

/// Maximum length of a pool-entry note, in characters.
pub const MAX_NOTE_CHARS: usize = 160;

/// Embedded default pool (`contracts/name-pool.v1.json`).
const DEFAULT_NAME_POOL_JSON: &str = include_str!("../contracts/name-pool.v1.json");

/// One selectable handle and its display facts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PoolEntry {
    pub handle: String,
    pub name: String,
    pub note: String,
}

/// The complete embedded name pool.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NamePool {
    pub schema_version: u32,
    pub reserved: Vec<String>,
    pub entries: Vec<PoolEntry>,
}

impl NamePool {
    /// Load the embedded default pool.
    pub fn load_default() -> Result<Self, BadgeError> {
        Ok(serde_json::from_str(DEFAULT_NAME_POOL_JSON)?)
    }

    /// Return the first free entry from this pool, then from `extra`.
    ///
    /// An entry is free when its handle is neither already used nor reserved.
    /// Standing (already issued) handles therefore remain unavailable forever,
    /// even if they are no longer present in an `entries` list.
    pub fn next_free<'a>(
        &'a self,
        used_handles: &HashSet<String>,
        extra: &'a [PoolEntry],
    ) -> Option<&'a PoolEntry> {
        self.entries.iter().chain(extra.iter()).find(|entry| {
            !used_handles.contains(&entry.handle) && !self.reserved.contains(&entry.handle)
        })
    }

    /// Validate an operator-supplied pool addition.
    ///
    /// Rejects invalid or reserved handles, handles that already exist in the
    /// pool (or supplied additions), handles already used by a badge, and
    /// names/notes outside their non-empty length limits.
    pub fn validate_addition(
        &self,
        entry: &PoolEntry,
        used_handles: &HashSet<String>,
        extra: &[PoolEntry],
    ) -> Result<(), Refusal> {
        if let Err(cause) = validate_handle(&entry.handle, false) {
            let code = if cause.contains("reserved") {
                "reserved_handle"
            } else {
                "invalid_handle"
            };
            return Err(Refusal::new(
                code,
                cause,
                "take a handle of 3 to 16 lowercase ASCII letters that is not reserved",
            ));
        }

        if self.reserved.contains(&entry.handle) {
            return Err(Refusal::new(
                "reserved_handle",
                format!("handle '{}' is reserved", entry.handle),
                "take a handle that is not reserved by this pool",
            ));
        }

        let duplicates_pool = self
            .entries
            .iter()
            .any(|existing| existing.handle == entry.handle);
        let duplicates_extra = extra.iter().any(|existing| existing.handle == entry.handle);
        if duplicates_pool || duplicates_extra || used_handles.contains(&entry.handle) {
            return Err(Refusal::new(
                "duplicate_handle",
                format!("handle '{}' is already taken", entry.handle),
                "take an unused handle",
            ));
        }

        if entry.name.trim().is_empty() || entry.name.chars().count() > MAX_NAME_CHARS {
            return Err(Refusal::new(
                "invalid_name",
                format!("name must be non-empty and no more than {MAX_NAME_CHARS} characters"),
                "supply a shorter, non-empty name",
            ));
        }

        if entry.note.trim().is_empty() || entry.note.chars().count() > MAX_NOTE_CHARS {
            return Err(Refusal::new(
                "invalid_note",
                format!("note must be non-empty and no more than {MAX_NOTE_CHARS} characters"),
                "supply a shorter, non-empty note",
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> NamePool {
        NamePool::load_default().expect("embedded name pool should parse")
    }

    fn entry(handle: &str, name: &str, note: &str) -> PoolEntry {
        PoolEntry {
            handle: handle.to_string(),
            name: name.to_string(),
            note: note.to_string(),
        }
    }

    fn candidate() -> PoolEntry {
        entry("zoe", "Zoe Example", "A valid addition used in tests.")
    }

    #[test]
    fn load_default_parses_embedded_pool() {
        let pool = pool();

        assert_eq!(pool.schema_version, 1);
        assert!(pool.reserved.contains(&"nelson".to_string()));
        assert!(pool.reserved.contains(&"sage".to_string()));
        assert!(!pool.entries.is_empty());

        let first = pool
            .entries
            .first()
            .expect("embedded pool should contain entries");
        assert_eq!(first.handle, "archimedes");
        assert_eq!(first.name, "Archimedes");
        assert!(!first.note.is_empty());
    }

    #[test]
    fn next_free_returns_first_unused_entry() {
        let pool = pool();
        let used = HashSet::new();

        let next = pool
            .next_free(&used, &[])
            .expect("unused pool should provide an entry");

        assert_eq!(next.handle, "archimedes");
    }

    #[test]
    fn next_free_never_reissues_standing_handles() {
        let pool = pool();
        let mut used = HashSet::new();
        used.insert("archimedes".to_string());
        used.insert("aristotle".to_string());

        let next = pool
            .next_free(&used, &[])
            .expect("a later pool entry should still be free");

        assert_eq!(next.handle, "babbage");
    }

    #[test]
    fn next_free_skips_reserved_handles() {
        let mut pool = pool();
        pool.reserved.push("archimedes".to_string());
        let used = HashSet::new();

        let next = pool
            .next_free(&used, &[])
            .expect("reserved first entry should be skipped");

        assert_eq!(next.handle, "aristotle");
    }

    #[test]
    fn next_free_falls_through_to_extra_and_skips_reserved_extras() {
        let pool = pool();
        let used: HashSet<String> = pool
            .entries
            .iter()
            .map(|entry| entry.handle.clone())
            .collect();
        let extra = vec![
            entry("owner", "Reserved Owner", "Reserved handles are skipped."),
            candidate(),
        ];

        let next = pool
            .next_free(&used, &extra)
            .expect("free extra entry should be returned");

        assert_eq!(next.handle, "zoe");
    }

    #[test]
    fn next_free_returns_none_when_everything_is_taken() {
        let mut pool = pool();
        pool.entries.clear();
        let mut used = HashSet::new();
        used.insert("zoe".to_string());
        let extra = vec![candidate()];

        assert!(pool.next_free(&used, &extra).is_none());
    }

    #[test]
    fn validate_addition_accepts_a_valid_entry() {
        let pool = pool();

        assert!(pool
            .validate_addition(&candidate(), &HashSet::new(), &[])
            .is_ok());
    }

    #[test]
    fn validate_addition_rejects_reserved_handles() {
        let pool = pool();
        let mut reserved = candidate();
        reserved.handle = "nelson".to_string();

        let refusal = pool
            .validate_addition(&reserved, &HashSet::new(), &[])
            .expect_err("reserved handle should be refused");

        assert_eq!(refusal.code, "reserved_handle");
    }

    #[test]
    fn validate_addition_rejects_pool_reserved_handles() {
        let mut pool = pool();
        // A custom reserved handle proves the pool list itself is consulted,
        // rather than only the compile-time list in `types`.
        pool.reserved.push("zoe".to_string());

        let refusal = pool
            .validate_addition(&candidate(), &HashSet::new(), &[])
            .expect_err("pool-reserved handle should be refused");

        assert_eq!(refusal.code, "reserved_handle");
    }

    #[test]
    fn validate_addition_rejects_invalid_handles() {
        let pool = pool();

        for handle in ["", "ab", "validhandletoolong", "Zoe", "zoe1", "zo-e"] {
            let mut invalid = candidate();
            invalid.handle = handle.to_string();

            assert!(
                pool.validate_addition(&invalid, &HashSet::new(), &[])
                    .is_err(),
                "handle {handle:?} should be refused"
            );
        }
    }

    #[test]
    fn validate_addition_rejects_duplicates_everywhere() {
        let pool = pool();

        let mut duplicate = candidate();
        duplicate.handle = "curie".to_string();
        assert!(pool
            .validate_addition(&duplicate, &HashSet::new(), &[])
            .is_err());

        let extra = vec![candidate()];
        assert!(pool
            .validate_addition(&candidate(), &HashSet::new(), &extra)
            .is_err());

        let mut used = HashSet::new();
        used.insert("zoe".to_string());
        assert!(pool.validate_addition(&candidate(), &used, &[]).is_err());
    }

    #[test]
    fn validate_addition_rejects_invalid_names_and_notes() {
        let pool = pool();

        for invalid in [
            entry("zoe", "", "Valid note."),
            entry("zoe", &"n".repeat(MAX_NAME_CHARS + 1), "Valid note."),
            entry("zoe", "Zoe Example", ""),
            entry("zoe", "Zoe Example", &"n".repeat(MAX_NOTE_CHARS + 1)),
        ] {
            assert!(pool
                .validate_addition(&invalid, &HashSet::new(), &[])
                .is_err());
        }
    }

    #[test]
    fn validate_addition_counts_name_and_note_length_in_chars() {
        let pool = pool();
        let valid = entry(
            "zoe",
            &"é".repeat(MAX_NAME_CHARS),
            &"é".repeat(MAX_NOTE_CHARS),
        );

        assert!(pool.validate_addition(&valid, &HashSet::new(), &[]).is_ok());
    }
}
