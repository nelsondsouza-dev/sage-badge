pub mod badges;
pub mod invites;
pub mod launchers;
#[cfg(test)]
mod perf_tests;
pub mod schema;
pub mod sessions;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::pool::NamePool;
use crate::types::{
    Audience, Badge, BadgeId, Door, DoorSpec, Fingerprint, Kind, Limits, Scope, Service,
    SessionRecord, Term,
};

pub struct BadgeStore {
    pub(crate) conn: Mutex<Connection>,
    pub(crate) readers: Vec<Mutex<Connection>>,
    pub(crate) read_next: AtomicUsize,
    pub(crate) catalogue: DoorCatalogue,
    pub(crate) pool: NamePool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueBadgeReq {
    pub handle: Option<String>,
    pub name: Option<String>,
    pub note: Option<String>,
    pub kind: Kind,
    pub bearer: crate::types::Bearer,
    pub audience: Audience,
    pub project: Option<String>,
    pub manager: Option<BadgeId>,
    pub harness: String,
    pub model: Option<String>,
    pub term: Term,
    pub limits: Limits,
    pub doors: Vec<DoorSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrewReq {
    pub kind: Kind,
    pub handle: Option<String>,
    pub name: Option<String>,
    pub note: Option<String>,
    pub until_ms: i64,
    pub renew_length_ms: i64,
    pub fingerprint: Fingerprint,
    pub harness: String,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckOutcome {
    pub badge: Badge,
    pub session: SessionRecord,
    pub doors: Vec<Door>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    pub badges_retired: usize,
    pub sessions_lapsed: usize,
    pub invites_lapsed: usize,
}

impl BadgeStore {
    pub fn open(path: &Path) -> Result<Self, BadgeError> {
        schema::open_file_store(path)
    }

    pub fn open_in_memory() -> Result<Self, BadgeError> {
        schema::open_memory_store()
    }

    pub fn catalogue(&self) -> &DoorCatalogue {
        &self.catalogue
    }

    pub fn pool(&self) -> &NamePool {
        &self.pool
    }

    pub(crate) fn with_immediate_tx<F, T>(&self, f: F) -> Result<T, BadgeError>
    where
        F: FnOnce(&Transaction<'_>, &DoorCatalogue, &NamePool) -> Result<T, BadgeError>,
    {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| BadgeError::Internal("store mutex poisoned".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let res = f(&tx, &self.catalogue, &self.pool)?;
        tx.commit()?;
        Ok(res)
    }

    pub(crate) fn with_conn<F, T>(&self, f: F) -> Result<T, BadgeError>
    where
        F: FnOnce(&Connection, &DoorCatalogue, &NamePool) -> Result<T, BadgeError>,
    {
        let conn = self
            .conn
            .lock()
            .map_err(|_| BadgeError::Internal("store mutex poisoned".to_string()))?;
        f(&conn, &self.catalogue, &self.pool)
    }

    /// Run a read-only query against a pooled WAL reader connection without locking the writer.
    /// Falls back to the primary connection for `:memory:` stores.
    pub(crate) fn with_read<F, T>(&self, f: F) -> Result<T, BadgeError>
    where
        F: FnOnce(&Connection, &DoorCatalogue, &NamePool) -> Result<T, BadgeError>,
    {
        if self.readers.is_empty() {
            return self.with_conn(f);
        }
        let len = self.readers.len();
        let start = self.read_next.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if let Ok(conn) = self.readers[idx].try_lock() {
                return f(&conn, &self.catalogue, &self.pool);
            }
        }
        let conn = self.readers[start]
            .lock()
            .map_err(|_| BadgeError::Internal("reader mutex poisoned".to_string()))?;
        f(&conn, &self.catalogue, &self.pool)
    }

    #[cfg(test)]
    pub(crate) fn from_in_memory_parts(
        conn: Connection,
        catalogue: DoorCatalogue,
        pool: NamePool,
    ) -> Self {
        Self {
            conn: Mutex::new(conn),
            readers: Vec::new(),
            read_next: AtomicUsize::new(0),
            catalogue,
            pool,
        }
    }
}

pub fn check_scope_service_match(
    door: &Door,
    service: Service,
    scope: &Scope,
    right: &str,
) -> bool {
    door.matches(service, scope, right)
}
