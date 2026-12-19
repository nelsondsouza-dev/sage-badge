use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rusqlite::{Connection, OpenFlags};

use crate::doors::DoorCatalogue;
use crate::error::BadgeError;
use crate::pool::NamePool;
use crate::store::BadgeStore;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS badges (
  id TEXT PRIMARY KEY, handle TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  note TEXT NOT NULL, kind TEXT NOT NULL, bearer TEXT NOT NULL,
  audience TEXT NOT NULL, project TEXT, manager TEXT, harness TEXT NOT NULL,
  model TEXT, term_json TEXT NOT NULL, limits_json TEXT NOT NULL,
  created_by TEXT NOT NULL, requested_by TEXT, created_at INTEGER NOT NULL,
  life TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS doors (
  badge_id TEXT NOT NULL, service TEXT NOT NULL, scope_json TEXT NOT NULL,
  right_name TEXT NOT NULL, max_live INTEGER,
  PRIMARY KEY (badge_id, service, scope_json, right_name),
  FOREIGN KEY(badge_id) REFERENCES badges(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, badge_id TEXT NOT NULL, cred_hash TEXT UNIQUE NOT NULL,
  binding TEXT NOT NULL, fingerprint_json TEXT NOT NULL, via TEXT NOT NULL,
  channel TEXT NOT NULL, opened_at INTEGER NOT NULL, until INTEGER NOT NULL,
  max_until INTEGER NOT NULL, launched_by TEXT, life TEXT NOT NULL,
  FOREIGN KEY(badge_id) REFERENCES badges(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS invites (
  id TEXT PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, minted_by TEXT NOT NULL,
  offer_json TEXT NOT NULL, until INTEGER NOT NULL, life TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS launchers (
  name TEXT PRIMARY KEY, secret_hash TEXT UNIQUE NOT NULL,
  allowed_kinds_json TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, rotated_at INTEGER
);
CREATE TABLE IF NOT EXISTS device_codes (
  device_id TEXT PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL,
  fingerprint_json TEXT NOT NULL, until INTEGER NOT NULL, status TEXT NOT NULL,
  owner_badge TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pool_extra (
  handle TEXT PRIMARY KEY, name TEXT NOT NULL, note TEXT NOT NULL,
  added_by TEXT NOT NULL, added_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor_badge TEXT,
  session_id TEXT, operation TEXT NOT NULL, target TEXT NOT NULL,
  outcome TEXT NOT NULL, command_id TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, badge_id TEXT NOT NULL,
  kind TEXT NOT NULL, first_fp_json TEXT NOT NULL, second_fp_json TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS event_stream (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, kind TEXT NOT NULL,
  badge_id TEXT NOT NULL, payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
  command_id TEXT NOT NULL, op TEXT NOT NULL, outcome_json TEXT NOT NULL,
  at INTEGER NOT NULL, PRIMARY KEY (command_id, op)
);
CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash TEXT PRIMARY KEY,
  badge_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  door TEXT NOT NULL,
  return_to TEXT NOT NULL,
  state TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  used_at_ms INTEGER,
  FOREIGN KEY(badge_id) REFERENCES badges(id) ON DELETE CASCADE,
  FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_badge_live ON sessions(badge_id, until, max_until) WHERE life = 'live';
CREATE INDEX IF NOT EXISTS idx_sessions_live_until ON sessions(until, max_until) WHERE life = 'live';
CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON auth_codes(expires_at_ms) WHERE used_at_ms IS NULL;
"#;

const WRITER_PRAGMAS: &str = "PRAGMA journal_mode = WAL;\nPRAGMA synchronous = FULL;\nPRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = 5000;\nPRAGMA mmap_size = 67108864;\nPRAGMA cache_size = -4000;\nPRAGMA temp_store = MEMORY;\n";
const READ_PRAGMAS: &str = "PRAGMA query_only = ON;\nPRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = 5000;\nPRAGMA mmap_size = 67108864;\nPRAGMA cache_size = -4000;\nPRAGMA temp_store = MEMORY;\n";
const READ_POOL_SIZE: usize = 4;

fn open_readers(path: &Path) -> Result<Vec<Mutex<Connection>>, BadgeError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);
    let mut readers = Vec::with_capacity(READ_POOL_SIZE);
    for _ in 0..READ_POOL_SIZE {
        let conn = Connection::open_with_flags(path, flags)?;
        conn.execute_batch(READ_PRAGMAS)?;
        readers.push(Mutex::new(conn));
    }
    Ok(readers)
}

pub(crate) fn init_schema(conn: &Connection) -> Result<(), BadgeError> {
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(())
}

pub fn open_file_store(path: &Path) -> Result<BadgeStore, BadgeError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                let mut perms = std::fs::metadata(parent)?.permissions();
                perms.set_mode(0o700);
                std::fs::set_permissions(parent, perms)?;
            }
        }
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(WRITER_PRAGMAS)?;
    #[cfg(unix)]
    {
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    init_schema(&conn)?;
    let readers = open_readers(path)?;
    Ok(BadgeStore {
        conn: Mutex::new(conn),
        readers,
        read_next: AtomicUsize::new(0),
        catalogue: DoorCatalogue::load_default()?,
        pool: NamePool::load_default()?,
    })
}

pub fn open_memory_store() -> Result<BadgeStore, BadgeError> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch("PRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = 5000;\n")?;
    init_schema(&conn)?;
    Ok(BadgeStore {
        conn: Mutex::new(conn),
        readers: Vec::new(),
        read_next: AtomicUsize::new(0),
        catalogue: DoorCatalogue::load_default()?,
        pool: NamePool::load_default()?,
    })
}
