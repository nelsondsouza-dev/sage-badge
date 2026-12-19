//! Integration tests for `badge cutover-import` (ADR-0054).

use std::path::Path;
use std::process::Command;

use rusqlite::{params, Connection};
use sage_badge::cli::CutoverImportArgs;
use sage_badge::cutover_cli;
use sage_badge::error::BadgeError;
use sage_badge::store::BadgeStore;
use sage_badge::types::{BadgeId, BadgeLife, Bearer, Kind, Scope, Service, Term};
use serde_json::Value;
use uuid::Uuid;

const COMMONS_SCHEMA: &str = r#"
CREATE TABLE agents (
  id TEXT PRIMARY KEY,
  handle TEXT NOT NULL,
  name TEXT NOT NULL,
  note TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('owner','chief','manager','member','session','worker','reviewer','bot')),
  project TEXT,
  manager TEXT REFERENCES agents(id),
  harness TEXT NOT NULL,
  model TEXT,
  max_claims INTEGER NOT NULL CHECK (max_claims >= 0),
  crew_limit INTEGER NOT NULL CHECK (crew_limit >= 0),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  life TEXT NOT NULL CHECK (json_valid(life)),
  status TEXT GENERATED ALWAYS AS (json_extract(life, '$.state')) VIRTUAL,
  token_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE channels (
  id TEXT PRIMARY KEY,
  project TEXT,
  title TEXT NOT NULL,
  state TEXT NOT NULL CHECK (json_valid(state)),
  created_by TEXT NOT NULL REFERENCES agents(id),
  created_at INTEGER NOT NULL,
  common INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE grants (
  agent TEXT NOT NULL REFERENCES agents(id),
  channel TEXT NOT NULL REFERENCES channels(id),
  grant_name TEXT NOT NULL CHECK (grant_name IN ('read','post','claim','review','manage')),
  PRIMARY KEY (agent, channel, grant_name)
);
CREATE TABLE pool_extra (
  handle TEXT PRIMARY KEY,
  entry TEXT NOT NULL CHECK (json_valid(entry)),
  added_by TEXT NOT NULL REFERENCES agents(id),
  added_at INTEGER NOT NULL
);
"#;

struct FixtureIds {
    owner: Uuid,
    chief: Uuid,
    manager: Uuid,
    member: Uuid,
    bot: Uuid,
    worker: Uuid,
    retired: Uuid,
}

#[derive(Clone, Copy)]
struct AgentSpec<'a> {
    id: Uuid,
    handle: &'a str,
    name: &'a str,
    note: &'a str,
    kind: &'a str,
    project: Option<&'a str>,
    manager: Option<Uuid>,
    max_claims: i64,
    crew_limit: i64,
    created_by: Uuid,
    created_at: i64,
    life: &'a str,
}

impl<'a> AgentSpec<'a> {
    fn base(
        id: Uuid,
        handle: &'a str,
        kind: &'a str,
        created_by: Uuid,
        created_at: i64,
        life: &'a str,
    ) -> Self {
        Self {
            id,
            handle,
            name: handle,
            note: "imported agent",
            kind,
            project: None,
            manager: None,
            max_claims: 1,
            crew_limit: 0,
            created_by,
            created_at,
            life,
        }
    }
}

fn insert_agent(conn: &Connection, spec: &AgentSpec<'_>) {
    conn.execute(
        "INSERT INTO agents (id, handle, name, note, kind, project, manager, harness, model, \
         max_claims, crew_limit, created_by, created_at, life, token_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'opencode', NULL, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            spec.id.to_string(),
            spec.handle,
            spec.name,
            spec.note,
            spec.kind,
            spec.project,
            spec.manager.map(|m| m.to_string()),
            spec.max_claims,
            spec.crew_limit,
            spec.created_by.to_string(),
            spec.created_at,
            spec.life,
            format!("hash-{}", spec.id),
        ],
    )
    .expect("insert agent");
}

fn insert_grant(conn: &Connection, agent: Uuid, channel: &str, grant: &str) {
    conn.execute(
        "INSERT INTO grants (agent, channel, grant_name) VALUES (?1, ?2, ?3)",
        params![agent.to_string(), channel, grant],
    )
    .expect("insert grant");
}

fn build_commons_fixture(path: &Path) -> FixtureIds {
    let conn = Connection::open(path).expect("create commons fixture db");
    conn.execute_batch(COMMONS_SCHEMA)
        .expect("create commons schema");

    let ids = FixtureIds {
        owner: Uuid::now_v7(),
        chief: Uuid::now_v7(),
        manager: Uuid::now_v7(),
        member: Uuid::now_v7(),
        bot: Uuid::now_v7(),
        worker: Uuid::now_v7(),
        retired: Uuid::now_v7(),
    };

    let long_name = "N".repeat(100);
    let long_note = "D".repeat(200);
    let active = r#"{"state":"active","at":1000}"#;

    let mut owner = AgentSpec::base(ids.owner, "nelson", "owner", ids.owner, 1_000, active);
    owner.max_claims = 4;
    owner.crew_limit = 10;
    insert_agent(&conn, &owner);

    let mut chief = AgentSpec::base(ids.chief, "sage", "chief", ids.owner, 1_100, active);
    chief.max_claims = 2;
    chief.crew_limit = 8;
    insert_agent(&conn, &chief);

    let mut manager = AgentSpec::base(ids.manager, "alice", "manager", ids.chief, 1_200, active);
    manager.project = Some("sage-app");
    manager.max_claims = 2;
    manager.crew_limit = 4;
    insert_agent(&conn, &manager);

    let mut member = AgentSpec::base(ids.member, "hopper", "member", ids.chief, 1_300, active);
    member.name = &long_name;
    member.note = &long_note;
    member.project = Some("sage-app");
    member.max_claims = 2;
    insert_agent(&conn, &member);

    let mut bot = AgentSpec::base(
        ids.bot,
        "turing",
        "bot",
        ids.chief,
        1_400,
        r#"{"state":"issued","at":1400}"#,
    );
    bot.max_claims = 0;
    insert_agent(&conn, &bot);

    let mut worker = AgentSpec::base(ids.worker, "ada", "worker", ids.manager, 1_500, active);
    worker.project = Some("sage-app");
    worker.manager = Some(ids.manager);
    worker.max_claims = 0;
    insert_agent(&conn, &worker);

    let retired_life = format!(
        r#"{{"state":"retired","at":1700,"by":"{}","reason":"done"}}"#,
        ids.chief
    );
    let retired = AgentSpec::base(
        ids.retired,
        "galileo",
        "member",
        ids.chief,
        1_600,
        &retired_life,
    );
    insert_agent(&conn, &retired);

    conn.execute(
        "INSERT INTO channels (id, project, title, state, created_by, created_at, common) \
         VALUES ('lounge', NULL, 'Lounge', '{\"state\":\"open\"}', ?1, 1000, 1), \
                ('sage-app', 'sage-app', 'Sage App', '{\"state\":\"open\"}', ?1, 1000, 0)",
        params![ids.owner.to_string()],
    )
    .expect("insert channels");

    // Privileged kinds: grants in commons.db must be skipped on import.
    insert_grant(&conn, ids.owner, "lounge", "read");
    insert_grant(&conn, ids.owner, "lounge", "manage");
    insert_grant(&conn, ids.chief, "sage-app", "post");
    insert_grant(&conn, ids.chief, "sage-app", "review");

    // Non-privileged kinds: read/post import, claim/review/manage are skipped.
    insert_grant(&conn, ids.manager, "sage-app", "read");
    insert_grant(&conn, ids.manager, "sage-app", "post");
    insert_grant(&conn, ids.manager, "sage-app", "claim");
    insert_grant(&conn, ids.member, "lounge", "read");
    insert_grant(&conn, ids.member, "lounge", "post");
    insert_grant(&conn, ids.member, "lounge", "review");
    insert_grant(&conn, ids.bot, "sage-app", "read");
    insert_grant(&conn, ids.bot, "sage-app", "post");
    insert_grant(&conn, ids.worker, "sage-app", "read");
    insert_grant(&conn, ids.retired, "lounge", "read");

    conn.execute(
        "INSERT INTO pool_extra (handle, entry, added_by, added_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            "zoeextra",
            r#"{"handle":"zoeextra","name":"Zoe Extra","note":"Added in commons"}"#,
            ids.chief.to_string(),
            1_800i64,
        ],
    )
    .expect("insert pool_extra");

    ids
}

fn run_cutover_cmd(commons_db: &Path, badge_db: &Path, stopped: bool) -> std::process::Output {
    let mut args = vec![
        "cutover-import",
        "--commons-db",
        commons_db.to_str().expect("utf-8"),
        "--db",
        badge_db.to_str().expect("utf-8"),
    ];
    if stopped {
        args.push("--commons-stopped");
    }
    Command::new(env!("CARGO_BIN_EXE_badge"))
        .args(&args)
        .output()
        .expect("run badge cutover-import")
}

#[test]
fn cutover_import_cli_requires_stopped_imports_all_and_refuses_non_empty_store() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let commons_db = dir.path().join("commons.db");
    let badge_db = dir.path().join("badge.db");
    let ids = build_commons_fixture(&commons_db);

    // 1. Fails closed when --commons-stopped is omitted.
    let without_stopped = run_cutover_cmd(&commons_db, &badge_db, false);
    assert_eq!(without_stopped.status.code(), Some(1));
    let err_stderr = String::from_utf8_lossy(&without_stopped.stderr);
    assert!(
        err_stderr.contains("commons_not_stopped"),
        "expected commons_not_stopped refusal, got: {err_stderr}"
    );
    assert!(!badge_db.exists());

    // 2. Succeeds when --commons-stopped is passed on an empty store.
    let ok = run_cutover_cmd(&commons_db, &badge_db, true);
    assert!(
        ok.status.success(),
        "cutover-import failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let summary: Value = serde_json::from_slice(&ok.stdout).expect("parse json summary");
    assert_eq!(summary["imported_badges"], 7);
    assert_eq!(summary["imported_doors"], 8);
    assert_eq!(summary["imported_pool_extra"], 1);

    let store = BadgeStore::open(&badge_db).expect("open imported badge.db");

    let owner = store
        .get_badge(BadgeId(ids.owner))
        .expect("get owner")
        .expect("owner present");
    assert_eq!(owner.handle, "nelson");
    assert_eq!(owner.kind, Kind::Owner);
    assert_eq!(owner.bearer, Bearer::Person);
    assert_eq!(owner.term, Term::Standing);
    assert_eq!(owner.life, BadgeLife::Active);

    let chief = store
        .get_badge(BadgeId(ids.chief))
        .expect("get chief")
        .expect("chief present");
    assert_eq!(chief.handle, "sage");
    assert_eq!(chief.kind, Kind::Chief);
    assert_eq!(chief.bearer, Bearer::Agent);
    assert_eq!(chief.term, Term::Standing);
    assert_eq!(chief.life, BadgeLife::Active);

    let member = store
        .get_badge(BadgeId(ids.member))
        .expect("get member")
        .expect("member present");
    assert_eq!(member.kind, Kind::Member);
    assert_eq!(member.name.chars().count(), 80);
    assert_eq!(member.note.chars().count(), 160);

    let bot = store
        .get_badge(BadgeId(ids.bot))
        .expect("get bot")
        .expect("bot present");
    assert_eq!(bot.handle, "turing");
    assert_eq!(bot.kind, Kind::Member);
    assert_eq!(bot.life, BadgeLife::Active);
    assert!(bot.limits.max_sessions >= 1);
    assert!(bot.limits.max_web_sessions >= 1);

    let worker = store
        .get_badge(BadgeId(ids.worker))
        .expect("get worker")
        .expect("worker present");
    assert_eq!(worker.kind, Kind::Worker);
    assert!(matches!(worker.term, Term::Until { .. }));
    assert!(worker.limits.max_sessions >= 1);
    assert_eq!(worker.manager, Some(BadgeId(ids.manager)));

    let retired = store
        .get_badge(BadgeId(ids.retired))
        .expect("get retired")
        .expect("retired present");
    assert_eq!(retired.handle, "galileo");
    assert_eq!(retired.life, BadgeLife::Retired);

    // Doors: owner/chief hold no explicit doors (effective_doors derives Scope::All);
    // manager holds read + post on sage-app (claim was skipped).
    let manager_doors = store
        .list_doors(BadgeId(ids.manager))
        .expect("list manager doors");
    assert_eq!(manager_doors.len(), 2);
    assert!(manager_doors.iter().all(|d| {
        d.service == Service::Commons
            && d.scope == Scope::Channel("sage-app".to_string())
            && matches!(d.right.as_str(), "read" | "post")
    }));
    let owner_doors = store
        .list_doors(BadgeId(ids.owner))
        .expect("list owner doors");
    assert!(owner_doors.is_empty());
    let effective_owner = store
        .catalogue()
        .effective_doors(&owner, &owner_doors, Service::Commons);
    assert!(effective_owner.iter().all(|d| d.scope == Scope::All));

    // Pool extra imported.
    let pool = store.pool_free().expect("list free pool");
    assert!(pool.iter().any(|entry| entry.handle == "zoeextra"));

    // 3. Fails closed on a non-empty badge.db.
    drop(store);
    let second = run_cutover_cmd(&commons_db, &badge_db, true);
    assert_eq!(second.status.code(), Some(1));
    let second_stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        second_stderr.contains("cutover_store_not_empty"),
        "expected cutover_store_not_empty refusal, got: {second_stderr}"
    );
}

#[test]
fn cutover_import_succeeds_when_pool_extra_table_is_absent() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let commons_db = dir.path().join("legacy-commons.db");
    let badge_db = dir.path().join("badge.db");

    let conn = Connection::open(&commons_db).expect("create legacy commons.db");
    conn.execute_batch(
        "CREATE TABLE agents (
          id TEXT PRIMARY KEY, handle TEXT NOT NULL, name TEXT NOT NULL, note TEXT NOT NULL,
          kind TEXT NOT NULL, project TEXT, manager TEXT, harness TEXT NOT NULL, model TEXT,
          max_claims INTEGER NOT NULL, crew_limit INTEGER NOT NULL, created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL, life TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE
        );
        CREATE TABLE grants (
          agent TEXT NOT NULL, channel TEXT NOT NULL, grant_name TEXT NOT NULL,
          PRIMARY KEY (agent, channel, grant_name)
        );",
    )
    .expect("create legacy schema");
    let owner_id = Uuid::now_v7();
    insert_agent(
        &conn,
        &AgentSpec::base(
            owner_id,
            "nelson",
            "owner",
            owner_id,
            1_000,
            r#"{"state":"issued","at":1000}"#,
        ),
    );
    drop(conn);

    let summary = cutover_cli::execute(
        &CutoverImportArgs {
            commons_db: commons_db.clone(),
            commons_stopped: true,
            db: Some(badge_db),
        },
        2_000,
    )
    .expect("import without pool_extra table");
    assert_eq!(summary.imported_badges, 1);
    assert_eq!(summary.imported_doors, 0);
    assert_eq!(summary.imported_pool_extra, 0);

    let err = cutover_cli::execute(
        &CutoverImportArgs {
            commons_db,
            commons_stopped: false,
            db: None,
        },
        2_000,
    )
    .expect_err("requires stopped");
    let refusal = err
        .downcast_ref::<BadgeError>()
        .and_then(BadgeError::refusal)
        .expect("refusal error");
    assert_eq!(refusal.code, "commons_not_stopped");
}
