use super::{
    collect_fingerprint, format_welcome, write_project_mcp_config, write_session_file, Harness,
    MCP_SERVER_NAMES,
};
use crate::secret::Secret;
use crate::types::{
    Audience, Badge, BadgeId, BadgeLife, Bearer, Door, Kind, Limits, RuntimeInfo, Scope, Service,
    SessionId, Term,
};
use serde_json::Value;
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) -> std::io::Result<()> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

type TestResult = Result<(), Box<dyn Error>>;

fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

#[cfg(unix)]
fn assert_mode(path: &Path, expected: u32) -> TestResult {
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        expected,
        "unexpected permissions for {}",
        path.display()
    );
    Ok(())
}

/// Stable binding for one client and distinct bindings for another, both
/// with a harness session env var and with the process/start fallback.
fn check_fingerprints(harness: Harness, primary: &str, secondary: Option<&str>) -> TestResult {
    let cwd = Path::new("sage-badge-join-test");

    // With the primary session env var set: same client, same binding.
    let client_a = lookup_from(&[
        (primary, "session-a"),
        ("HOSTNAME", "test-host"),
        ("SAGE_PROCESS_START", "2026-01-01T00:00:00Z"),
    ]);
    let first = collect_fingerprint(harness, &client_a, cwd);
    let repeated = collect_fingerprint(harness, &client_a, cwd);
    assert_eq!(first.harness, harness.as_str());
    assert_eq!(first.harness_session.as_deref(), Some("session-a"));
    assert_eq!(first.host, "test-host");
    assert_eq!(first.cwd, "sage-badge-join-test");
    assert_eq!(first.pid, std::process::id());
    assert_eq!(first.process_start, "2026-01-01T00:00:00Z");
    assert_eq!(first.derive_binding(), repeated.derive_binding());

    // A different harness session is a different client.
    let client_b = lookup_from(&[
        (primary, "session-b"),
        ("HOSTNAME", "test-host"),
        ("SAGE_PROCESS_START", "2026-01-01T00:00:00Z"),
    ]);
    let other = collect_fingerprint(harness, &client_b, cwd);
    assert_ne!(first.derive_binding(), other.derive_binding());

    // The secondary session env var (when the harness has one) denotes
    // the same client identity as the primary.
    if let Some(secondary_var) = secondary {
        let via_secondary = lookup_from(&[
            (secondary_var, "session-a"),
            ("HOSTNAME", "test-host"),
            ("SAGE_PROCESS_START", "2026-01-01T00:00:00Z"),
        ]);
        let fp = collect_fingerprint(harness, &via_secondary, cwd);
        assert_eq!(fp.harness_session.as_deref(), Some("session-a"));
        assert_eq!(fp.derive_binding(), first.derive_binding());

        // An empty primary falls through to the secondary variable.
        let empty_primary = lookup_from(&[
            (primary, ""),
            (secondary_var, "session-a"),
            ("HOSTNAME", "test-host"),
            ("SAGE_PROCESS_START", "2026-01-01T00:00:00Z"),
        ]);
        let fp = collect_fingerprint(harness, &empty_primary, cwd);
        assert_eq!(fp.derive_binding(), first.derive_binding());
    }

    // Fallback (no session env var): host/pid/process-start identity is
    // stable for one client and distinct for another client whose
    // process started at a different time.
    let fallback_a = lookup_from(&[("HOSTNAME", "test-host"), ("SAGE_PROCESS_START", "start-a")]);
    let fp_a = collect_fingerprint(harness, &fallback_a, cwd);
    let fp_a_repeat = collect_fingerprint(harness, &fallback_a, cwd);
    assert_eq!(fp_a.harness_session, None);
    assert_eq!(fp_a.process_start, "start-a");
    assert_eq!(fp_a.derive_binding(), fp_a_repeat.derive_binding());

    let fallback_b = lookup_from(&[("HOSTNAME", "test-host"), ("SAGE_PROCESS_START", "start-b")]);
    let fp_b = collect_fingerprint(harness, &fallback_b, cwd);
    assert_ne!(fp_a.derive_binding(), fp_b.derive_binding());

    // Fallback with no SAGE_PROCESS_START: the /proc-derived (or
    // "unknown") start is still stable within this process.
    let no_start = lookup_from(&[("HOSTNAME", "test-host")]);
    let fp_no_start = collect_fingerprint(harness, &no_start, cwd);
    let fp_no_start_repeat = collect_fingerprint(harness, &no_start, cwd);
    assert!(!fp_no_start.process_start.is_empty());
    assert_eq!(
        fp_no_start.derive_binding(),
        fp_no_start_repeat.derive_binding()
    );

    // HOST is used when HOSTNAME is absent (or empty); otherwise the
    // host defaults to "localhost".
    let host_only = lookup_from(&[("HOST", "fallback-host"), ("SAGE_PROCESS_START", "s")]);
    assert_eq!(
        collect_fingerprint(harness, &host_only, cwd).host,
        "fallback-host"
    );
    let empty_hostname = lookup_from(&[
        ("HOSTNAME", ""),
        ("HOST", "fallback-host"),
        ("SAGE_PROCESS_START", "s"),
    ]);
    assert_eq!(
        collect_fingerprint(harness, &empty_hostname, cwd).host,
        "fallback-host"
    );
    let no_host = lookup_from(&[("SAGE_PROCESS_START", "s")]);
    assert_eq!(
        collect_fingerprint(harness, &no_host, cwd).host,
        "localhost"
    );

    Ok(())
}

fn expected_config_rel(harness: Harness) -> PathBuf {
    match harness {
        Harness::ClaudeCode => PathBuf::from(".mcp.json"),
        Harness::Codex => PathBuf::from(".codex").join("config.toml"),
        Harness::OpenCode => PathBuf::from("opencode.json"),
        Harness::Gemini => PathBuf::from(".gemini").join("settings.json"),
    }
}

fn seed_existing_config(harness: Harness, project_dir: &Path) -> TestResult {
    match harness {
        Harness::ClaudeCode => {
            fs::write(
                    project_dir.join(".mcp.json"),
                    "{\"mcpServers\":{\"unrelated\":{\"command\":\"other\",\"args\":[]}},\"otherKey\":1}\n",
                )?;
        }
        Harness::Codex => {
            fs::create_dir_all(project_dir.join(".codex"))?;
            fs::write(
                project_dir.join(".codex").join("config.toml"),
                "[mcp_servers.unrelated]\ncommand = \"other\"\nargs = []\n",
            )?;
        }
        Harness::OpenCode => {
            fs::write(
                    project_dir.join("opencode.json"),
                    "{\"mcp\":{\"unrelated\":{\"type\":\"local\",\"command\":[\"other\"]}},\"$schema\":\"https://example.invalid/schema.json\"}\n",
                )?;
        }
        Harness::Gemini => {
            fs::create_dir_all(project_dir.join(".gemini"))?;
            fs::write(
                    project_dir.join(".gemini").join("settings.json"),
                    "{\"mcpServers\":{\"unrelated\":{\"command\":\"other\",\"args\":[]}},\"otherKey\":2}\n",
                )?;
        }
    }
    Ok(())
}

fn assert_standard_servers(parsed: &Value, session_path: &Path, badge_url: &str, other_key: i64) {
    let Some(Value::Object(servers)) = parsed.get("mcpServers") else {
        panic!("mcpServers object missing from config");
    };
    assert!(
        servers.contains_key("unrelated"),
        "unrelated server must be preserved"
    );
    assert!(
        matches!(parsed.get("otherKey"), Some(Value::Number(n)) if n.as_i64() == Some(other_key)),
        "unrelated top-level key must be preserved"
    );
    let session_str = session_path.display().to_string();
    for name in MCP_SERVER_NAMES {
        let Some(Value::Object(entry)) = servers.get(name) else {
            panic!("mcpServers entry '{name}' missing");
        };
        assert!(
            matches!(entry.get("command"), Some(Value::String(cmd)) if cmd == name),
            "command for '{name}' must be its binary name"
        );
        let Some(Value::Array(args)) = entry.get("args") else {
            panic!("args for '{name}' missing");
        };
        assert!(args.iter().any(|a| a.as_str() == Some("--session-file")));
        assert!(args
            .iter()
            .any(|a| a.as_str() == Some(session_str.as_str())));
        let Some(Value::Object(env)) = entry.get("env") else {
            panic!("env for '{name}' missing");
        };
        assert_eq!(
            env.get("SAGE_BADGE_URL").and_then(Value::as_str),
            Some(badge_url)
        );
    }
}

fn assert_opencode_servers(parsed: &Value, session_path: &Path, badge_url: &str) {
    let Some(Value::Object(servers)) = parsed.get("mcp") else {
        panic!("mcp object missing from opencode config");
    };
    assert!(
        servers.contains_key("unrelated"),
        "unrelated server must be preserved"
    );
    assert!(
        matches!(parsed.get("$schema"), Some(Value::String(s)) if s.contains("example.invalid")),
        "unrelated top-level key must be preserved"
    );
    let session_str = session_path.display().to_string();
    for name in MCP_SERVER_NAMES {
        let Some(Value::Object(entry)) = servers.get(name) else {
            panic!("mcp entry '{name}' missing");
        };
        assert_eq!(entry.get("type").and_then(Value::as_str), Some("local"));
        let Some(Value::Array(command)) = entry.get("command") else {
            panic!("command for '{name}' missing");
        };
        assert_eq!(command.first().and_then(Value::as_str), Some(name));
        assert!(command.iter().any(|a| a.as_str() == Some("--session-file")));
        assert!(command
            .iter()
            .any(|a| a.as_str() == Some(session_str.as_str())));
        let Some(Value::Object(env)) = entry.get("environment") else {
            panic!("environment for '{name}' missing");
        };
        assert_eq!(
            env.get("SAGE_BADGE_URL").and_then(Value::as_str),
            Some(badge_url)
        );
    }
}

/// Full join flow for one harness: fingerprint stability, session file
/// permissions/content, and project-local MCP config correctness.
fn run_join_scenario(harness: Harness, primary: &str, secondary: Option<&str>) -> TestResult {
    check_fingerprints(harness, primary, secondary)?;

    let badge_home = tempfile::tempdir()?;
    let credential = Secret::new("raw-credential-must-never-leak-9f3b");
    let session_id = SessionId::new_v7();
    let session_path = write_session_file(badge_home.path(), session_id, &credential)?;
    assert_eq!(
        session_path,
        badge_home
            .path()
            .join("sessions")
            .join(session_id.0.to_string())
    );
    assert_eq!(fs::read_to_string(&session_path)?, credential.expose());
    #[cfg(unix)]
    {
        assert_mode(&badge_home.path().join("sessions"), 0o700)?;
        assert_mode(&session_path, 0o600)?;
    }

    let project = tempfile::tempdir()?;
    let project_dir = project.path();
    seed_existing_config(harness, project_dir)?;

    let badge_url = "http://127.0.0.1:12345";
    let config_path = write_project_mcp_config(harness, project_dir, &session_path, badge_url)?;
    assert_eq!(config_path, project_dir.join(expected_config_rel(harness)));

    // The config is written strictly inside the project directory:
    // canonicalising both paths must keep the config under the project.
    let canonical_project = fs::canonicalize(project_dir)?;
    let canonical_config = fs::canonicalize(&config_path)?;
    assert!(
        canonical_config.starts_with(&canonical_project),
        "config {} escaped project dir {}",
        canonical_config.display(),
        canonical_project.display()
    );

    // Writing again (e.g. a re-join) merges instead of duplicating.
    let again = write_project_mcp_config(harness, project_dir, &session_path, badge_url)?;
    assert_eq!(again, config_path);

    let text = fs::read_to_string(&config_path)?;
    let session_str = session_path.display().to_string();
    assert!(
        text.contains(&session_str),
        "config must reference the session file"
    );
    assert!(text.contains("--session-file"));
    assert!(text.contains("SAGE_BADGE_URL"));
    assert!(text.contains(badge_url));
    assert!(
        !text.contains(credential.expose()),
        "config must never embed the raw credential"
    );
    for name in MCP_SERVER_NAMES {
        assert!(text.contains(name), "config must configure server '{name}'");
    }

    match harness {
        Harness::ClaudeCode => {
            let parsed: Value = serde_json::from_str(&text)?;
            assert_standard_servers(&parsed, &session_path, badge_url, 1);
        }
        Harness::Gemini => {
            let parsed: Value = serde_json::from_str(&text)?;
            assert_standard_servers(&parsed, &session_path, badge_url, 2);
        }
        Harness::OpenCode => {
            let parsed: Value = serde_json::from_str(&text)?;
            assert_opencode_servers(&parsed, &session_path, badge_url);
        }
        Harness::Codex => {
            assert!(
                text.contains("[mcp_servers.unrelated]"),
                "unrelated server must be preserved"
            );
            for name in MCP_SERVER_NAMES {
                assert!(text.contains(&format!("[mcp_servers.{name}]")));
                assert!(text.contains(&format!("command = \"{name}\"")));
                assert_eq!(
                    text.matches(&format!("[mcp_servers.{name}]")).count(),
                    1,
                    "re-join must not duplicate the '{name}' table"
                );
            }
        }
    }

    Ok(())
}

#[test]
fn claude_code_join_adapter_end_to_end() -> TestResult {
    run_join_scenario(
        Harness::ClaudeCode,
        "CLAUDE_SESSION_ID",
        Some("CLAUDE_CODE_SESSION_ID"),
    )
}

#[test]
fn codex_join_adapter_end_to_end() -> TestResult {
    run_join_scenario(Harness::Codex, "CODEX_SESSION_ID", Some("CODEX_THREAD_ID"))
}

#[test]
fn opencode_join_adapter_end_to_end() -> TestResult {
    run_join_scenario(Harness::OpenCode, "OPENCODE_SESSION_ID", None)
}

#[test]
fn gemini_join_adapter_end_to_end() -> TestResult {
    run_join_scenario(
        Harness::Gemini,
        "GEMINI_SESSION_ID",
        Some("ANTIGRAVITY_CONVERSATION_ID"),
    )
}

#[test]
fn write_session_file_tightens_existing_permissions() -> TestResult {
    let badge_home = tempfile::tempdir()?;
    let sessions = badge_home.path().join("sessions");
    fs::create_dir_all(&sessions)?;
    let session_id = SessionId::new_v7();
    let existing = sessions.join(session_id.0.to_string());
    fs::write(&existing, "stale")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut dir_perms = fs::metadata(&sessions)?.permissions();
        dir_perms.set_mode(0o750);
        fs::set_permissions(&sessions, dir_perms)?;
        write_executable(&existing, "stale")?;
    }

    let credential = Secret::new("fresh-credential");
    let path = write_session_file(badge_home.path(), session_id, &credential)?;
    assert_eq!(fs::read_to_string(&path)?, "fresh-credential");
    #[cfg(unix)]
    {
        assert_mode(&sessions, 0o700)?;
        assert_mode(&path, 0o600)?;
    }
    Ok(())
}

fn sample_badge(project: Option<&str>) -> Badge {
    Badge {
        schema_version: 2,
        id: BadgeId(uuid::Uuid::nil()),
        handle: "hopper".to_string(),
        name: "Grace Hopper".to_string(),
        note: "compiler pioneer".to_string(),
        kind: Kind::Worker,
        bearer: Bearer::Agent,
        audience: Audience::InHouse,
        project: project.map(ToString::to_string),
        manager: Some(BadgeId(uuid::Uuid::nil())),
        runtime: RuntimeInfo {
            harness: "opencode".to_string(),
            model: None,
        },
        term: Term::Until {
            until: 1_800_000_000_000,
        },
        limits: Limits {
            crew_limit: 0,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        created_by: BadgeId(uuid::Uuid::nil()),
        requested_by: None,
        created_at: 0,
        life: BadgeLife::Active,
    }
}

fn sample_door(service: Service, scope: Scope, right: &str) -> Door {
    Door {
        badge: BadgeId(uuid::Uuid::nil()),
        service,
        scope,
        right: right.to_string(),
        max_live: None,
    }
}

#[test]
fn format_welcome_prints_badge_doors_and_starter_commands() {
    let badge = sample_badge(Some("sage-badge"));
    let doors = vec![
        sample_door(
            Service::Commons,
            Scope::Channel("general".to_string()),
            "post",
        ),
        sample_door(Service::Docket, Scope::All, "read"),
    ];
    let welcome = format_welcome(&badge, &doors);
    assert!(
        welcome.contains("hopper"),
        "welcome must print the handle:\n{welcome}"
    );
    assert!(
        welcome.contains("Grace Hopper"),
        "welcome must print the name:\n{welcome}"
    );
    assert!(
        welcome.contains("compiler pioneer"),
        "welcome must print the note:\n{welcome}"
    );
    assert!(
        welcome.contains("sage-badge"),
        "welcome must print the project:\n{welcome}"
    );
    assert!(
        welcome.contains("commons"),
        "welcome must list the commons door:\n{welcome}"
    );
    assert!(
        welcome.contains("post"),
        "welcome must list the door right:\n{welcome}"
    );
    assert!(
        welcome.contains("channel:general"),
        "welcome must list the door scope:\n{welcome}"
    );
    assert!(
        welcome.contains("docket"),
        "welcome must list the docket door:\n{welcome}"
    );
    assert!(
        welcome.contains("read"),
        "welcome must list the door right:\n{welcome}"
    );
    assert!(
        welcome.contains("badge whoami"),
        "missing starter command:\n{welcome}"
    );
    assert!(
        welcome.contains("badge session-renew"),
        "missing starter command:\n{welcome}"
    );
    assert!(
        welcome.contains("badge session-end"),
        "missing starter command:\n{welcome}"
    );
}

#[test]
fn format_welcome_handles_no_project_and_no_doors() {
    let badge = sample_badge(None);
    let welcome = format_welcome(&badge, &[]);
    assert!(welcome.contains("hopper"));
    assert!(welcome.contains("Project: none"));
    assert!(welcome.contains("badge whoami"));
    assert!(welcome.contains("badge session-renew"));
    assert!(welcome.contains("badge session-end"));
}

#[test]
fn harness_parse_and_as_str_roundtrip() {
    for (raw, harness) in [
        ("claude-code", Harness::ClaudeCode),
        ("claude_code", Harness::ClaudeCode),
        ("claude", Harness::ClaudeCode),
        ("codex", Harness::Codex),
        ("opencode", Harness::OpenCode),
        ("gemini", Harness::Gemini),
        (" OpenCode ", Harness::OpenCode),
    ] {
        let parsed = Harness::parse(raw);
        assert!(
            matches!(parsed, Ok(h) if h == harness),
            "parse({raw:?}) failed"
        );
    }
    assert_eq!(Harness::ClaudeCode.as_str(), "claude-code");
    assert_eq!(Harness::Codex.as_str(), "codex");
    assert_eq!(Harness::OpenCode.as_str(), "opencode");
    assert_eq!(Harness::Gemini.as_str(), "gemini");
    assert!(Harness::parse("emacs").is_err());
}
