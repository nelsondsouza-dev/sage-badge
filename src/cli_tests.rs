use clap::Parser;

use super::{Cli, Command, Harness};

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(args).expect("cli parses")
}

#[test]
fn parses_serve_command() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db = dir.path().join("badge.db");
    let db_arg = db.to_str().expect("db path is utf-8");
    let cli = parse(&[
        "badge",
        "serve",
        "--bind",
        "127.0.0.1:4296",
        "--db",
        db_arg,
        "--owner-login",
        "owner@example.com",
        "--auth-callback",
        "https://board.example/web/badge-callback",
        "--auth-callback",
        "https://docket.example/web/badge-callback",
    ]);
    assert_eq!(cli.url, "http://127.0.0.1:4295");
    match cli.command {
        Command::Serve(args) => {
            assert_eq!(args.bind.to_string(), "127.0.0.1:4296");
            assert_eq!(args.db.as_deref(), Some(db.as_path()));
            assert_eq!(args.owner_login.as_deref(), Some("owner@example.com"));
            assert_eq!(
                super::normalize_auth_callbacks(args.auth_callbacks),
                vec![
                    "https://board.example/web/badge-callback".to_string(),
                    "https://docket.example/web/badge-callback".to_string(),
                ]
            );
        }
        other => panic!("expected serve, got {other:?}"),
    }
    assert_eq!(
        super::normalize_auth_callbacks(vec![
            "".to_string(),
            "  https://a.example/cb  ".to_string(),
            "   ".to_string(),
            "https://b.example/cb".to_string(),
        ]),
        vec![
            "https://a.example/cb".to_string(),
            "https://b.example/cb".to_string(),
        ]
    );
}

#[test]
fn parses_init_command() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db = dir.path().join("office.db");
    let db_arg = db.to_str().expect("db path is utf-8");
    let cli = parse(&[
        "badge",
        "--url",
        "http://127.0.0.1:5000",
        "init",
        "--handle",
        "owner",
        "--name",
        "The Owner",
        "--db",
        db_arg,
    ]);
    assert_eq!(cli.url, "http://127.0.0.1:5000");
    match cli.command {
        Command::Init(args) => {
            assert_eq!(args.handle, "owner");
            assert_eq!(args.name, "The Owner");
            assert_eq!(args.db.as_deref(), Some(db.as_path()));
        }
        other => panic!("expected init, got {other:?}"),
    }
}

#[test]
fn parses_join_command() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let project = dir.path().join("project");
    let project_arg = project.to_str().expect("project path is utf-8");
    let cli = parse(&[
        "badge",
        "join",
        "invite-code",
        "--harness",
        "claude-code",
        "--project-dir",
        project_arg,
    ]);
    assert_eq!(cli.harness.as_deref(), Some("claude-code"));
    match cli.command {
        Command::Join(args) => {
            assert_eq!(args.code, "invite-code");
            assert_eq!(
                Harness::parse(cli.harness.as_deref().expect("harness present"))
                    .expect("harness parses")
                    .as_str(),
                "claude-code"
            );
            assert_eq!(args.project_dir.as_deref(), Some(project.as_path()));
        }
        other => panic!("expected join, got {other:?}"),
    }
}

#[test]
fn parses_mcp_command() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db = dir.path().join("badge.db");
    let session = dir.path().join("session");
    let db_arg = db.to_str().expect("db path is utf-8");
    let session_arg = session.to_str().expect("session path is utf-8");
    let cli = parse(&[
        "badge",
        "mcp",
        "--db",
        db_arg,
        "--session-file",
        session_arg,
    ]);
    match cli.command {
        Command::Mcp(args) => {
            assert_eq!(args.db.as_deref(), Some(db.as_path()));
            assert_eq!(args.session_file.as_deref(), Some(session.as_path()));
        }
        other => panic!("expected mcp, got {other:?}"),
    }
}

#[test]
fn parses_op_command() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let session = dir.path().join("session");
    let session_arg = session.to_str().expect("session path is utf-8");
    let cli = parse(&[
        "badge",
        "op",
        "whoami",
        "--json",
        "{\"badge_id\":\"x\"}",
        "--command-id",
        "cmd-1",
        "--session-file",
        session_arg,
    ]);
    match cli.command {
        Command::Op(args) => {
            assert_eq!(args.name, "whoami");
            assert_eq!(args.json, "{\"badge_id\":\"x\"}");
            assert_eq!(args.command_id.as_deref(), Some("cmd-1"));
            assert_eq!(args.session_file.as_deref(), Some(session.as_path()));
        }
        other => panic!("expected op, got {other:?}"),
    }
}

#[test]
fn parses_external_operation_fallback() {
    let cli = parse(&[
        "badge",
        "whoami",
        "--json",
        "{\"verbose\":true}",
        "--command-id",
        "cmd-2",
    ]);
    match cli.command {
        Command::External(args) => {
            assert_eq!(args.first().map(String::as_str), Some("whoami"));
            let (parsed, ext_harness) = super::parse_external(args).expect("external args parse");
            assert_eq!(parsed.name, "whoami");
            assert_eq!(parsed.json, "{\"verbose\":true}");
            assert_eq!(parsed.command_id.as_deref(), Some("cmd-2"));
            assert!(ext_harness.is_none());
        }
        other => panic!("expected external fallback, got {other:?}"),
    }
}

#[test]
fn refusal_errors_survive_anyhow_for_exit_mapping() {
    let error: anyhow::Error =
        crate::error::BadgeError::refused("some_code", "the cause", "the fix").into();
    let refusal = error
        .downcast_ref::<crate::error::BadgeError>()
        .and_then(crate::error::BadgeError::refusal);
    assert_eq!(
        refusal.map(|refusal| refusal.code.as_str()),
        Some("some_code")
    );
}

#[test]
fn parses_ops_command() {
    let cli = parse(&["badge", "ops"]);
    assert!(matches!(cli.command, Command::Ops));
}

#[test]
fn parses_cutover_import_command() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let commons_db = dir.path().join("commons.db");
    let badge_db = dir.path().join("badge.db");
    let commons_arg = commons_db.to_str().expect("commons path is utf-8");
    let badge_arg = badge_db.to_str().expect("badge path is utf-8");

    let cli = parse(&[
        "badge",
        "cutover-import",
        "--commons-db",
        commons_arg,
        "--commons-stopped",
        "--db",
        badge_arg,
    ]);
    match cli.command {
        Command::CutoverImport(args) => {
            assert_eq!(args.commons_db, commons_db);
            assert!(args.commons_stopped);
            assert_eq!(args.db.as_deref(), Some(badge_db.as_path()));
        }
        other => panic!("expected cutover-import, got {other:?}"),
    }

    let without_stopped = parse(&["badge", "cutover-import", "--commons-db", commons_arg]);
    match without_stopped.command {
        Command::CutoverImport(args) => {
            assert!(!args.commons_stopped);
            assert!(args.db.is_none());
        }
        other => panic!("expected cutover-import, got {other:?}"),
    }
}

#[test]
fn cli_command_definition_is_valid() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}

#[test]
fn explicit_harness_flag_overrides_claude_code_session_env() {
    let cli = parse(&["badge", "op", "check", "--harness", "opencode"]);
    assert_eq!(cli.harness.as_deref(), Some("opencode"));

    let resolved = super::resolve_harness(cli.harness.as_deref(), &|key| match key {
        "CLAUDE_CODE_SESSION_ID" => Some("claude-sess-123".to_string()),
        _ => None,
    })
    .expect("harness resolves");
    assert_eq!(resolved, Harness::OpenCode);

    let env_override = super::resolve_harness(None, &|key| match key {
        "SAGE_BADGE_HARNESS" => Some("opencode".to_string()),
        "CLAUDE_CODE_SESSION_ID" => Some("claude-sess-123".to_string()),
        _ => None,
    })
    .expect("env harness resolves");
    assert_eq!(env_override, Harness::OpenCode);

    let auto = super::resolve_harness(None, &|key| match key {
        "CLAUDE_CODE_SESSION_ID" => Some("claude-sess-123".to_string()),
        _ => None,
    })
    .expect("auto-detect resolves");
    assert_eq!(auto, Harness::ClaudeCode);
}

#[test]
fn external_subcommand_accepts_harness_flag() {
    let cli = parse(&["badge", "check", "--harness", "opencode"]);
    match cli.command {
        Command::External(args) => {
            let (parsed, ext_harness) = super::parse_external(args).expect("external parses");
            assert_eq!(parsed.name, "check");
            assert_eq!(ext_harness.as_deref(), Some("opencode"));
        }
        other => panic!("expected external, got {other:?}"),
    }
}
