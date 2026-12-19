//! `badge` command-line interface.
//!
//! The CLI is a thin transport adapter over the same operation table used by
//! HTTP and MCP. `badge op <name>` (and the external-subcommand fallback
//! `badge <name>`) call [`crate::client::BadgeClient`]; `badge serve`,
//! `badge init --db`, and `badge mcp` operate on a local store.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};

use crate::client::BadgeClient;
use crate::join::{self, Harness};
use crate::ops::{self, CallerAuth, OpAccess};
use crate::passkey::{PasskeyVerifier, TailnetPasskeyVerifier};
use crate::passkey_store::{PasskeyCredential, PasskeyStore};
use crate::secret::Secret;
use crate::server::{self, ClockFn, ServerConfig};
use crate::setup::SetupGate;
use crate::store::BadgeStore;
use crate::types::{Badge, Door, Fingerprint, Service, SessionRecord};

#[derive(Debug, Parser)]
#[command(
    name = "badge",
    about = "Sage Badge Office CLI",
    version,
    subcommand_required = true
)]
pub struct Cli {
    #[arg(
        long,
        global = true,
        env = "SAGE_BADGE_URL",
        default_value = "http://127.0.0.1:4295"
    )]
    pub url: String,
    #[arg(
        long,
        global = true,
        env = "SAGE_BADGE_HARNESS",
        value_parser = ["claude-code", "codex", "opencode", "gemini"]
    )]
    pub harness: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the HTTP badge server until Ctrl-C.
    Serve(ServeArgs),
    /// Initialize the owner badge (local with --db, otherwise over HTTP).
    Init(InitArgs),
    /// Redeem an invite and write harness-local session/MCP configuration.
    Join(JoinArgs),
    /// Run the stdio MCP server.
    Mcp(McpArgs),
    /// Import identities, grants, and pool additions from a stopped commons.db.
    CutoverImport(CutoverImportArgs),
    /// List the canonical operation table.
    Ops,
    /// Invoke one operation over HTTP.
    Op(OpArgs),
    /// `badge <op-name>` is treated as `badge op <op-name>`.
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1:4295")]
    pub bind: std::net::SocketAddr,
    #[arg(long, env = "SAGE_BADGE_DB")]
    pub db: Option<PathBuf>,
    #[arg(long, env = "SAGE_BADGE_OWNER_LOGIN")]
    pub owner_login: Option<String>,
    #[arg(long, env = "SAGE_BADGE_OWNER_PUBLIC_KEY", hide_env_values = true)]
    pub owner_public_key: Option<String>,
    #[arg(long, env = "SAGE_BADGE_INIT_TOKEN", hide_env_values = true)]
    pub init_token: Option<String>,
    #[arg(long, env = "SAGE_BADGE_INIT_TOKEN_FILE")]
    pub init_token_file: Option<PathBuf>,
    #[arg(
        long = "auth-callback",
        env = "SAGE_BADGE_AUTH_CALLBACKS",
        value_delimiter = ','
    )]
    pub auth_callbacks: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long)]
    pub handle: String,
    #[arg(long)]
    pub name: String,
    #[arg(long, env = "SAGE_BADGE_DB")]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct JoinArgs {
    /// One-time invite code.
    pub code: String,
    #[arg(long)]
    pub project_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    #[arg(long, env = "SAGE_BADGE_DB")]
    pub db: Option<PathBuf>,
    #[arg(long, env = "SAGE_BADGE_SESSION_FILE")]
    pub session_file: Option<PathBuf>,
    #[arg(long, env = "SAGE_BADGE_OWNER_LOGIN")]
    pub owner_login: Option<String>,
    #[arg(long, env = "SAGE_BADGE_INIT_TOKEN", hide_env_values = true)]
    pub init_token: Option<String>,
    #[arg(long, env = "SAGE_BADGE_INIT_TOKEN_FILE")]
    pub init_token_file: Option<PathBuf>,
    #[arg(long, env = "SAGE_BADGE_OWNER_PUBLIC_KEY", hide_env_values = true)]
    pub owner_public_key: Option<String>,
}

#[derive(Debug, Args)]
pub struct CutoverImportArgs {
    #[arg(long)]
    pub commons_db: PathBuf,
    #[arg(long)]
    pub commons_stopped: bool,
    #[arg(long, env = "SAGE_BADGE_DB")]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct OpArgs {
    /// Operation name from `badge ops`.
    pub name: String,
    #[arg(long, default_value = "{}")]
    pub json: String,
    #[arg(long)]
    pub command_id: Option<String>,
    #[arg(long, env = "SAGE_BADGE_SESSION_FILE")]
    pub session_file: Option<PathBuf>,
}

pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => serve(args).await,
        Command::Init(args) => init(&cli.url, cli.harness.as_deref(), args).await,
        Command::Join(args) => join_badge(&cli.url, cli.harness.as_deref(), args).await,
        Command::Mcp(args) => run_mcp(cli.harness.as_deref(), args).await,
        Command::CutoverImport(args) => crate::cutover_cli::run(&args),
        Command::Ops => {
            list_ops();
            Ok(())
        }
        Command::Op(args) => run_op(&cli.url, cli.harness.as_deref(), args).await,
        Command::External(args) => {
            let (args, ext_harness) = parse_external(args)?;
            let harness = ext_harness.as_deref().or(cli.harness.as_deref());
            run_op(&cli.url, harness, args).await
        }
    }
}

async fn serve(args: ServeArgs) -> Result<()> {
    let db_path = args.db.clone().unwrap_or_else(default_db_path);
    let store = Arc::new(BadgeStore::open(&db_path)?);
    let owner_login = required_owner_login(args.owner_login.clone())?;
    let gate = SetupGate::load(args.init_token.clone(), args.init_token_file.clone())?;
    let passkey_store = PasskeyStore::new();
    if let Some(credential) = owner_credential(args.owner_public_key.clone())? {
        passkey_store
            .register_owner_key(&credential)
            .map_err(|refusal| anyhow!(refusal.to_string()))?;
    }
    if !passkey_store.has_credentials() {
        let msg = format!(
            "no owner passkey registered for {}: fail closed",
            db_path.display()
        );
        tracing::warn!("{msg}");
    }
    let passkey: Arc<dyn PasskeyVerifier> = Arc::new(TailnetPasskeyVerifier::with_store(
        owner_login,
        true,
        passkey_store,
    ));
    let clock: ClockFn = Arc::new(|| chrono::Utc::now().timestamp_millis());
    let config = ServerConfig {
        bind_addr: args.bind,
        passkey,
        clock,
        setup_gate: Arc::new(gate),
        auth_callbacks: normalize_auth_callbacks(args.auth_callbacks),
    };
    let running = server::spawn_server(store, config).await?;
    println!("badge server listening on http://{}", running.addr);
    tokio::signal::ctrl_c().await?;
    running.shutdown().await;
    Ok(())
}

pub(crate) fn normalize_auth_callbacks(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

fn required_owner_login(raw: Option<String>) -> Result<String> {
    let login = raw.unwrap_or_default();
    let login = login.trim();
    if login.is_empty() {
        bail!("--owner-login or SAGE_BADGE_OWNER_LOGIN is required to serve the badge office");
    }
    Ok(login.to_string())
}

fn owner_credential(raw: Option<String>) -> Result<Option<PasskeyCredential>> {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    let credential =
        PasskeyCredential::from_json(raw.trim()).map_err(|refusal| anyhow!(refusal.to_string()))?;
    Ok(Some(credential))
}

async fn init(url: &str, harness: Option<&str>, args: InitArgs) -> Result<()> {
    let value = match args.db {
        Some(db) => {
            let store = BadgeStore::open(&db)?;
            let badge = store.init_owner(
                &args.handle,
                &args.name,
                chrono::Utc::now().timestamp_millis(),
                None,
            )?;
            json!({ "badge": badge })
        }
        None => {
            let token = std::env::var("SAGE_BADGE_INIT_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty());
            let client = BadgeClient::new(url.to_string(), cli_fingerprint(harness)?);
            let client = match token {
                Some(token) => client.with_init_token(Secret::new(token)),
                None => client,
            };
            client
                .op(
                    "badge-init",
                    json!({ "handle": args.handle, "name": args.name }),
                    None,
                )
                .await?
        }
    };
    print_value(&value)
}

async fn join_badge(url: &str, harness_arg: Option<&str>, args: JoinArgs) -> Result<()> {
    let raw_harness = harness_arg
        .ok_or_else(|| anyhow!("--harness (or SAGE_BADGE_HARNESS) is required for `badge join`"))?;
    let harness = Harness::parse(raw_harness)?;
    let project_dir = match args.project_dir {
        Some(dir) => dir,
        None => std::env::current_dir().context("resolve current directory")?,
    };
    let fingerprint =
        join::collect_fingerprint(harness, &|key| std::env::var(key).ok(), &project_dir);
    let client = BadgeClient::new(url.to_string(), fingerprint.clone());
    let value = client
        .op("join", json!({ "code": args.code }), None)
        .await?;

    let badge_value = value
        .get("badge")
        .cloned()
        .ok_or_else(|| anyhow!("join response is missing the badge"))?;
    let badge: Badge =
        serde_json::from_value(badge_value).context("join response contains an invalid badge")?;
    let session_value = value
        .get("session")
        .cloned()
        .ok_or_else(|| anyhow!("join response is missing the session"))?;
    let session: SessionRecord = serde_json::from_value(session_value)
        .context("join response contains an invalid session")?;
    let credential = value
        .get("credential")
        .and_then(Value::as_str)
        .filter(|credential| !credential.is_empty())
        .ok_or_else(|| anyhow!("join response is missing the session credential"))?;
    let credential = Secret::new(credential);

    let session_file = join::write_session_file(&join::badge_home(), session.id, &credential)?;
    let config = join::write_project_mcp_config(harness, &project_dir, &session_file, url)?;

    let doors = match value.get("doors") {
        Some(doors) => serde_json::from_value::<Vec<Door>>(doors.clone()).unwrap_or_default(),
        None => {
            let session_client = client.with_session(credential.clone());
            match session_client.check(Service::Commons).await {
                Ok(outcome) => outcome.doors,
                Err(_) => Vec::new(),
            }
        }
    };
    println!("{}", join::format_welcome(&badge, &doors));
    println!("session file: {}", session_file.display());
    println!("mcp config: {}", config.display());
    Ok(())
}

async fn run_mcp(harness: Option<&str>, args: McpArgs) -> Result<()> {
    let db_path = args.db.clone().unwrap_or_else(default_db_path);
    let store = Arc::new(BadgeStore::open(&db_path)?);
    let owner_login = args.owner_login.clone().unwrap_or_default();
    let passkey_store = PasskeyStore::new();
    if let Some(credential) = owner_credential(args.owner_public_key.clone())? {
        passkey_store
            .register_owner_key(&credential)
            .map_err(|refusal| anyhow!(refusal.to_string()))?;
    }
    let passkey: Arc<dyn PasskeyVerifier> = Arc::new(TailnetPasskeyVerifier::with_store(
        owner_login,
        true,
        passkey_store,
    ));
    let gate = SetupGate::load(args.init_token.clone(), args.init_token_file.clone())?;
    let session_secret = match args.session_file {
        Some(path) => Some(read_session_secret(&path)?),
        None => None,
    };
    let auth = CallerAuth {
        session_secret,
        launcher_secret: None,
        fingerprint: mcp_fingerprint(harness)?,
        peer: None,
        passkey_assertion: None,
        init_setup_token: None,
    };
    crate::mcp::run_stdio_mcp(store, passkey, Arc::new(gate), auth).await
}

fn list_ops() {
    for spec in ops::op_specs() {
        let access = match spec.access {
            OpAccess::Public => "public",
            OpAccess::Session => "session",
            OpAccess::Admin => "admin",
            OpAccess::Launcher => "launcher",
        };
        let kind = if spec.is_write { "write" } else { "read" };
        println!(
            "{:<22} {:<9} {:<5} {}",
            spec.name, access, kind, spec.summary
        );
    }
}

async fn run_op(url: &str, harness: Option<&str>, args: OpArgs) -> Result<()> {
    let payload: Value = serde_json::from_str(&args.json).context("parse --json payload")?;
    let mut client = BadgeClient::new(url.to_string(), cli_fingerprint(harness)?);
    if let Some(path) = args.session_file {
        client = client.with_session(read_session_secret(&path)?);
    }
    if let Ok(launcher) = std::env::var("SAGE_BADGE_LAUNCHER_SECRET") {
        if !launcher.trim().is_empty() {
            client = client.with_launcher(Secret::new(launcher));
        }
    }
    if let Ok(login) = std::env::var("TAILSCALE_USER_LOGIN") {
        if !login.trim().is_empty() {
            client = client.with_tailnet_login(login);
        }
    }
    let value = client
        .op(&args.name, payload, args.command_id.as_deref())
        .await?;
    print_value(&value)
}

fn parse_external(args: Vec<String>) -> Result<(OpArgs, Option<String>)> {
    let mut iter = args.into_iter();
    let name = iter
        .next()
        .ok_or_else(|| anyhow!("missing operation name after 'badge'"))?;
    let mut json_payload = "{}".to_string();
    let mut command_id = None;
    let mut session_file = None;
    let mut harness = None;
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--json=") {
            json_payload = value.to_string();
        } else if let Some(value) = arg.strip_prefix("--command-id=") {
            command_id = Some(value.to_string());
        } else if let Some(value) = arg.strip_prefix("--session-file=") {
            session_file = Some(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--harness=") {
            harness = Some(value.to_string());
        } else {
            match arg.as_str() {
                "--json" => {
                    json_payload = iter
                        .next()
                        .ok_or_else(|| anyhow!("--json requires a payload"))?;
                }
                "--command-id" => {
                    command_id = Some(
                        iter.next()
                            .ok_or_else(|| anyhow!("--command-id requires a value"))?,
                    );
                }
                "--session-file" => {
                    session_file = Some(PathBuf::from(
                        iter.next()
                            .ok_or_else(|| anyhow!("--session-file requires a path"))?,
                    ));
                }
                "--harness" => {
                    harness = Some(
                        iter.next()
                            .ok_or_else(|| anyhow!("--harness requires a value"))?,
                    );
                }
                other => bail!("unknown argument '{other}' for operation '{name}'"),
            }
        }
    }
    Ok((
        OpArgs {
            name,
            json: json_payload,
            command_id,
            session_file,
        },
        harness,
    ))
}

pub(crate) fn print_value(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn read_session_secret(path: &Path) -> Result<Secret> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read session file {}", path.display()))?;
    let credential = raw.trim();
    if credential.is_empty() {
        bail!("session file {} is empty", path.display());
    }
    Ok(Secret::new(credential))
}

pub(crate) fn default_db_path() -> PathBuf {
    if let Ok(path) = std::env::var("SAGE_BADGE_DB") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    join::badge_home().join("badge.db")
}

fn cli_fingerprint(harness: Option<&str>) -> Result<Fingerprint> {
    let resolved = resolve_harness(harness, &|key| std::env::var(key).ok())?;
    Ok(fingerprint_for(&resolved))
}

fn mcp_fingerprint(harness: Option<&str>) -> Result<Fingerprint> {
    let resolved = resolve_harness(harness, &|key| std::env::var(key).ok())?;
    Ok(fingerprint_for(&resolved))
}

fn fingerprint_for(harness: &Harness) -> Fingerprint {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    join::collect_fingerprint(*harness, &|key| std::env::var(key).ok(), &cwd)
}

pub(crate) fn resolve_harness(
    explicit: Option<&str>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Harness> {
    if let Some(raw) = explicit.filter(|value| !value.trim().is_empty()) {
        return Ok(Harness::parse(raw)?);
    }
    if let Some(raw) = lookup("SAGE_BADGE_HARNESS").filter(|value| !value.trim().is_empty()) {
        return Ok(Harness::parse(&raw)?);
    }
    Ok(detect_harness(lookup))
}

fn detect_harness(lookup: &dyn Fn(&str) -> Option<String>) -> Harness {
    let has = |keys: &[&str]| {
        keys.iter()
            .any(|key| lookup(key).is_some_and(|value| !value.trim().is_empty()))
    };
    if has(&["CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID"]) {
        Harness::ClaudeCode
    } else if has(&["CODEX_SESSION_ID", "CODEX_THREAD_ID"]) {
        Harness::Codex
    } else if has(&["GEMINI_SESSION_ID", "ANTIGRAVITY_CONVERSATION_ID"]) {
        Harness::Gemini
    } else {
        Harness::OpenCode
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
