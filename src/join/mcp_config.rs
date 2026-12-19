use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::error::BadgeError;

use super::{Harness, MCP_SERVER_NAMES};

/// Writes the project-local MCP configuration for `harness` inside
/// `project_dir`.
///
/// This never touches user-level configuration (`~/.claude.json`, `~/.codex/`,
/// `~/.config/opencode/`, `~/.gemini/`): every path is built by joining a
/// fixed relative path onto `project_dir`. Entries pass the session file by
/// path (`--session-file`) and the badge URL via `SAGE_BADGE_URL`; raw
/// credential secrets are never embedded.
pub fn write_project_mcp_config(
    harness: Harness,
    project_dir: &Path,
    session_file: &Path,
    badge_url: &str,
) -> Result<PathBuf, BadgeError> {
    let session_file_str = session_file.display().to_string();
    match harness {
        Harness::ClaudeCode => {
            let path = project_dir.join(".mcp.json");
            write_json_mcp_config(
                &path,
                "mcpServers",
                standard_entries(&session_file_str, badge_url),
            )
        }
        Harness::Codex => {
            let path = project_dir.join(".codex").join("config.toml");
            write_codex_mcp_config(&path, &session_file_str, badge_url)
        }
        Harness::OpenCode => {
            let path = project_dir.join("opencode.json");
            write_json_mcp_config(&path, "mcp", opencode_entries(&session_file_str, badge_url))
        }
        Harness::Gemini => {
            let path = project_dir.join(".gemini").join("settings.json");
            write_json_mcp_config(
                &path,
                "mcpServers",
                standard_entries(&session_file_str, badge_url),
            )
        }
    }
}

/// Standard `mcpServers` entry used by claude-code and gemini.
fn standard_entry(name: &str, session_file: &str, badge_url: &str) -> Value {
    json!({
        "command": name,
        "args": ["--session-file", session_file],
        "env": {"SAGE_BADGE_URL": badge_url},
    })
}

/// OpenCode `mcp` entry: a local command given as a single array.
fn opencode_entry(name: &str, session_file: &str, badge_url: &str) -> Value {
    json!({
        "type": "local",
        "command": [name, "--session-file", session_file],
        "environment": {"SAGE_BADGE_URL": badge_url},
    })
}

fn standard_entries(session_file: &str, badge_url: &str) -> Map<String, Value> {
    let mut entries = Map::new();
    for name in MCP_SERVER_NAMES {
        entries.insert(
            name.to_string(),
            standard_entry(name, session_file, badge_url),
        );
    }
    entries
}

fn opencode_entries(session_file: &str, badge_url: &str) -> Map<String, Value> {
    let mut entries = Map::new();
    for name in MCP_SERVER_NAMES {
        entries.insert(
            name.to_string(),
            opencode_entry(name, session_file, badge_url),
        );
    }
    entries
}

fn load_json_object(path: &Path) -> Result<Map<String, Value>, BadgeError> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let value: Value = serde_json::from_str(&text)?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(BadgeError::refused(
            "invalid_mcp_config",
            format!(
                "existing MCP config at {} must be a JSON object",
                path.display()
            ),
            "fix or remove the existing project MCP config file",
        )),
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), BadgeError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Merges `entries` into the `section` object of the JSON config at `path`,
/// preserving unrelated top-level keys and unrelated servers.
fn write_json_mcp_config(
    path: &Path,
    section: &str,
    entries: Map<String, Value>,
) -> Result<PathBuf, BadgeError> {
    let mut root = load_json_object(path)?;
    let section_value = root
        .entry(section.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(section_map) = section_value else {
        return Err(BadgeError::refused(
            "invalid_mcp_config",
            format!("'{section}' in {} must be a JSON object", path.display()),
            "fix or remove the existing project MCP config file",
        ));
    };
    for (name, entry) in entries {
        section_map.insert(name, entry);
    }

    ensure_parent_dir(path)?;
    let mut text = serde_json::to_string_pretty(&Value::Object(root))?;
    text.push('\n');
    fs::write(path, text)?;
    Ok(path.to_path_buf())
}

/// Renders a TOML basic string (double-quoted, escaped) for `value`.
fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04X}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn codex_mcp_sections(session_file: &str, badge_url: &str) -> String {
    let mut out = String::new();
    for name in MCP_SERVER_NAMES {
        out.push_str(&format!("[mcp_servers.{name}]\n"));
        out.push_str(&format!("command = {}\n", toml_string(name)));
        out.push_str(&format!(
            "args = [\"--session-file\", {}]\n",
            toml_string(session_file)
        ));
        out.push_str(&format!("\n[mcp_servers.{name}.env]\n"));
        out.push_str(&format!("SAGE_BADGE_URL = {}\n", toml_string(badge_url)));
        out.push('\n');
    }
    out
}

fn is_badge_codex_table(inner: &str) -> bool {
    MCP_SERVER_NAMES.iter().any(|name| {
        let table = format!("mcp_servers.{name}");
        inner == table
            || inner
                .strip_prefix(&table)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// Removes `[mcp_servers.<badge|commons|docket|bob>]` tables (and their
/// sub-tables) from existing TOML text, preserving everything else verbatim.
fn strip_badge_codex_sections(text: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = trimmed.trim_start_matches('[').trim_end_matches(']').trim();
            skipping = is_badge_codex_table(inner);
            if skipping {
                continue;
            }
        }
        if !skipping {
            kept.push(line);
        }
    }
    kept.join("\n")
}

fn write_codex_mcp_config(
    path: &Path,
    session_file: &str,
    badge_url: &str,
) -> Result<PathBuf, BadgeError> {
    let existing = if path.exists() {
        fs::read_to_string(path)?
    } else {
        String::new()
    };
    let preserved = strip_badge_codex_sections(&existing);
    let generated = codex_mcp_sections(session_file, badge_url);

    let mut combined = String::new();
    let preserved_trimmed = preserved.trim_end();
    if !preserved_trimmed.is_empty() {
        combined.push_str(preserved_trimmed);
        combined.push_str("\n\n");
    }
    combined.push_str(generated.trim_end());
    combined.push('\n');

    ensure_parent_dir(path)?;
    fs::write(path, combined)?;
    Ok(path.to_path_buf())
}
