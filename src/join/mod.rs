//! Harness-local join adapters: client fingerprints, session files,
//! project MCP configuration, and the post-join welcome message.

mod fingerprint;
mod mcp_config;
mod session;
mod welcome;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::BadgeError;

pub use fingerprint::collect_fingerprint;
pub use mcp_config::write_project_mcp_config;
pub use session::write_session_file;
pub use welcome::format_welcome;

/// MCP server entries configured by every harness `join` adapter.
///
/// Each entry is launched by the binary of the same name and receives the
/// badge session file by path (`--session-file`) plus the badge service URL
/// (`SAGE_BADGE_URL`). The raw credential itself is never written into any
/// MCP configuration file.
const MCP_SERVER_NAMES: [&str; 4] = ["badge", "commons", "docket", "bob"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    ClaudeCode,
    Codex,
    OpenCode,
    Gemini,
}

impl Harness {
    pub fn parse(raw: &str) -> Result<Self, BadgeError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude-code" | "claude_code" | "claude" => Ok(Self::ClaudeCode),
            "codex" => Ok(Self::Codex),
            "opencode" => Ok(Self::OpenCode),
            "gemini" => Ok(Self::Gemini),
            other => Err(BadgeError::refused(
                "unknown_harness",
                format!("unsupported harness '{other}'"),
                "use claude-code, codex, opencode, or gemini",
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Gemini => "gemini",
        }
    }

    /// Environment variables that carry this harness's stable per-client
    /// session identifier, in preference order.
    fn session_env_vars(self) -> &'static [&'static str] {
        match self {
            Self::ClaudeCode => &["CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID"],
            Self::Codex => &["CODEX_SESSION_ID", "CODEX_THREAD_ID"],
            Self::OpenCode => &["OPENCODE_SESSION_ID"],
            Self::Gemini => &["GEMINI_SESSION_ID", "ANTIGRAVITY_CONVERSATION_ID"],
        }
    }
}

pub fn badge_home() -> PathBuf {
    if let Ok(val) = std::env::var("SAGE_BADGE_HOME") {
        if !val.trim().is_empty() {
            return PathBuf::from(val);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".sage")
        .join("badge")
}

#[cfg(test)]
mod tests;
