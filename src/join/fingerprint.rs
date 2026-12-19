use std::fs;
use std::path::Path;

use crate::types::Fingerprint;

use super::Harness;

/// Returns the first non-empty value among `keys` according to `env_lookup`.
fn env_first(env_lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| env_lookup(key))
        .find(|value| !value.trim().is_empty())
}

fn host_from_env(env_lookup: &dyn Fn(&str) -> Option<String>) -> String {
    match env_first(env_lookup, &["HOSTNAME", "HOST"]) {
        Some(host) => host,
        None => "localhost".to_string(),
    }
}

/// Process start for the fingerprint: `SAGE_PROCESS_START` when the caller
/// supplies it, otherwise field 22 (start time) of `/proc/self/stat`,
/// otherwise `"unknown"` when neither is available.
fn process_start_from_env(env_lookup: &dyn Fn(&str) -> Option<String>) -> String {
    if let Some(value) = env_first(env_lookup, &["SAGE_PROCESS_START"]) {
        return value;
    }
    match proc_self_start() {
        Some(start) => start,
        None => "unknown".to_string(),
    }
}

fn proc_self_start() -> Option<String> {
    let text = fs::read_to_string("/proc/self/stat").ok()?;
    // The comm field (field 2) is parenthesised and may itself contain
    // spaces or parentheses, so everything after the final ')' is field 3
    // onwards. Field 22 (starttime) is therefore at index 22 - 3 = 19.
    let close = text.rfind(')')?;
    let rest = text.get(close + 1..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    fields
        .get(19)
        .filter(|field| !field.is_empty())
        .map(|field| (*field).to_string())
}

/// Collects a client fingerprint for `harness`.
///
/// The stable per-client session ID is read from the harness-specific
/// environment variables (see [`Harness::session_env_vars`]); when none is
/// set, [`Fingerprint::derive_binding`] falls back to host, pid, and process
/// start, which still distinguishes distinct client processes.
pub fn collect_fingerprint(
    harness: Harness,
    env_lookup: &dyn Fn(&str) -> Option<String>,
    cwd: &Path,
) -> Fingerprint {
    Fingerprint {
        harness: harness.as_str().to_string(),
        harness_session: env_first(env_lookup, harness.session_env_vars()),
        host: host_from_env(env_lookup),
        cwd: cwd.display().to_string(),
        pid: std::process::id(),
        process_start: process_start_from_env(env_lookup),
    }
}
