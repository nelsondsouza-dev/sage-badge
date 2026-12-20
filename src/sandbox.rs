//! Unprivileged Landlock confinement for launched agents.
//!
//! [`apply_landlock`] restricts the calling thread with a kernel Landlock
//! ruleset. The confinement is *irreversible* for that thread and is inherited
//! across `execve(2)`, so callers must apply it in the process/thread that is
//! about to run (or exec) the agent, after any setup that needs unrestricted
//! filesystem access and before opening files that must stay confined.
//! Landlock does not revoke already-open file descriptors, so a launcher must
//! close sensitive descriptors it does not intend to hand to the agent.
//!
//! Policy summary:
//!
//! * read/write/execute on [`SandboxPolicy::worktree`] and on each existing
//!   path in [`SandboxPolicy::harness_config_paths`];
//! * read-only on [`SandboxPolicy::own_session_file`] and on each existing
//!   path in [`SandboxPolicy::extra_read_paths`];
//! * read-only on the standard system runtime roots that exist
//!   (`/usr`, `/bin`, `/lib`, `/lib64`, `/etc`, `/dev`, `/proc/self`).
//!
//! Everything else is denied by default, in particular sibling session
//! credentials and the badge store under e.g. `~/.sage/badge/` (unless a
//! single credential *file* is listed as `own_session_file`), and any other
//! process's `/proc/<pid>` entries: `/proc` as a whole is deliberately not
//! granted, only `/proc/self` of the confined process itself. The system
//! temporary directory is deliberately not granted as a blanket read/write
//! root either: agents that need scratch space should use their worktree
//! (the caller can point `TMPDIR` there), and a blanket temporary-directory
//! grant would expose other users' and
//! other agents' temporary files. A caller that really needs a specific
//! temporary path can list it in `extra_read_paths` (read-only).
//!
//! Network access is left alone (the badge service itself is reached over
//! loopback), but the `Scope::Signal` scope is requested best-effort
//! (Landlock ABI ≥ 6): a confined process then cannot send signals to, or
//! ptrace, less-restricted processes outside the sandbox. On older kernels
//! that scope is silently dropped by the `landlock` crate's best-effort
//! downgrade while filesystem confinement still applies. Independently of
//! the scope flag, Landlock's domain hierarchy already prevents a confined
//! process from ptracing processes in a less-restricted ancestor domain.
//!
//! All failures are fail-closed: if Landlock is unavailable or the ruleset
//! reports [`RulesetStatus::NotEnforced`], a [`Refusal`] is returned and the
//! caller must not launch the agent unconfined.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use landlock::{
    path_beneath_rules, Access, AccessFs, BitFlags, CompatLevel, Compatible, LandlockStatus,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope, ABI,
};

use crate::error::Refusal;

/// Landlock ABI requested by [`apply_landlock`].
///
/// The `landlock` crate downgrades best-effort to whatever the running
/// kernel supports (down to ABI v1) and reports the effective ABI in the
/// [`SandboxOutcome`]; confinement fails closed only when nothing at all
/// can be enforced.
#[cfg(target_os = "linux")]
const REQUESTED_ABI: ABI = ABI::V5;

/// Standard system runtime roots granted read-only access when they exist.
///
/// Read access here is `AccessFs::from_read` (read + execute, no write), so
/// agents can run system binaries and read system configuration, but cannot
/// modify system files. `/proc/self` (only the confined process's own
/// procfs entries) replaces a blanket `/proc` grant, keeping
/// `/proc/<other_pid>/environ` and similar entries denied.
#[cfg(target_os = "linux")]
const SYSTEM_READ_ROOTS: &[&str] = &[
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/etc",
    "/dev",
    "/proc/self",
];

const UNAVAILABLE_FIX: &str = "run on a Linux kernel >= 5.13 built with \
    CONFIG_SECURITY_LANDLOCK=y and with Landlock enabled at boot (it must not \
    be disabled via `lsm=`); refusing to launch the agent without confinement";

#[cfg(target_os = "linux")]
const FAILED_FIX: &str = "ensure the worktree and the agent's own session \
    credential file exist before launching, and that the kernel supports \
    Landlock; refusing to launch the agent without confinement";

/// Filesystem-confinement policy for one launched agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Agent worktree: read/write/execute. Must be an existing directory.
    pub worktree: PathBuf,
    /// The agent's own session credential file: read-only, and nothing else
    /// in its containing directory. Must be an existing file.
    pub own_session_file: PathBuf,
    /// Harness configuration files/directories (e.g. a project-local MCP
    /// config): read/write/execute for each path that exists.
    pub harness_config_paths: Vec<PathBuf>,
    /// Additional read-only paths (files or directories) that exist.
    pub extra_read_paths: Vec<PathBuf>,
}

/// Outcome of a successful [`apply_landlock`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOutcome {
    /// Effective Landlock ABI enforced by the kernel, as a version number
    /// string (e.g. `"5"`), after best-effort downgrade from the requested
    /// ABI. This mirrors `landlock::ABI`'s `Display` output.
    pub abi: String,
    /// Always `true` on success: [`apply_landlock`] fails closed instead of
    /// returning an unenforced outcome.
    pub enforced: bool,
}

fn unavailable(cause: String) -> Refusal {
    Refusal::new("landlock_unavailable", cause, UNAVAILABLE_FIX)
}

#[cfg(target_os = "linux")]
fn failed(cause: String) -> Refusal {
    Refusal::new("landlock_failed", cause, FAILED_FIX)
}

/// Probe whether the running kernel supports Landlock, without restricting
/// the caller.
///
/// This creates (and immediately drops) a real kernel ruleset with a
/// hard-requirement compatibility level for the ABI v1 filesystem access
/// set, which every Landlock-capable kernel supports. Because a hard
/// requirement is used, an unsupported kernel surfaces as an error here
/// instead of the best-effort silent no-op used when actually applying a
/// policy. The caller is *not* restricted by this probe: no
/// `restrict_self` call is made.
///
/// Fails closed with a `landlock_unavailable` [`Refusal`] when Landlock is
/// not implemented or not enabled on the running kernel.
#[cfg(target_os = "linux")]
pub fn probe_landlock() -> Result<(), Refusal> {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .and_then(Ruleset::create)
        .map_err(|err| {
            unavailable(format!(
                "Landlock is unavailable on this kernel (probe ruleset creation failed): {err}"
            ))
        })?;
    Ok(())
}

/// Fail-closed Landlock probe on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn probe_landlock() -> Result<(), Refusal> {
    Err(unavailable(
        "Landlock is only supported on Linux".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn require_existing(path: &Path, what: &str, want_dir: bool) -> Result<(), Refusal> {
    let description = if want_dir { "directory" } else { "file" };
    match std::fs::metadata(path) {
        Ok(metadata) if (want_dir && metadata.is_dir()) || (!want_dir && metadata.is_file()) => {
            Ok(())
        }
        Ok(_) => Err(failed(format!(
            "{what} {} exists but is not a {description}",
            path.display()
        ))),
        Err(err) => Err(failed(format!(
            "{what} {} is not accessible: {err}",
            path.display()
        ))),
    }
}

#[cfg(target_os = "linux")]
fn add_path_rules<I, P>(
    created: RulesetCreated,
    paths: I,
    access: BitFlags<AccessFs>,
    what: &str,
) -> Result<RulesetCreated, Refusal>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    // `path_beneath_rules` silently skips paths that do not exist and trims
    // access rights for regular files (a file cannot be granted e.g.
    // `ReadDir`); mandatory paths are validated beforehand by the caller.
    created
        .add_rules(path_beneath_rules(paths, access))
        .map_err(|err| failed(format!("failed to add Landlock rule for {what}: {err}")))
}

/// Apply Landlock confinement for `policy` to the calling thread.
///
/// Requests `AccessFs::from_all(ABI::V5)` best-effort (downgraded by the
/// `landlock` crate to the running kernel's ABI, down to v1), grants the
/// policy paths described in the module documentation, and calls
/// `restrict_self()`. Returns the effective ABI once the kernel reports the
/// ruleset as at least partially enforced; fails closed with a
/// `landlock_unavailable` [`Refusal`] if the kernel reports
/// [`RulesetStatus::NotEnforced`].
#[cfg(target_os = "linux")]
pub fn apply_landlock(policy: &SandboxPolicy) -> Result<SandboxOutcome, Refusal> {
    // Probe first so an unsupported kernel fails with the documented
    // `landlock_unavailable` code rather than a downstream ruleset error.
    probe_landlock()?;

    require_existing(&policy.worktree, "worktree", true)?;
    require_existing(&policy.own_session_file, "own session file", false)?;

    let access_all = AccessFs::from_all(REQUESTED_ABI);
    let access_read = AccessFs::from_read(REQUESTED_ABI);
    let created = build_created_ruleset(policy, access_all, access_read)?;
    restrict_created_ruleset(created)
}

/// Fail-closed Landlock confinement stub on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn apply_landlock(_policy: &SandboxPolicy) -> Result<SandboxOutcome, Refusal> {
    Err(unavailable(
        "Landlock is only supported on Linux".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn build_created_ruleset(
    policy: &SandboxPolicy,
    access_all: BitFlags<AccessFs>,
    access_read: BitFlags<AccessFs>,
) -> Result<RulesetCreated, Refusal> {
    let ruleset = Ruleset::default()
        .handle_access(access_all)
        .map_err(|err| failed(format!("failed to handle filesystem access: {err}")))?;
    // Best-effort: silently dropped on kernels older than ABI v6, where a
    // less-restricted process still cannot be ptrace-signalled by virtue of
    // the Landlock domain hierarchy.
    let ruleset = ruleset
        .scope(Scope::Signal)
        .map_err(|err| failed(format!("failed to request signal scope: {err}")))?;
    let mut created = ruleset
        .create()
        .map_err(|err| failed(format!("failed to create Landlock ruleset: {err}")))?;

    created = add_path_rules(created, [&policy.worktree], access_all, "worktree")?;
    created = add_path_rules(
        created,
        &policy.harness_config_paths,
        access_all,
        "harness config paths",
    )?;
    created = add_path_rules(
        created,
        SYSTEM_READ_ROOTS,
        access_read,
        "system read-only roots",
    )?;
    created = add_path_rules(
        created,
        [&policy.own_session_file],
        access_read,
        "own session file",
    )?;
    created = add_path_rules(
        created,
        &policy.extra_read_paths,
        access_read,
        "extra read-only paths",
    )?;
    Ok(created)
}

#[cfg(target_os = "linux")]
fn restrict_created_ruleset(created: RulesetCreated) -> Result<SandboxOutcome, Refusal> {
    // `no_new_privs(true)` is already the ruleset default; stating it makes
    // the `PR_SET_NO_NEW_PRIVS` guarantee explicit at the call site.
    let status = created.no_new_privs(true).restrict_self().map_err(|err| {
        failed(format!(
            "failed to restrict this process with Landlock: {err}"
        ))
    })?;

    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(unavailable(format!(
            "kernel did not enforce the Landlock ruleset (ruleset status: {:?}, landlock status: {:?})",
            status.ruleset, status.landlock
        )));
    }

    let abi = match status.landlock {
        LandlockStatus::Available { effective_abi, .. } => effective_abi.to_string(),
        LandlockStatus::NotEnabled | LandlockStatus::NotImplemented => REQUESTED_ABI.to_string(),
    };

    Ok(SandboxOutcome {
        abi,
        enforced: true,
    })
}

#[cfg(test)]
#[path = "sandbox/tests.rs"]
mod tests;
