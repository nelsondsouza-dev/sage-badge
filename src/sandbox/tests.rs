use super::*;
use std::error::Error;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

const CHILD_ENV: &str = "SAGE_BADGE_LANDLOCK_TEST_CHILD";
const WORKTREE_ENV: &str = "SAGE_LANDLOCK_TEST_WORKTREE";
const OWN_SESSION_ENV: &str = "SAGE_LANDLOCK_TEST_OWN_SESSION";
const OTHER_CRED_ENV: &str = "SAGE_LANDLOCK_TEST_OTHER_CRED";
const DENIED_DB_ENV: &str = "SAGE_LANDLOCK_TEST_DENIED_DB";
const HARNESS_ENV: &str = "SAGE_LANDLOCK_TEST_HARNESS_CONFIG";
const EXTRA_READ_ENV: &str = "SAGE_LANDLOCK_TEST_EXTRA_READ";
const PPID_ENV: &str = "SAGE_LANDLOCK_TEST_PPID";

type TestResult = Result<(), Box<dyn Error>>;

fn env_path(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let value = std::env::var(name).map_err(|_| -> Box<dyn Error> {
        format!("missing required environment variable {name}").into()
    })?;
    Ok(PathBuf::from(value))
}

fn assert_read_denied(path: &Path, what: &str) -> TestResult {
    match std::fs::read(path) {
        Ok(bytes) => Err(format!(
            "{what} {} was readable ({} bytes); Landlock must deny it",
            path.display(),
            bytes.len()
        )
        .into()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Ok(()),
        Err(err) => Err(format!(
            "{what} {} failed with {err:?} (kind {:?}, raw OS error {:?}); \
                 expected PermissionDenied (EACCES)",
            path.display(),
            err.kind(),
            err.raw_os_error()
        )
        .into()),
    }
}

fn run_landlock_child() -> TestResult {
    let worktree = env_path(WORKTREE_ENV)?;
    let own_session_file = env_path(OWN_SESSION_ENV)?;
    let other_cred = env_path(OTHER_CRED_ENV)?;
    let denied_db = env_path(DENIED_DB_ENV)?;
    let harness_config = env_path(HARNESS_ENV)?;
    let extra_read = env_path(EXTRA_READ_ENV)?;
    let ppid: u32 = std::env::var(PPID_ENV)
        .map_err(|_| -> Box<dyn Error> {
            format!("missing required environment variable {PPID_ENV}").into()
        })?
        .parse()
        .map_err(|err| -> Box<dyn Error> { format!("invalid {PPID_ENV}: {err}").into() })?;

    probe_landlock().map_err(|refusal| -> Box<dyn Error> {
        format!(
            "probe_landlock failed in confined child ({}): {} — fix: {}",
            refusal.code, refusal.cause, refusal.fix
        )
        .into()
    })?;

    let policy = SandboxPolicy {
        worktree: worktree.clone(),
        own_session_file: own_session_file.clone(),
        harness_config_paths: vec![harness_config.clone()],
        extra_read_paths: vec![extra_read.clone()],
    };
    let outcome = apply_landlock(&policy).map_err(|refusal| -> Box<dyn Error> {
        format!(
            "apply_landlock failed in confined child ({}): {} — fix: {}",
            refusal.code, refusal.cause, refusal.fix
        )
        .into()
    })?;
    assert!(
        outcome.enforced,
        "Landlock outcome must be enforced: {outcome:?}"
    );
    assert!(
        !outcome.abi.is_empty(),
        "Landlock outcome must report the effective ABI: {outcome:?}"
    );

    // (a) The agent's own session credential file is readable.
    let own = std::fs::read_to_string(&own_session_file)?;
    assert_eq!(own, "own-secret", "own session file content mismatch");

    // Harness config and extra read-only paths are readable.
    assert_eq!(
        std::fs::read_to_string(&harness_config)?,
        "harness-config",
        "harness config content mismatch"
    );
    assert_eq!(
        std::fs::read_to_string(&extra_read)?,
        "extra-read",
        "extra read-only file content mismatch"
    );

    // (b) Writing inside the worktree succeeds.
    let probe_file = worktree.join("probe.txt");
    std::fs::write(&probe_file, "ok")?;
    assert_eq!(std::fs::read_to_string(&probe_file)?, "ok");

    // The own session file is read-only: tampering must be denied.
    match std::fs::write(&own_session_file, "tampered") {
        Ok(()) => {
            return Err(format!(
                "own session file {} was writable; Landlock must grant it read-only",
                own_session_file.display()
            )
            .into());
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
        Err(err) => {
            return Err(format!(
                "writing own session file {} failed with {err:?}; expected PermissionDenied",
                own_session_file.display()
            )
            .into());
        }
    }

    // (c) A sibling session credential in the same directory is denied.
    assert_read_denied(&other_cred, "sibling session credential")?;

    // (d) The badge store database outside the policy is denied.
    assert_read_denied(&denied_db, "denied badge database")?;

    // (e) The parent process's environment — carrying the launcher's
    // credentials — is denied: only /proc/self is granted, never /proc.
    let parent_environ = PathBuf::from(format!("/proc/{ppid}/environ"));
    assert_read_denied(&parent_environ, "parent process environment")?;

    Ok(())
}

/// Real kernel confinement test.
///
/// The parent creates a temporary layout and re-invokes this very test
/// binary (`--exact` this test) as a child with
/// `SAGE_BADGE_LANDLOCK_TEST_CHILD=1`. The child applies
/// [`apply_landlock`] (irreversible, hence the separate process) and
/// proves allowed/denied filesystem access against the running kernel.
/// The parent then verifies the child's marker file in the worktree, so
/// a child that never ran cannot make this test pass.
#[test]
fn landlock_kernel_enforcement_test() -> TestResult {
    if std::env::var(CHILD_ENV).ok().as_deref() == Some("1") {
        return run_landlock_child();
    }

    // On this kernel Landlock is available and every assertion below
    // runs for real. On a kernel without Landlock the confinement claim
    // cannot be exercised, so skip loudly instead of failing; the
    // production code paths still fail closed via `probe_landlock`.
    if let Err(refusal) = probe_landlock() {
        eprintln!(
            "skipping kernel Landlock enforcement test: {}: {}",
            refusal.code, refusal.cause
        );
        return Ok(());
    }

    let base_temp = tempfile::tempdir()?;
    let base = base_temp.path();

    let worktree = base.join("worktree");
    std::fs::create_dir(&worktree)?;

    let sessions = base.join("badge").join("sessions");
    std::fs::create_dir_all(&sessions)?;
    let own_session_file = sessions.join("own_cred");
    std::fs::write(&own_session_file, "own-secret")?;
    let other_cred = sessions.join("other_cred");
    std::fs::write(&other_cred, "other-secret")?;

    let denied_root = base.join("denied_badge_root");
    std::fs::create_dir(&denied_root)?;
    let denied_db = denied_root.join("db");
    std::fs::write(&denied_db, "denied-db-secret")?;

    let harness_config = base.join("harness-config.toml");
    std::fs::write(&harness_config, "harness-config")?;

    let extra_read = base.join("extra_read.txt");
    std::fs::write(&extra_read, "extra-read")?;

    let exe = std::env::current_exe()?;
    let status = Command::new(&exe)
        .arg("--exact")
        .arg("sandbox::tests::landlock_kernel_enforcement_test")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(WORKTREE_ENV, &worktree)
        .env(OWN_SESSION_ENV, &own_session_file)
        .env(OTHER_CRED_ENV, &other_cred)
        .env(DENIED_DB_ENV, &denied_db)
        .env(HARNESS_ENV, &harness_config)
        .env(EXTRA_READ_ENV, &extra_read)
        .env(PPID_ENV, std::process::id().to_string())
        .status()?;
    assert!(
        status.success(),
        "confined Landlock child failed with status {status}"
    );

    // The child writes this marker only after `restrict_self()` plus all
    // allowed/denied access assertions inside the worktree.
    let marker = std::fs::read_to_string(worktree.join("probe.txt"))?;
    assert_eq!(marker, "ok", "confined child marker file mismatch");

    Ok(())
}
