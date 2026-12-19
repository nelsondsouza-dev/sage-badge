use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::error::BadgeError;
use crate::secret::Secret;
use crate::types::SessionId;

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), BadgeError> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

/// Writes the raw session credential to
/// `<badge_home>/sessions/<session_id>`, creating the `sessions` directory
/// (mode `0o700`) and file (mode `0o600`) on Unix. The file contains only
/// the raw credential bytes, with no trailing newline or framing.
pub fn write_session_file(
    badge_home: &Path,
    session_id: SessionId,
    credential: &Secret,
) -> Result<PathBuf, BadgeError> {
    let sessions_dir = badge_home.join("sessions");
    fs::create_dir_all(&sessions_dir)?;
    #[cfg(unix)]
    set_mode(&sessions_dir, 0o700)?;

    let path = sessions_dir.join(session_id.0.to_string());
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path)?;
    file.write_all(credential.expose().as_bytes())?;
    #[cfg(unix)]
    set_mode(&path, 0o600)?;
    Ok(path)
}
