//! One-time setup token that gates HTTP owner initialization.
//!
//! The token comes from `SAGE_BADGE_INIT_TOKEN` (through the CLI argument) or a
//! `0600` token file owned by the operator. Only its SHA-256 digest is kept in
//! memory, a successful `badge-init` consumes it, and the token file is
//! removed on consumption. With no token configured, HTTP initialization fails
//! closed; local `badge init --db` never goes through this gate.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::BadgeError;

type TokenDigest = [u8; 32];

#[derive(Clone)]
pub struct SetupGate {
    state: Arc<Mutex<SetupState>>,
}

struct SetupState {
    token_hash: Option<TokenDigest>,
    token_path: Option<PathBuf>,
    consumed: bool,
}

impl std::fmt::Debug for SetupGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupGate(<redacted>)")
    }
}

impl Default for SetupGate {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(SetupState {
                token_hash: None,
                token_path: None,
                consumed: false,
            })),
        }
    }
}

impl SetupGate {
    /// Load the setup token from an explicit value or token file.
    ///
    /// When neither is supplied the default `$SAGE_BADGE_HOME/init.token` is
    /// used if it exists. A missing explicit file or an insecure mode is a
    /// startup error, never a silent fallback.
    pub fn load(token: Option<String>, token_file: Option<PathBuf>) -> Result<Self, BadgeError> {
        if let Some(token) = token.map(|value| value.trim().to_owned()) {
            if !token.is_empty() {
                return Ok(Self::from_token(&token));
            }
        }
        if let Some(path) = token_file {
            return Self::from_file(&path);
        }
        let default_path = crate::join::badge_home().join("init.token");
        if default_path.exists() {
            Self::from_file(&default_path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn from_token(token: &str) -> Self {
        let mut state = SetupState {
            token_hash: Some(digest(token.trim())),
            token_path: None,
            consumed: false,
        };
        if token.trim().is_empty() {
            state.token_hash = None;
        }
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, BadgeError> {
        require_private_mode(path)?;
        let raw = std::fs::read_to_string(path)?;
        let token = raw.trim();
        if token.is_empty() {
            return Err(BadgeError::refused(
                "empty_init_token",
                format!("setup token file {} is empty", path.display()),
                "write a non-empty setup token or set SAGE_BADGE_INIT_TOKEN",
            ));
        }
        Ok(Self {
            state: Arc::new(Mutex::new(SetupState {
                token_hash: Some(digest(token)),
                token_path: Some(path.to_path_buf()),
                consumed: false,
            })),
        })
    }

    /// Constant-time check of a presented setup token without consuming it.
    pub fn verify(&self, presented: Option<&str>) -> bool {
        let Some(presented) = presented.map(str::trim).filter(|value| !value.is_empty()) else {
            return false;
        };
        let presented = digest(presented);
        let Ok(state) = self.state.lock() else {
            return false;
        };
        if state.consumed {
            return false;
        }
        state
            .token_hash
            .as_ref()
            .is_some_and(|expected| expected.ct_eq(&presented).into())
    }

    /// Whether a setup token is configured and still unconsumed.
    pub fn is_configured(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| !state.consumed && state.token_hash.is_some())
    }

    /// Consume the one-time token and remove its backing file.
    pub fn consume(&self) {
        let path = match self.state.lock() {
            Ok(mut state) => {
                state.consumed = true;
                state.token_hash = None;
                state.token_path.take()
            }
            Err(_) => return,
        };
        if let Some(path) = path {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn digest(token: &str) -> TokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

#[cfg(unix)]
fn require_private_mode(path: &Path) -> Result<(), BadgeError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(BadgeError::refused(
            "insecure_init_token",
            format!("setup token file {} must be mode 0600", path.display()),
            "chmod 600 the setup token file before starting the badge server",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_private_mode(_path: &Path) -> Result<(), BadgeError> {
    Ok(())
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
