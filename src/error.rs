use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub code: String,
    pub cause: String,
    pub fix: String,
}

impl Refusal {
    pub fn new(code: impl Into<String>, cause: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            cause: cause.into(),
            fix: fix.into(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "refused ({}): {} — fix: {}",
            self.code, self.cause, self.fix
        )
    }
}

#[derive(Debug, Error)]
pub enum BadgeError {
    #[error("refused ({}): {} — fix: {}", .0.code, .0.cause, .0.fix)]
    Refused(Refusal),
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

impl BadgeError {
    pub fn refused(
        code: impl Into<String>,
        cause: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self::Refused(Refusal::new(code, cause, fix))
    }

    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Refused(r) => Some(r),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BadgeError, Refusal};

    #[test]
    fn refusal_new_keeps_all_parts() {
        let refusal = Refusal::new("invalid_slug", "slug is too short", "use 2+ characters");
        assert_eq!(refusal.code, "invalid_slug");
        assert_eq!(refusal.cause, "slug is too short");
        assert_eq!(refusal.fix, "use 2+ characters");
    }

    #[test]
    fn refusal_display_renders_actionable_message() {
        let refusal = Refusal::new("invalid_slug", "slug is too short", "use 2+ characters");
        let rendered = refusal.to_string();
        assert!(rendered.contains("invalid_slug"));
        assert!(rendered.contains("slug is too short"));
        assert!(rendered.contains("use 2+ characters"));
        assert!(rendered.contains("fix:"));
    }

    #[test]
    fn refusal_serde_roundtrips() {
        let refusal = Refusal::new(
            "invalid_handle",
            "handle is reserved",
            "pick another handle",
        );
        let encoded = serde_json::to_string(&refusal);
        assert!(encoded.is_ok(), "Refusal should serialize: {encoded:?}");
        let Ok(encoded) = encoded else { return };
        let decoded: Result<Refusal, _> = serde_json::from_str(&encoded);
        assert!(decoded.is_ok(), "Refusal should deserialize: {decoded:?}");
        if let Ok(decoded) = decoded {
            assert_eq!(decoded, refusal);
        }
    }

    #[test]
    fn badge_error_refused_displays_refusal_parts() {
        let error = BadgeError::refused(
            "second_session",
            "badge already has a live session",
            "end the old session first",
        );
        let rendered = error.to_string();
        assert!(rendered.contains("second_session"));
        assert!(rendered.contains("badge already has a live session"));
        assert!(rendered.contains("end the old session first"));
        assert!(rendered.contains("fix:"));
    }

    #[test]
    fn badge_error_refusal_accessor_only_for_refused() {
        let refused = BadgeError::refused("invalid_slug", "bad slug", "fix it");
        let refusal = refused.refusal();
        assert!(refusal.is_some());
        if let Some(refusal) = refusal {
            assert_eq!(refusal.code, "invalid_slug");
        }

        assert!(BadgeError::Internal("boom".to_string()).refusal().is_none());
    }

    #[test]
    fn badge_error_never_exposes_secret_in_display_or_debug() {
        use crate::secret::Secret;

        let secret = Secret::new("super-secret-token");
        let error = BadgeError::refused(
            "bad_token",
            format!("credential {secret} was rejected"),
            "rotate the credential",
        );
        let refusal = error.refusal();
        assert!(refusal.is_some());
        if let Some(refusal) = refusal {
            // A cause built from a Secret's Debug/Display rendering only
            // ever embeds "<redacted>".
            assert!(!format!("{refusal:?}").contains("super-secret-token"));
            assert!(!refusal.to_string().contains("super-secret-token"));
            assert!(refusal.to_string().contains("<redacted>"));
        }
        assert!(!error.to_string().contains("super-secret-token"));
        assert!(!format!("{error:?}").contains("super-secret-token"));
        assert!(error.to_string().contains("bad_token"));
    }

    #[test]
    fn badge_error_internal_displays_message() {
        let error = BadgeError::Internal("disk on fire".to_string());
        assert_eq!(error.to_string(), "internal error: disk on fire");
    }

    #[test]
    fn badge_error_io_and_json_conversions_display_causes() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let error: BadgeError = io.into();
        assert!(
            error.to_string().contains("permission denied") || error.to_string().contains("denied")
        );

        let json_error = serde_json::from_str::<serde_json::Value>("{not json");
        assert!(json_error.is_err());
        if let Err(json_error) = json_error {
            let error: BadgeError = json_error.into();
            assert!(error.to_string().starts_with("json error:"));
        }
    }
}
