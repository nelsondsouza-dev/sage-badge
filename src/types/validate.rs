//! Structural invariant and slug/handle validation.

use crate::error::Refusal;
use crate::types::ids::RESERVED_HANDLES;
use crate::types::records::{Audience, Badge, Bearer, Kind, Term};

fn invariant(code: &str, cause: String, fix: &str) -> Refusal {
    Refusal::new(code, cause, fix)
}

/// Enforces the structural invariants for this badge's [`Kind`].
///
/// These are pure field-shape rules (no storage or wall-clock checks):
/// the owner and chief are standing in-house badges with no project or
/// manager, time-boxed kinds carry an `Until` term while standing kinds
/// carry a `Standing` term, visitors are guest-audience, crew and
/// managers belong to a project, workers and reviewers report to a
/// manager, and every badge may hold at least one live agent session.
impl Badge {
    pub fn validate_invariants(&self) -> Result<(), Refusal> {
        self.validate_identity()?;
        self.validate_kind_shape()?;
        self.validate_cross_kind()
    }

    fn validate_identity(&self) -> Result<(), Refusal> {
        validate_handle_refusal(&self.handle, self.kind.is_privileged())?;
        if self.name.trim().is_empty() || self.name.chars().count() > 80 {
            return Err(invariant(
                "invalid_name",
                "badge name must be 1 to 80 characters".to_string(),
                "supply a non-empty name up to 80 characters",
            ));
        }
        if self.note.trim().is_empty() || self.note.chars().count() > 160 {
            return Err(invariant(
                "invalid_note",
                "badge note must be 1 to 160 characters".to_string(),
                "supply a non-empty note up to 160 characters",
            ));
        }
        if let Some(proj) = &self.project {
            validate_slug(proj)?;
        }
        if self.limits.max_sessions == 0 {
            return Err(invariant(
                "invalid_limits",
                "limits.max_sessions must be at least 1".to_string(),
                "set limits.max_sessions to 1 or more",
            ));
        }
        Ok(())
    }

    fn validate_kind_shape(&self) -> Result<(), Refusal> {
        match self.kind {
            Kind::Owner => self.validate_owner(),
            Kind::Chief => self.validate_chief(),
            Kind::Worker | Kind::Reviewer | Kind::Visitor => self.validate_time_boxed(),
            Kind::Manager | Kind::Member | Kind::Session => self.validate_standing(),
        }
    }

    fn validate_owner(&self) -> Result<(), Refusal> {
        if self.bearer != Bearer::Person {
            return Err(invariant(
                "owner_not_person",
                "an owner badge must have bearer person".to_string(),
                "issue the owner badge with bearer person",
            ));
        }
        if self.audience != Audience::InHouse {
            return Err(invariant(
                "owner_not_in_house",
                "an owner badge must have audience in_house".to_string(),
                "issue the owner badge with audience in_house",
            ));
        }
        if self.term != Term::Standing {
            return Err(invariant(
                "owner_not_standing",
                "an owner badge must have a standing term".to_string(),
                "issue the owner badge with a standing term",
            ));
        }
        if self.project.is_some() {
            return Err(invariant(
                "owner_has_project",
                "an owner badge must not belong to a project".to_string(),
                "issue the owner badge without a project",
            ));
        }
        if self.manager.is_some() {
            return Err(invariant(
                "owner_has_manager",
                "an owner badge must not have a manager".to_string(),
                "issue the owner badge without a manager",
            ));
        }
        Ok(())
    }

    fn validate_chief(&self) -> Result<(), Refusal> {
        if self.audience != Audience::InHouse {
            return Err(invariant(
                "chief_not_in_house",
                "a chief badge must have audience in_house".to_string(),
                "issue the chief badge with audience in_house",
            ));
        }
        if self.term != Term::Standing {
            return Err(invariant(
                "chief_not_standing",
                "a chief badge must have a standing term".to_string(),
                "issue the chief badge with a standing term",
            ));
        }
        if self.project.is_some() {
            return Err(invariant(
                "chief_has_project",
                "a chief badge must not belong to a project".to_string(),
                "issue the chief badge without a project",
            ));
        }
        if self.manager.is_some() {
            return Err(invariant(
                "chief_has_manager",
                "a chief badge must not have a manager".to_string(),
                "issue the chief badge without a manager",
            ));
        }
        Ok(())
    }

    fn validate_time_boxed(&self) -> Result<(), Refusal> {
        if !matches!(self.term, Term::Until { .. }) {
            return Err(invariant(
                "time_boxed_not_until",
                "worker, reviewer, and visitor badges must have an until term".to_string(),
                "issue time-boxed badges with term kind until",
            ));
        }
        Ok(())
    }

    fn validate_standing(&self) -> Result<(), Refusal> {
        if self.term != Term::Standing {
            return Err(invariant(
                "standing_not_standing",
                "manager, member, and session badges must have a standing term".to_string(),
                "issue standing badges with a standing term",
            ));
        }
        Ok(())
    }

    fn validate_cross_kind(&self) -> Result<(), Refusal> {
        if self.kind == Kind::Visitor && self.audience != Audience::Guest {
            return Err(invariant(
                "visitor_not_guest",
                "a visitor badge must have audience guest".to_string(),
                "issue the visitor badge with audience guest",
            ));
        }
        if matches!(self.kind, Kind::Manager | Kind::Worker | Kind::Reviewer)
            && self.project.is_none()
        {
            return Err(invariant(
                "missing_project",
                "manager, worker, and reviewer badges must belong to a project".to_string(),
                "set the badge project before issuing it",
            ));
        }
        if matches!(self.kind, Kind::Worker | Kind::Reviewer) && self.manager.is_none() {
            return Err(invariant(
                "missing_manager",
                "worker and reviewer badges must have a manager".to_string(),
                "set the badge manager before issuing it",
            ));
        }
        Ok(())
    }
}

pub fn validate_handle(handle: &str, allow_reserved: bool) -> Result<(), String> {
    if !(3..=16).contains(&handle.len()) || !handle.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err("handle must be 3 to 16 lowercase ASCII letters".to_string());
    }
    if !allow_reserved && RESERVED_HANDLES.contains(&handle) {
        return Err(format!("handle '{handle}' is reserved"));
    }
    Ok(())
}

/// Validates a project/channel-style slug: `^[a-z0-9][a-z0-9-]{1,48}$` plus
/// a prohibition on a trailing hyphen, so slugs are 2 to 49 lowercase ASCII
/// alphanumeric characters or hyphens, start with a letter or digit, and do
/// not end with a hyphen.
pub fn validate_slug(slug: &str) -> Result<(), Refusal> {
    let valid = (2..=49).contains(&slug.len())
        && slug
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.ends_with('-');
    if valid {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_slug",
            format!(
                "slug '{slug}' must be 2 to 49 lowercase ASCII letters, digits, or \
                 hyphens, start with a letter or digit, and not end with a hyphen"
            ),
            "use a slug matching ^[a-z0-9][a-z0-9-]{1,48}$ with no trailing hyphen",
        ))
    }
}

/// [`validate_handle`] with failures expressed as a [`Refusal`] instead of a
/// bare string, for callers that already speak in refusals.
pub fn validate_handle_refusal(handle: &str, allow_reserved: bool) -> Result<(), Refusal> {
    validate_handle(handle, allow_reserved).map_err(|cause| {
        let fix = if allow_reserved {
            "use a handle of 3 to 16 lowercase ASCII letters"
        } else {
            "use a handle of 3 to 16 lowercase ASCII letters that is not reserved"
        };
        Refusal::new("invalid_handle", cause, fix)
    })
}
