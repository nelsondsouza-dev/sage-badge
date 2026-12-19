//! String codecs and constructors for the persisted badge model.

use crate::error::BadgeError;
use crate::types::{AlertKind, Audience, BadgeId, BadgeLife, Bearer, Kind, Service, SessionId};

pub(crate) fn refused(code: &str, cause: impl Into<String>, fix: &str) -> BadgeError {
    BadgeError::refused(code, cause, fix)
}

pub(crate) fn kind_str(k: Kind) -> &'static str {
    match k {
        Kind::Owner => "owner",
        Kind::Chief => "chief",
        Kind::Manager => "manager",
        Kind::Member => "member",
        Kind::Session => "session",
        Kind::Worker => "worker",
        Kind::Reviewer => "reviewer",
        Kind::Visitor => "visitor",
    }
}

pub(crate) fn parse_kind(s: &str) -> Result<Kind, BadgeError> {
    Ok(match s {
        "owner" => Kind::Owner,
        "chief" => Kind::Chief,
        "manager" => Kind::Manager,
        "member" => Kind::Member,
        "session" => Kind::Session,
        "worker" => Kind::Worker,
        "reviewer" => Kind::Reviewer,
        "visitor" => Kind::Visitor,
        other => return Err(BadgeError::Internal(format!("unknown kind '{other}'"))),
    })
}

pub(crate) fn bearer_str(b: Bearer) -> &'static str {
    match b {
        Bearer::Person => "person",
        Bearer::Agent => "agent",
    }
}

pub(crate) fn parse_bearer(s: &str) -> Result<Bearer, BadgeError> {
    Ok(match s {
        "person" => Bearer::Person,
        "agent" => Bearer::Agent,
        other => return Err(BadgeError::Internal(format!("unknown bearer '{other}'"))),
    })
}

pub(crate) fn audience_str(a: Audience) -> &'static str {
    match a {
        Audience::InHouse => "in_house",
        Audience::Guest => "guest",
    }
}

pub(crate) fn parse_audience(s: &str) -> Result<Audience, BadgeError> {
    Ok(match s {
        "in_house" => Audience::InHouse,
        "guest" => Audience::Guest,
        other => return Err(BadgeError::Internal(format!("unknown audience '{other}'"))),
    })
}

pub(crate) fn parse_badge_life(s: &str) -> Result<BadgeLife, BadgeError> {
    Ok(match s {
        "none" => BadgeLife::None,
        "active" => BadgeLife::Active,
        "suspended" => BadgeLife::Suspended,
        "retired" => BadgeLife::Retired,
        other => {
            return Err(BadgeError::Internal(format!(
                "unknown badge life '{other}'"
            )))
        }
    })
}

pub(crate) fn service_str(s: Service) -> &'static str {
    match s {
        Service::Commons => "commons",
        Service::Docket => "docket",
        Service::Bob => "bob",
        Service::Alfred => "alfred",
    }
}

pub(crate) fn parse_service(s: &str) -> Result<Service, BadgeError> {
    Ok(match s {
        "commons" => Service::Commons,
        "docket" => Service::Docket,
        "bob" => Service::Bob,
        "alfred" => Service::Alfred,
        other => return Err(BadgeError::Internal(format!("unknown service '{other}'"))),
    })
}

pub(crate) fn alert_kind_str(k: AlertKind) -> &'static str {
    match k {
        AlertKind::SecondSession => "second_session",
        AlertKind::BindingMismatch => "binding_mismatch",
    }
}

pub(crate) fn parse_alert_kind(s: &str) -> Result<AlertKind, BadgeError> {
    Ok(match s {
        "second_session" => AlertKind::SecondSession,
        "binding_mismatch" => AlertKind::BindingMismatch,
        other => {
            return Err(BadgeError::Internal(format!(
                "unknown alert kind '{other}'"
            )))
        }
    })
}

pub(crate) fn parse_badge_id(s: &str) -> Result<BadgeId, BadgeError> {
    let u = uuid::Uuid::parse_str(s)
        .map_err(|e| BadgeError::Internal(format!("invalid badge id '{s}': {e}")))?;
    Ok(BadgeId(u))
}

pub(crate) fn parse_session_id(s: &str) -> Result<SessionId, BadgeError> {
    let u = uuid::Uuid::parse_str(s)
        .map_err(|e| BadgeError::Internal(format!("invalid session id '{s}': {e}")))?;
    Ok(SessionId(u))
}
