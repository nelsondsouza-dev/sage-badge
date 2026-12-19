//! Object-valued field parsing (limits, term, scope, doors, fingerprint).

use serde_json::{Map, Value};

use super::enums::service_field;
use super::fields::{
    get, has_field, i64_field, required_i64, required_string, string_field, u32_field, value_to_i64,
};
use super::{invalid_payload, missing_field};
use crate::error::BadgeError;
use crate::types::{DoorSpec, Fingerprint, Kind, Limits, Scope, Term};

pub(crate) fn default_limits() -> Limits {
    Limits {
        crew_limit: 0,
        max_sessions: 1,
        max_web_sessions: 1,
    }
}

fn limits_from_value(value: &Value) -> Option<Limits> {
    let map = value.as_object()?;
    let defaults = default_limits();
    Some(Limits {
        crew_limit: u32_field(map, &["crew_limit", "crewLimit"]).unwrap_or(defaults.crew_limit),
        max_sessions: u32_field(map, &["max_sessions", "maxSessions"])
            .unwrap_or(defaults.max_sessions),
        max_web_sessions: u32_field(map, &["max_web_sessions", "maxWebSessions"])
            .unwrap_or(defaults.max_web_sessions),
    })
}

pub(crate) fn parse_limits(map: &Map<String, Value>) -> Option<Limits> {
    if let Some(value) = get(map, &["limits"]) {
        if let Some(limits) = limits_from_value(value) {
            return Some(limits);
        }
    }
    if has_field(map, &["crew_limit", "max_sessions", "max_web_sessions"]) {
        return limits_from_value(&Value::Object(map.clone()));
    }
    None
}

pub(crate) fn parse_term_value(value: &Value) -> Option<Term> {
    if let Ok(term) = serde_json::from_value::<Term>(value.clone()) {
        return Some(term);
    }
    match value {
        Value::String(s) if s.eq_ignore_ascii_case("standing") => Some(Term::Standing),
        Value::Number(_) => value_to_i64(value).map(|until| Term::Until { until }),
        Value::Object(map) => {
            let kind = string_field(map, &["kind", "type"]).unwrap_or_default();
            if kind.eq_ignore_ascii_case("standing") {
                Some(Term::Standing)
            } else {
                i64_field(map, &["until", "until_ms", "untilMs"]).map(|until| Term::Until { until })
            }
        }
        _ => None,
    }
}

pub(crate) fn default_term_for(kind: Kind, now_ms: i64) -> Term {
    if kind.is_time_boxed() {
        Term::Until {
            until: now_ms.saturating_add(30 * 24 * 60 * 60 * 1000),
        }
    } else {
        Term::Standing
    }
}

pub(crate) fn parse_term(
    map: &Map<String, Value>,
    now_ms: i64,
    kind: Kind,
) -> Result<Term, BadgeError> {
    if let Some(value) = get(map, &["term"]) {
        return parse_term_value(value).ok_or_else(|| {
            invalid_payload("term", "field 'term' must be 'standing' or an until object")
        });
    }
    if has_field(map, &["until_ms", "until", "term_until", "expires_at"]) {
        let until = required_i64(map, &["until_ms", "until", "term_until", "expires_at"])?;
        return Ok(Term::Until { until });
    }
    Ok(default_term_for(kind, now_ms))
}

pub(crate) fn parse_scope_value(value: &Value) -> Option<Scope> {
    if let Ok(scope) = serde_json::from_value::<Scope>(value.clone()) {
        return Some(scope);
    }
    match value {
        Value::String(s) => parse_scope_str(s),
        Value::Object(map) => parse_scope_object(map),
        _ => None,
    }
}

fn parse_scope_str(raw: &str) -> Option<Scope> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        Some(Scope::All)
    } else if let Some(slug) = trimmed
        .strip_prefix("channel:")
        .or_else(|| trimmed.strip_prefix("Channel:"))
    {
        Some(Scope::Channel(slug.to_string()))
    } else if let Some(slug) = trimmed
        .strip_prefix("project:")
        .or_else(|| trimmed.strip_prefix("Project:"))
    {
        Some(Scope::Project(slug.to_string()))
    } else if !trimmed.is_empty() {
        Some(Scope::Channel(trimmed.to_string()))
    } else {
        None
    }
}

fn parse_scope_object(map: &Map<String, Value>) -> Option<Scope> {
    let kind = string_field(map, &["kind", "type"]).unwrap_or_default();
    let slug = string_field(map, &["slug", "name", "value", "channel", "project"]);
    match kind.to_ascii_lowercase().as_str() {
        "all" => Some(Scope::All),
        "channel" => slug.map(Scope::Channel),
        "project" => slug.map(Scope::Project),
        _ => None,
    }
}

pub(crate) fn scope_field(map: &Map<String, Value>, keys: &[&str]) -> Option<Scope> {
    get(map, keys).and_then(parse_scope_value)
}

pub(crate) fn parse_door_spec_value(value: &Value) -> Result<DoorSpec, BadgeError> {
    let map = value
        .as_object()
        .ok_or_else(|| invalid_payload("door", "door must be an object"))?;
    parse_door_spec(map)
}

pub(crate) fn parse_door_spec(map: &Map<String, Value>) -> Result<DoorSpec, BadgeError> {
    let service = service_field(map, &["service"]).ok_or_else(|| {
        if has_field(map, &["service"]) {
            invalid_payload("service", "field 'service' must name a known service")
        } else {
            missing_field("service")
        }
    })?;
    let right = required_string(map, &["right"])?;
    let scope = match get(map, &["scope"]) {
        None => Scope::All,
        Some(value) => parse_scope_value(value).ok_or_else(|| {
            invalid_payload("scope", "field 'scope' must name a valid door scope")
        })?,
    };
    Ok(DoorSpec {
        service,
        scope,
        right,
        max_live: u32_field(map, &["max_live", "maxLive"]),
    })
}

pub(crate) fn parse_fingerprint_value(value: &Value, fallback: &Fingerprint) -> Fingerprint {
    if let Ok(fp) = serde_json::from_value::<Fingerprint>(value.clone()) {
        return fp;
    }
    let Some(map) = value.as_object() else {
        return fallback.clone();
    };
    Fingerprint {
        harness: string_field(map, &["harness"]).unwrap_or_else(|| fallback.harness.clone()),
        harness_session: string_field(map, &["harness_session", "harnessSession", "session_id"])
            .or_else(|| fallback.harness_session.clone()),
        host: string_field(map, &["host"]).unwrap_or_else(|| fallback.host.clone()),
        cwd: string_field(map, &["cwd"]).unwrap_or_else(|| fallback.cwd.clone()),
        pid: u32_field(map, &["pid"]).unwrap_or(fallback.pid),
        process_start: string_field(map, &["process_start", "processStart"])
            .unwrap_or_else(|| fallback.process_start.clone()),
    }
}

pub(crate) fn fingerprint_field(
    map: &Map<String, Value>,
    keys: &[&str],
    fallback: &Fingerprint,
) -> Fingerprint {
    get(map, keys).map_or_else(
        || fallback.clone(),
        |v| parse_fingerprint_value(v, fallback),
    )
}
