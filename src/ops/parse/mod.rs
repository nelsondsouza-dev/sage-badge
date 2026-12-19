//! Liberal JSON payload parsing for [`super`] operations.
//!
//! Transport layers (CLI, HTTP, MCP) all funnel into `dispatch` with a
//! `serde_json::Value`. The helpers here accept the canonical snake-case
//! field names from ADR-0054 as well as a small set of obvious aliases, and
//! never panic: every failure is expressed as an `invalid_payload` refusal
//! (or `None` for optional-field probes used before authentication).

pub(crate) mod enums;
pub(crate) mod fields;
pub(crate) mod objects;
pub(crate) mod requests;

pub(crate) use enums::{kind_field, service_field};
pub(crate) use fields::{
    badge_id_field, badge_ids_field, bool_field, get, has_field, i64_field, required_i64,
    required_string, string_field,
};
pub(crate) use objects::{
    fingerprint_field, parse_door_spec, parse_door_spec_value, parse_limits, parse_term_value,
    scope_field,
};
pub(crate) use requests::{
    parse_allowed_kinds, parse_crew_req, parse_invite_offer, parse_issue_badge_req,
    parse_pool_entry,
};

use serde_json::{Map, Value};

use crate::error::BadgeError;

pub(crate) fn refused(
    code: impl Into<String>,
    cause: impl Into<String>,
    fix: impl Into<String>,
) -> BadgeError {
    BadgeError::refused(code, cause, fix)
}

pub(crate) fn invalid_payload(field: &str, cause: impl Into<String>) -> BadgeError {
    refused(
        "invalid_payload",
        cause.into(),
        format!("supply a valid '{field}' field for this operation"),
    )
}

pub(crate) fn missing_field(field: &str) -> BadgeError {
    refused(
        "invalid_payload",
        format!("missing required field '{field}'"),
        format!("supply '{field}' in the operation payload"),
    )
}

pub(crate) fn not_found(what: &str) -> BadgeError {
    refused(
        format!("{what}_not_found"),
        format!("{what} was not found"),
        format!("supply an existing {what} identifier"),
    )
}

/// Keys that may hold a top-level alternative object wrapping the real
/// payload, e.g. `{"badge": {...issue fields...}}`.
const WRAPPER_KEYS: &[&str] = &[
    "req", "request", "input", "payload", "badge", "issue", "data",
];

/// Returns the map to read fields from: the wrapper object when one is
/// present, otherwise the top-level object itself.
/// Owned variant: wrapper fields win, top-level fields fill any gaps the
/// wrapper omitted.
pub(crate) fn effective_map_owned(map: &Map<String, Value>) -> Map<String, Value> {
    let mut out = map.clone();
    for key in WRAPPER_KEYS {
        if let Some(Value::Object(inner)) = map.get(*key) {
            for (inner_key, value) in inner {
                out.insert(inner_key.clone(), value.clone());
            }
            break;
        }
    }
    out
}
