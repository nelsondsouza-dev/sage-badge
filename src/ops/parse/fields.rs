//! Scalar field accessors over a JSON object map.

use serde_json::{Map, Value};
use uuid::Uuid;

use super::{invalid_payload, missing_field};
use crate::error::BadgeError;
use crate::types::BadgeId;

pub(crate) fn get<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .find_map(|key| map.get(*key).filter(|value| !value.is_null()))
}

pub(crate) fn has_field(map: &Map<String, Value>, keys: &[&str]) -> bool {
    get(map, keys).is_some()
}

pub(crate) fn string_field(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    get(map, keys)
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

pub(crate) fn required_string(
    map: &Map<String, Value>,
    keys: &[&str],
) -> Result<String, BadgeError> {
    match get(map, keys) {
        None => Err(missing_field(keys[0])),
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(invalid_payload(
            keys[0],
            format!("field '{}' must be a non-empty string", keys[0]),
        )),
    }
}

pub(crate) fn i64_field(map: &Map<String, Value>, keys: &[&str]) -> Option<i64> {
    get(map, keys).and_then(value_to_i64)
}

pub(crate) fn value_to_i64(value: &Value) -> Option<i64> {
    if let Some(n) = value.as_i64() {
        return Some(n);
    }
    if let Some(n) = value.as_u64().and_then(|n| i64::try_from(n).ok()) {
        return Some(n);
    }
    value.as_str().and_then(|s| s.trim().parse::<i64>().ok())
}

pub(crate) fn bool_field(map: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    get(map, keys).and_then(Value::as_bool)
}

pub(crate) fn required_i64(map: &Map<String, Value>, keys: &[&str]) -> Result<i64, BadgeError> {
    match get(map, keys) {
        None => Err(missing_field(keys[0])),
        Some(value) => value_to_i64(value).ok_or_else(|| {
            invalid_payload(keys[0], format!("field '{}' must be an integer", keys[0]))
        }),
    }
}

pub(crate) fn u32_field(map: &Map<String, Value>, keys: &[&str]) -> Option<u32> {
    let n = i64_field(map, keys)?;
    if n < 0 {
        return None;
    }
    u32::try_from(n).ok()
}

pub fn parse_uuid(value: &Value) -> Option<Uuid> {
    value.as_str().and_then(|s| Uuid::parse_str(s).ok())
}

pub(crate) fn badge_id_from_value(value: &Value) -> Option<BadgeId> {
    match value {
        Value::String(_) => parse_uuid(value).map(BadgeId),
        Value::Object(map) => get(map, &["id", "badge_id", "badge"]).and_then(badge_id_from_value),
        _ => None,
    }
}

pub(crate) fn badge_id_field(map: &Map<String, Value>, keys: &[&str]) -> Option<Option<BadgeId>> {
    // Outer None: field absent. Inner None: present but malformed.
    get(map, keys).map(badge_id_from_value)
}

pub(crate) fn badge_ids_field(map: &Map<String, Value>, keys: &[&str]) -> Option<Vec<BadgeId>> {
    match get(map, keys)? {
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(badge_id_from_value(item)?);
            }
            Some(out)
        }
        Value::String(_) => badge_id_from_value(get(map, keys)?).map(|id| vec![id]),
        _ => None,
    }
}

pub(crate) const BADGE_ID_KEYS: &[&str] =
    &["badge_id", "target_badge_id", "badgeId", "id", "badge"];
