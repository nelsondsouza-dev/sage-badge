//! Enum-valued field parsing (kind, service, bearer, audience).

use serde_json::{Map, Value};

use super::fields::get;
use crate::types::{Audience, Bearer, Kind, Service};

pub(crate) fn parse_kind_str(raw: &str) -> Option<Kind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "owner" => Some(Kind::Owner),
        "chief" => Some(Kind::Chief),
        "manager" => Some(Kind::Manager),
        "member" => Some(Kind::Member),
        "session" => Some(Kind::Session),
        "worker" => Some(Kind::Worker),
        "reviewer" => Some(Kind::Reviewer),
        "visitor" => Some(Kind::Visitor),
        _ => None,
    }
}

pub(crate) fn kind_from_value(value: &Value) -> Option<Kind> {
    value.as_str().and_then(parse_kind_str)
}

pub(crate) fn kind_field(map: &Map<String, Value>, keys: &[&str]) -> Option<Kind> {
    get(map, keys).and_then(kind_from_value)
}

pub(crate) fn parse_service_str(raw: &str) -> Option<Service> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "commons" => Some(Service::Commons),
        "docket" => Some(Service::Docket),
        "bob" => Some(Service::Bob),
        "alfred" => Some(Service::Alfred),
        _ => None,
    }
}

pub(crate) fn service_from_value(value: &Value) -> Option<Service> {
    value.as_str().and_then(parse_service_str)
}

pub(crate) fn service_field(map: &Map<String, Value>, keys: &[&str]) -> Option<Service> {
    get(map, keys).and_then(service_from_value)
}

pub(crate) fn parse_bearer_str(raw: &str) -> Option<Bearer> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "person" => Some(Bearer::Person),
        "agent" => Some(Bearer::Agent),
        _ => None,
    }
}

pub(crate) fn parse_audience_str(raw: &str) -> Option<Audience> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "in_house" | "in-house" | "inhouse" => Some(Audience::InHouse),
        "guest" => Some(Audience::Guest),
        _ => None,
    }
}
