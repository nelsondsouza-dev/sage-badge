//! Whole-request parsing (`IssueBadgeReq`, `CrewReq`, invite offers).

use serde_json::{Map, Value};

use super::enums::{kind_field, kind_from_value, parse_audience_str, parse_bearer_str};
use super::fields::{
    badge_id_field, get, has_field, i64_field, required_i64, required_string, string_field,
    BADGE_ID_KEYS,
};
use super::objects::{
    default_limits, fingerprint_field, parse_door_spec_value, parse_limits, parse_term,
};
use super::{effective_map_owned, invalid_payload, missing_field};
use crate::error::BadgeError;
use crate::pool::PoolEntry;
use crate::store::{CrewReq, IssueBadgeReq};
use crate::types::{
    Audience, Bearer, DoorSpec, Fingerprint, InviteOffer, Kind, MAX_SESSION_TTL_MS,
};

fn required_kind(map: &Map<String, Value>) -> Result<Kind, BadgeError> {
    kind_field(map, &["kind"]).ok_or_else(|| {
        if has_field(map, &["kind"]) {
            invalid_payload("kind", "field 'kind' must name a known badge kind")
        } else {
            missing_field("kind")
        }
    })
}

fn issue_bearer(map: &Map<String, Value>, kind: Kind) -> Bearer {
    string_field(map, &["bearer"])
        .and_then(|s| parse_bearer_str(&s))
        .unwrap_or(match kind {
            Kind::Owner | Kind::Member => Bearer::Person,
            _ => Bearer::Agent,
        })
}

fn issue_audience(map: &Map<String, Value>, kind: Kind) -> Audience {
    string_field(map, &["audience"])
        .and_then(|s| parse_audience_str(&s))
        .unwrap_or(if kind == Kind::Visitor {
            Audience::Guest
        } else {
            Audience::InHouse
        })
}

fn issue_harness(map: &Map<String, Value>, fallback_fp: &Fingerprint) -> String {
    string_field(map, &["harness"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if fallback_fp.harness.is_empty() {
                "unknown".to_string()
            } else {
                fallback_fp.harness.clone()
            }
        })
}

pub(crate) fn parse_doors_field(map: &Map<String, Value>) -> Result<Vec<DoorSpec>, BadgeError> {
    match get(map, &["doors"]) {
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                out.push(parse_door_spec_value(item)?);
            }
            Ok(out)
        }
        Some(_) => Err(invalid_payload(
            "doors",
            "field 'doors' must be an array of door specs",
        )),
        None => Ok(Vec::new()),
    }
}

fn validate_manager_field(map: &Map<String, Value>) -> Result<(), BadgeError> {
    if has_field(map, &["manager", "manager_id"])
        && badge_id_field(map, &["manager", "manager_id"])
            .flatten()
            .is_none()
    {
        return Err(invalid_payload(
            "manager",
            "field 'manager' must be a badge id",
        ));
    }
    Ok(())
}

pub(crate) fn parse_issue_badge_req(
    top: &Map<String, Value>,
    fallback_fp: &Fingerprint,
    now_ms: i64,
) -> Result<IssueBadgeReq, BadgeError> {
    let merged = effective_map_owned(top);
    let map = &merged;
    let kind = required_kind(map)?;
    validate_manager_field(map)?;
    Ok(IssueBadgeReq {
        handle: string_field(map, &["handle"]),
        name: string_field(map, &["name"]),
        note: string_field(map, &["note"]),
        kind,
        bearer: issue_bearer(map, kind),
        audience: issue_audience(map, kind),
        project: string_field(map, &["project"]),
        manager: badge_id_field(map, &["manager", "manager_id"]).flatten(),
        harness: issue_harness(map, fallback_fp),
        model: string_field(map, &["model"]),
        term: parse_term(map, now_ms, kind)?,
        limits: parse_limits(map).unwrap_or_else(default_limits),
        doors: parse_doors_field(map)?,
    })
}

pub(crate) fn parse_crew_req(
    map: &Map<String, Value>,
    fallback_fp: &Fingerprint,
    _now_ms: i64,
) -> Result<CrewReq, BadgeError> {
    let kind = required_kind(map)?;
    let until_ms = required_i64(map, &["until_ms", "until", "untilMs", "term_until"])?;
    let renew_length_ms = required_i64(
        map,
        &["renew_length_ms", "renewLengthMs", "renew_ms", "ttl_ms"],
    )?;
    let fingerprint = fingerprint_field(
        map,
        &["target_fingerprint", "fingerprint", "crew_fingerprint"],
        fallback_fp,
    );
    let harness = string_field(map, &["harness"]).unwrap_or_else(|| fingerprint.harness.clone());
    Ok(CrewReq {
        kind,
        handle: string_field(map, &["handle"]),
        name: string_field(map, &["name"]),
        note: string_field(map, &["note"]),
        until_ms,
        renew_length_ms,
        fingerprint,
        harness,
        model: string_field(map, &["model"]),
    })
}

pub(crate) fn parse_invite_offer(
    map: &Map<String, Value>,
    now_ms: i64,
) -> Result<InviteOffer, BadgeError> {
    if let Some(offer) = get(map, &["offer"]) {
        return serde_json::from_value::<InviteOffer>(offer.clone())
            .map_err(|e| invalid_payload("offer", format!("invalid invite offer: {e}")));
    }
    let offer_type = string_field(map, &["offer_type", "offerType", "type"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    let has_kind = has_field(map, &["kind"]);
    let has_badge = has_field(map, BADGE_ID_KEYS);
    let new_session =
        offer_type == "new_session" || (offer_type != "new_badge" && !has_kind && has_badge);
    if new_session {
        return new_session_offer(map);
    }
    new_badge_offer(map, now_ms)
}

fn new_session_offer(map: &Map<String, Value>) -> Result<InviteOffer, BadgeError> {
    let badge = badge_id_field(map, BADGE_ID_KEYS)
        .flatten()
        .ok_or_else(|| missing_field("badge_id"))?;
    let renew_length_ms = i64_field(map, &["renew_length_ms", "renewLengthMs", "renew_ms"])
        .unwrap_or(MAX_SESSION_TTL_MS);
    Ok(InviteOffer::NewSession {
        badge,
        renew_length_ms,
    })
}

fn new_badge_offer(map: &Map<String, Value>, now_ms: i64) -> Result<InviteOffer, BadgeError> {
    let kind = kind_field(map, &["kind"]).ok_or_else(|| missing_field("kind"))?;
    Ok(InviteOffer::NewBadge {
        kind,
        audience: issue_audience(map, kind),
        project: string_field(map, &["project"]),
        manager: badge_id_field(map, &["manager", "manager_id"]).flatten(),
        handle: string_field(map, &["handle"]),
        name: string_field(map, &["name"]),
        note: string_field(map, &["note"]),
        doors: parse_doors_field(map)?,
        limits: parse_limits(map).unwrap_or_else(default_limits),
        term: parse_term(map, now_ms, kind)?,
    })
}

pub(crate) fn parse_pool_entry(map: &Map<String, Value>) -> Result<PoolEntry, BadgeError> {
    let inner = if let Some(entry) = get(map, &["entry", "pool_entry"]).and_then(Value::as_object) {
        entry
    } else {
        map
    };
    Ok(PoolEntry {
        handle: required_string(inner, &["handle"])?,
        name: required_string(inner, &["name"])?,
        note: string_field(inner, &["note"]).unwrap_or_default(),
    })
}

pub(crate) fn parse_allowed_kinds(map: &Map<String, Value>) -> Result<Vec<Kind>, BadgeError> {
    match get(map, &["allowed_kinds", "allowedKinds", "kinds"]) {
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let kind = kind_from_value(item).ok_or_else(|| {
                    invalid_payload(
                        "allowed_kinds",
                        "allowed_kinds entries must name badge kinds",
                    )
                })?;
                out.push(kind);
            }
            Ok(out)
        }
        Some(_) => Err(invalid_payload(
            "allowed_kinds",
            "field 'allowed_kinds' must be an array of badge kinds",
        )),
        None => Ok(vec![
            Kind::Chief,
            Kind::Manager,
            Kind::Member,
            Kind::Session,
            Kind::Worker,
            Kind::Reviewer,
            Kind::Visitor,
        ]),
    }
}
