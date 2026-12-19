//! Door catalogue, ceiling/audience validation, and effective door derivation.
//!
//! The catalogue is the checked-in `contracts/doors.v1.json` contract. A
//! door is only legal when the requested right exists in the catalogue, the
//! badge kind is within that right's ceiling, the audience wall holds, and any
//! right parameters are supplied correctly.

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;

use crate::error::{BadgeError, Refusal};
use crate::types::{Audience, Badge, Door, DoorSpec, Kind, Scope, Service};

/// The checked-in door catalogue, embedded so the service can never start
/// with a missing or mismatched contract file.
const DOORS_V1_JSON: &str = include_str!("../contracts/doors.v1.json");

/// The only schema version understood by this module.
const DOORS_SCHEMA_VERSION: u32 = 1;

/// Canonical service order, used when producing default door lists so callers
/// see deterministic output regardless of map iteration order.
const SERVICES: [Service; 4] = [
    Service::Commons,
    Service::Docket,
    Service::Bob,
    Service::Alfred,
];

/// A parsed `doors.v1.json` contract.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DoorCatalogue {
    pub schema_version: u32,
    pub services: HashMap<Service, ServiceCatalogue>,
}

/// All rights offered by a single service.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServiceCatalogue {
    pub rights: BTreeMap<String, RightCatalogue>,
}

/// The ceiling, defaults, and parameter requirements of one right.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RightCatalogue {
    pub ceilings: Vec<Kind>,
    pub defaults: Vec<Kind>,
    pub params: Option<String>,
}

impl DoorCatalogue {
    /// Load and validate the embedded `doors.v1.json` contract.
    pub fn load_default() -> Result<Self, BadgeError> {
        let catalogue: Self = serde_json::from_str(DOORS_V1_JSON)?;
        catalogue.validate_contract()?;
        Ok(catalogue)
    }

    /// Look up one right in the catalogue.
    pub fn right(&self, service: Service, right: &str) -> Option<&RightCatalogue> {
        self.services
            .get(&service)
            .and_then(|catalogue| catalogue.rights.get(right))
    }

    /// Validate a requested door grant against the catalogue.
    ///
    /// Checks, in order:
    /// 1. The right exists for the service (`rights`).
    /// 2. The badge kind is within the right's ceiling (`ceilings`).
    /// 3. The audience wall holds (`GuestNeverInHouse`).
    /// 4. `Scope::All` is reserved for owners and chiefs.
    /// 5. Right parameters (`max_live`) are present, absent, and bounded as
    ///    required by the contract.
    pub fn validate_grant(
        &self,
        kind: Kind,
        audience: Audience,
        spec: &DoorSpec,
    ) -> Result<(), Refusal> {
        let right = self
            .right(spec.service, &spec.right)
            .ok_or_else(|| unknown_right_refusal(spec))?;

        check_ceiling(right, kind, spec)?;
        check_audience_wall(kind, audience, spec)?;
        check_all_scope(kind, spec)?;
        check_max_live(right, spec)
    }

    /// Build the default door set for a badge kind on a scope.
    ///
    /// Only rights whose `defaults` list includes `kind` are produced. Rights
    /// that take `max_live` receive a kind-appropriate default bound.
    pub fn default_doors(
        &self,
        kind: Kind,
        audience: Audience,
        scope: &Scope,
    ) -> Result<Vec<DoorSpec>, Refusal> {
        // Validate scope invariants even when the catalogue has no defaults
        // for this kind, so an impossible request never silently returns [].
        let guest_scope = scope.is_guest();
        if (audience == Audience::Guest) != guest_scope {
            return Err(audience_wall_refusal(audience, scope));
        }
        if matches!(scope, Scope::All) && !kind.is_privileged() {
            return Err(Refusal::new(
                "AllScopeOwnerChiefOnly",
                format!("{} badge may not use the all scope", kind_name(kind)),
                "grant Scope::All only to owner or chief badges",
            ));
        }

        let mut doors = Vec::new();
        for service in SERVICES {
            let Some(service_catalogue) = self.services.get(&service) else {
                continue;
            };
            for (right_name, right) in &service_catalogue.rights {
                if !right.defaults.contains(&kind) {
                    continue;
                }
                let spec = DoorSpec {
                    service,
                    scope: scope.clone(),
                    right: right_name.clone(),
                    max_live: max_live_for(right, kind),
                };
                self.validate_grant(kind, audience, &spec)?;
                doors.push(spec);
            }
        }
        Ok(doors)
    }

    /// Derive the doors a badge effectively holds for one service.
    ///
    /// Owners hold every catalogue right on `Scope::All`; chiefs hold every
    /// right whose ceiling includes `Kind::Chief` on `Scope::All`; all other
    /// kinds hold only their explicit, non-revoked rows.
    pub fn effective_doors(&self, badge: &Badge, explicit: &[Door], service: Service) -> Vec<Door> {
        match badge.kind {
            Kind::Owner | Kind::Chief => {
                let Some(service_catalogue) = self.services.get(&service) else {
                    return Vec::new();
                };
                service_catalogue
                    .rights
                    .iter()
                    .filter(|(_, right)| {
                        badge.kind == Kind::Owner || right.ceilings.contains(&badge.kind)
                    })
                    .map(|(right_name, right)| Door {
                        badge: badge.id,
                        service,
                        scope: Scope::All,
                        right: right_name.clone(),
                        max_live: max_live_for(right, badge.kind),
                    })
                    .collect()
            }
            _ => explicit
                .iter()
                .filter(|door| door.service == service)
                .cloned()
                .collect(),
        }
    }

    /// Reject an internally inconsistent contract at load time.
    fn validate_contract(&self) -> Result<(), BadgeError> {
        if self.schema_version != DOORS_SCHEMA_VERSION {
            return Err(BadgeError::Internal(format!(
                "unsupported doors catalogue schema version {}; expected {}",
                self.schema_version, DOORS_SCHEMA_VERSION
            )));
        }
        if self.services.is_empty() {
            return Err(BadgeError::Internal(
                "doors catalogue has no services".to_string(),
            ));
        }
        for service in SERVICES {
            let Some(service_catalogue) = self.services.get(&service) else {
                return Err(BadgeError::Internal(format!(
                    "doors catalogue is missing service {}",
                    service_name(service)
                )));
            };
            if service_catalogue.rights.is_empty() {
                return Err(BadgeError::Internal(format!(
                    "doors catalogue service {} has no rights",
                    service_name(service)
                )));
            }
            for (right_name, right) in &service_catalogue.rights {
                if right.ceilings.is_empty() {
                    return Err(BadgeError::Internal(format!(
                        "{}::{} has an empty ceiling",
                        service_name(service),
                        right_name
                    )));
                }
                if let Some(param) = right.params.as_deref() {
                    if param != "max_live" {
                        return Err(BadgeError::Internal(format!(
                            "{}::{} declares unsupported parameter '{}'",
                            service_name(service),
                            right_name,
                            param
                        )));
                    }
                }
                for kind in &right.defaults {
                    if !right.ceilings.contains(kind) {
                        return Err(BadgeError::Internal(format!(
                            "{}::{} defaults {} outside its ceiling",
                            service_name(service),
                            right_name,
                            kind_name(*kind)
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

fn check_ceiling(right: &RightCatalogue, kind: Kind, spec: &DoorSpec) -> Result<(), Refusal> {
    if right.ceilings.contains(&kind) {
        return Ok(());
    }
    Err(Refusal::new(
        "DoorsWithinCeiling",
        format!(
            "{} badge may not hold {}::{}",
            kind_name(kind),
            service_name(spec.service),
            spec.right
        ),
        format!("only {} may hold this right", kind_list(&right.ceilings)),
    ))
}

fn check_audience_wall(kind: Kind, audience: Audience, spec: &DoorSpec) -> Result<(), Refusal> {
    let _ = kind;
    if (audience == Audience::Guest) != spec.scope.is_guest() {
        return Err(audience_wall_refusal(audience, &spec.scope));
    }
    Ok(())
}

fn check_all_scope(kind: Kind, spec: &DoorSpec) -> Result<(), Refusal> {
    if matches!(spec.scope, Scope::All) && !kind.is_privileged() {
        return Err(Refusal::new(
            "AllScopeOwnerChiefOnly",
            format!(
                "{} badge may not hold {}::{} on the all scope",
                kind_name(kind),
                service_name(spec.service),
                spec.right
            ),
            "grant Scope::All only to owner or chief badges",
        ));
    }
    Ok(())
}

fn check_max_live(right: &RightCatalogue, spec: &DoorSpec) -> Result<(), Refusal> {
    match right.params.as_deref() {
        Some("max_live") => match spec.max_live {
            Some(max_live) if max_live >= 1 => Ok(()),
            _ => Err(Refusal::new(
                "MaxLiveRequired",
                format!(
                    "{}::{} requires max_live >= 1",
                    service_name(spec.service),
                    spec.right
                ),
                "supply a positive max_live for this right",
            )),
        },
        _ => {
            if spec.max_live.is_some() {
                Err(Refusal::new(
                    "MaxLiveNotAllowed",
                    format!(
                        "{}::{} does not take max_live",
                        service_name(spec.service),
                        spec.right
                    ),
                    "omit max_live for this right",
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// `max_live` bound for a right that requires one. Contract defaults only
/// include owner, chief, manager, and worker for `docket::claim`, but the
/// mapping remains total for future contract revisions.
fn max_live_for(right: &RightCatalogue, kind: Kind) -> Option<u32> {
    if right.params.as_deref() != Some("max_live") {
        return None;
    }
    Some(match kind {
        Kind::Owner | Kind::Chief => u32::MAX,
        Kind::Manager => 4,
        _ => 1,
    })
}

fn unknown_right_refusal(spec: &DoorSpec) -> Refusal {
    Refusal::new(
        "DoorRightNotInCatalogue",
        format!(
            "{}::{} is not a catalogued right",
            service_name(spec.service),
            spec.right
        ),
        "use a right from contracts/doors.v1.json",
    )
}

fn audience_wall_refusal(audience: Audience, scope: &Scope) -> Refusal {
    Refusal::new(
        "GuestNeverInHouse",
        format!(
            "{} badge requested scope {} outside the audience wall",
            audience_name(audience),
            scope_name(scope)
        ),
        "guest badges require guest scopes; in-house badges require non-guest scopes",
    )
}

fn kind_list(kinds: &[Kind]) -> String {
    kinds
        .iter()
        .map(|kind| kind_name(*kind))
        .collect::<Vec<_>>()
        .join(", ")
}

fn service_name(service: Service) -> &'static str {
    match service {
        Service::Commons => "commons",
        Service::Docket => "docket",
        Service::Bob => "bob",
        Service::Alfred => "alfred",
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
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

fn audience_name(audience: Audience) -> &'static str {
    match audience {
        Audience::InHouse => "in-house",
        Audience::Guest => "guest",
    }
}

fn scope_name(scope: &Scope) -> String {
    match scope {
        Scope::All => "all".to_string(),
        Scope::Channel(slug) => format!("channel:{slug}"),
        Scope::Project(slug) => format!("project:{slug}"),
    }
}

#[cfg(test)]
mod tests;
