use uuid::Uuid;

use super::*;
use crate::types::{BadgeId, BadgeLife, Bearer, Limits, RuntimeInfo, Term};

fn catalogue() -> DoorCatalogue {
    DoorCatalogue::load_default().expect("embedded doors catalogue must parse")
}

fn badge(kind: Kind, audience: Audience) -> Badge {
    let id = BadgeId(Uuid::nil());
    Badge {
        schema_version: 2,
        id,
        handle: "tester".to_string(),
        name: "Tester".to_string(),
        note: "test badge".to_string(),
        kind,
        bearer: Bearer::Agent,
        audience,
        project: None,
        manager: None,
        runtime: RuntimeInfo {
            harness: "opencode".to_string(),
            model: None,
        },
        term: Term::Standing,
        limits: Limits {
            crew_limit: 2,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        created_by: id,
        requested_by: None,
        created_at: 0,
        life: BadgeLife::Active,
    }
}

fn spec(service: Service, scope: Scope, right: &str, max_live: Option<u32>) -> DoorSpec {
    DoorSpec {
        service,
        scope,
        right: right.to_string(),
        max_live,
    }
}

fn assert_refused(result: Result<(), Refusal>, code: &str) {
    match result {
        Err(refusal) => assert_eq!(refusal.code, code),
        Ok(()) => panic!("expected refusal {code}"),
    }
}

#[test]
fn catalogue_parses_and_covers_every_service() {
    let catalogue = catalogue();
    assert_eq!(catalogue.schema_version, DOORS_SCHEMA_VERSION);
    for service in SERVICES {
        let service_catalogue = catalogue
            .services
            .get(&service)
            .expect("every service must be catalogued");
        assert!(
            !service_catalogue.rights.is_empty(),
            "{} must offer at least one right",
            service_name(service)
        );
    }
    assert!(catalogue.right(Service::Docket, "claim").is_some());
    assert!(catalogue
        .right(Service::Docket, "claim")
        .is_some_and(|right| {
            right.params.as_deref() == Some("max_live") && right.ceilings.contains(&Kind::Worker)
        }));
}

#[test]
fn worker_cannot_decide_administer_or_settle() {
    let catalogue = catalogue();
    let scope = Scope::Channel("alpha".to_string());

    assert_refused(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Docket, scope.clone(), "decide", None),
        ),
        "DoorsWithinCeiling",
    );
    assert_refused(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Docket, scope.clone(), "administer", None),
        ),
        "DoorsWithinCeiling",
    );
    assert_refused(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Bob, scope, "settle", None),
        ),
        "DoorsWithinCeiling",
    );
}

#[test]
fn audience_wall_holds_in_both_directions() {
    let catalogue = catalogue();
    let in_house_scope = Scope::Channel("alpha".to_string());
    let guest_scope = Scope::Channel("guest-lobby".to_string());

    assert_refused(
        catalogue.validate_grant(
            Kind::Visitor,
            Audience::Guest,
            &spec(Service::Commons, in_house_scope, "read", None),
        ),
        "GuestNeverInHouse",
    );
    assert_refused(
        catalogue.validate_grant(
            Kind::Visitor,
            Audience::InHouse,
            &spec(Service::Commons, guest_scope.clone(), "read", None),
        ),
        "GuestNeverInHouse",
    );

    let guest_doors = catalogue.validate_grant(
        Kind::Visitor,
        Audience::Guest,
        &spec(Service::Commons, guest_scope, "read", None),
    );
    assert_eq!(guest_doors, Ok(()));
}

#[test]
fn member_cannot_hold_all_scope() {
    let catalogue = catalogue();
    assert_refused(
        catalogue.validate_grant(
            Kind::Member,
            Audience::InHouse,
            &spec(Service::Docket, Scope::All, "read", None),
        ),
        "AllScopeOwnerChiefOnly",
    );
    assert_eq!(
        catalogue.validate_grant(
            Kind::Chief,
            Audience::InHouse,
            &spec(Service::Docket, Scope::All, "decide", None),
        ),
        Ok(())
    );
}

#[test]
fn claim_requires_positive_max_live_and_other_rights_reject_it() {
    let catalogue = catalogue();
    let scope = Scope::Channel("alpha".to_string());

    assert_refused(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Docket, scope.clone(), "claim", None),
        ),
        "MaxLiveRequired",
    );
    assert_refused(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Docket, scope.clone(), "claim", Some(0)),
        ),
        "MaxLiveRequired",
    );
    assert_eq!(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Docket, scope.clone(), "claim", Some(1)),
        ),
        Ok(())
    );
    assert_refused(
        catalogue.validate_grant(
            Kind::Worker,
            Audience::InHouse,
            &spec(Service::Docket, scope, "read", Some(2)),
        ),
        "MaxLiveNotAllowed",
    );
}

#[test]
fn default_doors_use_expected_claim_bounds() {
    let catalogue = catalogue();
    let scope = Scope::Channel("alpha".to_string());

    let worker_doors = catalogue
        .default_doors(Kind::Worker, Audience::InHouse, &scope)
        .expect("worker defaults are valid");
    let worker_claim = worker_doors
        .iter()
        .find(|door| door.service == Service::Docket && door.right == "claim")
        .expect("worker defaults include docket claim");
    assert_eq!(worker_claim.max_live, Some(1));

    let manager_doors = catalogue
        .default_doors(Kind::Manager, Audience::InHouse, &scope)
        .expect("manager defaults are valid");
    let manager_claim = manager_doors
        .iter()
        .find(|door| door.service == Service::Docket && door.right == "claim")
        .expect("manager defaults include docket claim");
    assert_eq!(manager_claim.max_live, Some(4));

    let worker_read = worker_doors
        .iter()
        .find(|door| door.service == Service::Docket && door.right == "read")
        .expect("worker defaults include docket read");
    assert_eq!(worker_read.max_live, None);
}

#[test]
fn owner_and_chief_effective_doors_cover_all_scope_without_explicit_rows() {
    let catalogue = catalogue();
    let owner = badge(Kind::Owner, Audience::InHouse);
    let chief = badge(Kind::Chief, Audience::InHouse);
    let docket_rights = catalogue
        .services
        .get(&Service::Docket)
        .expect("docket service exists")
        .rights
        .len();

    let owner_doors = catalogue.effective_doors(&owner, &[], Service::Docket);
    assert_eq!(owner_doors.len(), docket_rights);
    assert!(owner_doors.iter().all(|door| door.scope == Scope::All));
    let owner_claim = owner_doors
        .iter()
        .find(|door| door.right == "claim")
        .expect("owner holds docket claim");
    assert_eq!(owner_claim.max_live, Some(u32::MAX));
    let owner_read = owner_doors
        .iter()
        .find(|door| door.right == "read")
        .expect("owner holds docket read");
    assert_eq!(owner_read.max_live, None);

    let chief_doors = catalogue.effective_doors(&chief, &[], Service::Docket);
    let expected_chief = catalogue
        .services
        .get(&Service::Docket)
        .expect("docket service exists")
        .rights
        .values()
        .filter(|right| right.ceilings.contains(&Kind::Chief))
        .count();
    assert_eq!(chief_doors.len(), expected_chief);
    assert!(chief_doors.iter().all(|door| door.scope == Scope::All));
    let chief_claim = chief_doors
        .iter()
        .find(|door| door.right == "claim")
        .expect("chief holds docket claim");
    assert_eq!(chief_claim.max_live, Some(u32::MAX));

    let member = badge(Kind::Member, Audience::InHouse);
    assert!(catalogue
        .effective_doors(&member, &[], Service::Docket)
        .is_empty());
}

#[test]
fn non_privileged_effective_doors_filter_explicit_rows_by_service() {
    let catalogue = catalogue();
    let member = badge(Kind::Member, Audience::InHouse);
    let explicit = vec![
        Door {
            badge: member.id,
            service: Service::Docket,
            scope: Scope::Channel("alpha".to_string()),
            right: "read".to_string(),
            max_live: None,
        },
        Door {
            badge: member.id,
            service: Service::Commons,
            scope: Scope::Channel("alpha".to_string()),
            right: "read".to_string(),
            max_live: None,
        },
    ];

    let docket_doors = catalogue.effective_doors(&member, &explicit, Service::Docket);
    assert_eq!(docket_doors.len(), 1);
    assert_eq!(docket_doors[0].service, Service::Docket);
    assert_eq!(docket_doors[0].right, "read");

    let bob_doors = catalogue.effective_doors(&member, &explicit, Service::Bob);
    assert!(bob_doors.is_empty());
}

#[test]
fn unknown_right_is_refused() {
    let catalogue = catalogue();
    assert_refused(
        catalogue.validate_grant(
            Kind::Manager,
            Audience::InHouse,
            &spec(
                Service::Docket,
                Scope::Channel("alpha".to_string()),
                "teleport",
                None,
            ),
        ),
        "DoorRightNotInCatalogue",
    );
}

#[test]
fn guest_defaults_stay_on_guest_scopes() {
    let catalogue = catalogue();
    let guest_scope = Scope::Project("guest-review".to_string());
    let doors = catalogue
        .default_doors(Kind::Visitor, Audience::Guest, &guest_scope)
        .expect("visitor defaults are valid on guest scopes");
    assert!(!doors.is_empty());
    assert!(doors.iter().all(|door| door.scope.is_guest()));

    assert!(catalogue
        .default_doors(
            Kind::Visitor,
            Audience::Guest,
            &Scope::Channel("alpha".to_string())
        )
        .is_err());
}
