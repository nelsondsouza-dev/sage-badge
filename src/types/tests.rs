use crate::error::Refusal;
use crate::types::{
    validate_handle, validate_handle_refusal, validate_slug, Audience, Badge, BadgeId, BadgeLife,
    Bearer, Door, Fingerprint, Kind, Limits, RuntimeInfo, Scope, Service, Term,
};

fn valid_badge(kind: Kind) -> Badge {
    let (bearer, audience, project, manager, term) = match kind {
        Kind::Owner => (
            Bearer::Person,
            Audience::InHouse,
            None,
            None,
            Term::Standing,
        ),
        Kind::Chief => (Bearer::Agent, Audience::InHouse, None, None, Term::Standing),
        Kind::Manager => (
            Bearer::Agent,
            Audience::InHouse,
            Some("sage-badge".to_string()),
            None,
            Term::Standing,
        ),
        Kind::Member => (
            Bearer::Person,
            Audience::InHouse,
            None,
            None,
            Term::Standing,
        ),
        Kind::Session => (Bearer::Agent, Audience::InHouse, None, None, Term::Standing),
        Kind::Worker => (
            Bearer::Agent,
            Audience::InHouse,
            Some("sage-badge".to_string()),
            Some(BadgeId(uuid::Uuid::nil())),
            Term::Until {
                until: 1_800_000_000_000,
            },
        ),
        Kind::Reviewer => (
            Bearer::Agent,
            Audience::InHouse,
            Some("sage-badge".to_string()),
            Some(BadgeId(uuid::Uuid::nil())),
            Term::Until {
                until: 1_800_000_000_000,
            },
        ),
        Kind::Visitor => (
            Bearer::Agent,
            Audience::Guest,
            None,
            None,
            Term::Until {
                until: 1_800_000_000_000,
            },
        ),
    };
    Badge {
        schema_version: 2,
        id: BadgeId(uuid::Uuid::nil()),
        handle: "hopper".to_string(),
        name: "Grace Hopper".to_string(),
        note: "test badge".to_string(),
        kind,
        bearer,
        audience,
        project,
        manager,
        runtime: RuntimeInfo {
            harness: "opencode".to_string(),
            model: None,
        },
        term,
        limits: Limits {
            crew_limit: 0,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        created_by: BadgeId(uuid::Uuid::nil()),
        requested_by: None,
        created_at: 0,
        life: BadgeLife::Active,
    }
}

fn door(service: Service, scope: Scope, right: &str) -> Door {
    Door {
        badge: BadgeId(uuid::Uuid::nil()),
        service,
        scope,
        right: right.to_string(),
        max_live: None,
    }
}

fn fingerprint(session: Option<&str>, pid: u32) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: session.map(ToString::to_string),
        host: "tailnet-host".to_string(),
        cwd: ".cache/sage-test/work".to_string(),
        pid,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

#[test]
fn slug_accepts_valid_slugs() {
    for slug in [
        "ab",
        "a1",
        "1a",
        "sage-badge",
        "project-2",
        "a--b",
        "guest-visit-42",
    ] {
        assert!(validate_slug(slug).is_ok(), "expected {slug:?} to be valid");
    }
    let longest = "a".to_string() + &"b".repeat(48);
    assert_eq!(longest.len(), 49);
    assert!(validate_slug(&longest).is_ok());
}

#[test]
fn slug_rejects_invalid_slugs() {
    for slug in [
        "", "a", "-ab", "ab-", "a-", "Ab", "aB", "a_b", "a b", "a.b", "a/b", "éclair",
    ] {
        assert!(
            validate_slug(slug).is_err(),
            "expected {slug:?} to be invalid"
        );
    }
    let too_long = "a".to_string() + &"b".repeat(49);
    assert_eq!(too_long.len(), 50);
    assert!(validate_slug(&too_long).is_err());
}

#[test]
fn slug_refusal_has_code_cause_and_fix() {
    assert!(matches!(
        validate_slug("Bad Slug"),
        Err(Refusal { code, cause, fix })
            if code == "invalid_slug" && !cause.is_empty() && !fix.is_empty()
    ));
}

#[test]
fn handle_validation_still_works() {
    assert!(validate_handle("hopper", false).is_ok());
    assert!(validate_handle("ab", false).is_err());
    assert!(validate_handle("Hopper", false).is_err());
    assert!(validate_handle("hopper1", false).is_err());
    assert!(validate_handle("sage", false).is_err());
    assert!(validate_handle("sage", true).is_ok());
}

#[test]
fn handle_refusal_wraps_validation() {
    assert!(validate_handle_refusal("hopper", false).is_ok());
    assert!(validate_handle_refusal("sage", true).is_ok());
    assert!(matches!(
        validate_handle_refusal("sage", false),
        Err(Refusal { code, cause, .. })
            if code == "invalid_handle" && cause.contains("reserved")
    ));
    assert!(matches!(
        validate_handle_refusal("AB", false),
        Err(Refusal { code, .. }) if code == "invalid_handle"
    ));
}

#[test]
fn fingerprint_prefers_harness_session() {
    let first = fingerprint(Some("session-1"), 100);
    let same_session_other_proc = fingerprint(Some("session-1"), 200);
    assert_eq!(first.derive_binding(), "opencode:session:session-1");
    // A restarted process with the same harness session keeps its binding.
    assert_eq!(
        first.derive_binding(),
        same_session_other_proc.derive_binding()
    );
}

#[test]
fn fingerprint_falls_back_to_process_identity() {
    let no_session = fingerprint(None, 100);
    let empty_session = fingerprint(Some(""), 100);
    let other_proc = fingerprint(None, 200);
    assert_eq!(
        no_session.derive_binding(),
        "opencode:proc:tailnet-host:100:2026-01-01T00:00:00Z"
    );
    assert_eq!(
        empty_session.derive_binding(),
        no_session.derive_binding(),
        "an empty harness session must use the process fallback"
    );
    assert_ne!(no_session.derive_binding(), other_proc.derive_binding());
}

#[test]
fn fingerprint_bindings_distinguish_sessions_and_harnesses() {
    let one = fingerprint(Some("session-1"), 100);
    let two = fingerprint(Some("session-2"), 100);
    assert_ne!(one.derive_binding(), two.derive_binding());

    let mut other_harness = one.clone();
    other_harness.harness = "claude-code".to_string();
    assert_ne!(one.derive_binding(), other_harness.derive_binding());
}

#[test]
fn scope_guest_detection() {
    assert!(Scope::Channel("guest".to_string()).is_guest());
    assert!(Scope::Channel("guest-foo".to_string()).is_guest());
    assert!(Scope::Project("guest-bar".to_string()).is_guest());
    assert!(!Scope::Channel("guestfoo".to_string()).is_guest());
    assert!(!Scope::Channel("general".to_string()).is_guest());
    assert!(!Scope::All.is_guest());
}

#[test]
fn kind_classification_helpers() {
    assert!(Kind::Worker.is_time_boxed() && Kind::Worker.is_crew());
    assert!(Kind::Reviewer.is_time_boxed() && Kind::Reviewer.is_crew());
    assert!(Kind::Visitor.is_time_boxed() && !Kind::Visitor.is_crew());
    assert!(Kind::Owner.is_standing() && Kind::Owner.is_privileged());
    assert!(Kind::Chief.is_standing() && Kind::Chief.is_privileged());
    assert!(Kind::Manager.is_standing() && !Kind::Manager.is_privileged());
    assert!(Kind::Member.is_standing());
    assert!(Kind::Session.is_standing());
}

#[test]
fn valid_badges_pass_invariants() {
    for kind in [
        Kind::Owner,
        Kind::Chief,
        Kind::Manager,
        Kind::Member,
        Kind::Session,
        Kind::Worker,
        Kind::Reviewer,
        Kind::Visitor,
    ] {
        assert_eq!(
            valid_badge(kind).validate_invariants(),
            Ok(()),
            "{kind:?} should satisfy its invariants"
        );
    }
}

#[test]
fn owner_invariants_are_enforced() {
    let mut badge = valid_badge(Kind::Owner);
    badge.bearer = Bearer::Agent;
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Owner);
    badge.audience = Audience::Guest;
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Owner);
    badge.term = Term::Until {
        until: 1_800_000_000_000,
    };
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Owner);
    badge.project = Some("sage-badge".to_string());
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Owner);
    badge.manager = Some(BadgeId(uuid::Uuid::nil()));
    assert!(badge.validate_invariants().is_err());
}

#[test]
fn chief_invariants_are_enforced() {
    let mut badge = valid_badge(Kind::Chief);
    badge.audience = Audience::Guest;
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Chief);
    badge.term = Term::Until {
        until: 1_800_000_000_000,
    };
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Chief);
    badge.project = Some("sage-badge".to_string());
    assert!(badge.validate_invariants().is_err());

    let mut badge = valid_badge(Kind::Chief);
    badge.manager = Some(BadgeId(uuid::Uuid::nil()));
    assert!(badge.validate_invariants().is_err());
}

#[test]
fn term_invariants_are_enforced_per_kind() {
    // Standing kinds must not be time-boxed.
    for kind in [Kind::Manager, Kind::Member, Kind::Session] {
        let mut badge = valid_badge(kind);
        badge.term = Term::Until {
            until: 1_800_000_000_000,
        };
        assert!(
            badge.validate_invariants().is_err(),
            "{kind:?} must be standing"
        );
    }
    // Time-boxed kinds must not be standing.
    for kind in [Kind::Worker, Kind::Reviewer, Kind::Visitor] {
        let mut badge = valid_badge(kind);
        badge.term = Term::Standing;
        assert!(
            badge.validate_invariants().is_err(),
            "{kind:?} must be until"
        );
    }
}

#[test]
fn visitor_must_be_guest_audience() {
    let mut badge = valid_badge(Kind::Visitor);
    badge.audience = Audience::InHouse;
    assert!(badge.validate_invariants().is_err());
}

#[test]
fn project_and_manager_presence_are_enforced() {
    for kind in [Kind::Manager, Kind::Worker, Kind::Reviewer] {
        let mut badge = valid_badge(kind);
        badge.project = None;
        assert!(
            badge.validate_invariants().is_err(),
            "{kind:?} needs a project"
        );
    }
    for kind in [Kind::Worker, Kind::Reviewer] {
        let mut badge = valid_badge(kind);
        badge.manager = None;
        assert!(
            badge.validate_invariants().is_err(),
            "{kind:?} needs a manager"
        );
    }
}

#[test]
fn max_sessions_must_be_at_least_one() {
    for kind in [Kind::Owner, Kind::Worker, Kind::Visitor, Kind::Manager] {
        let mut badge = valid_badge(kind);
        badge.limits.max_sessions = 0;
        assert!(
            badge.validate_invariants().is_err(),
            "{kind:?} needs a session slot"
        );
    }
}

#[test]
fn door_matches_exact_service_scope_and_right() {
    let door = door(
        Service::Commons,
        Scope::Channel("general".to_string()),
        "post",
    );
    assert!(door.matches(
        Service::Commons,
        &Scope::Channel("general".to_string()),
        "post"
    ));
    assert!(!door.matches(
        Service::Docket,
        &Scope::Channel("general".to_string()),
        "post"
    ));
    assert!(!door.matches(
        Service::Commons,
        &Scope::Channel("general".to_string()),
        "read"
    ));
    assert!(!door.matches(
        Service::Commons,
        &Scope::Channel("other".to_string()),
        "post"
    ));
    assert!(!door.matches(
        Service::Commons,
        &Scope::Project("general".to_string()),
        "post"
    ));
    // A narrow door must not satisfy an "all scopes" request.
    assert!(!door.matches(Service::Commons, &Scope::All, "post"));
}

#[test]
fn door_all_scope_matches_any_scope() {
    let door = door(Service::Docket, Scope::All, "read");
    assert!(door.matches(Service::Docket, &Scope::All, "read"));
    assert!(door.matches(
        Service::Docket,
        &Scope::Channel("general".to_string()),
        "read"
    ));
    assert!(door.matches(
        Service::Docket,
        &Scope::Project("sage-badge".to_string()),
        "read"
    ));
    assert!(!door.matches(
        Service::Docket,
        &Scope::Channel("general".to_string()),
        "decide"
    ));
}
