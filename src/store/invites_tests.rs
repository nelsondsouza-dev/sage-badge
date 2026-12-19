use crate::machines::path_ok;
use crate::store::invites::shared::{bearer_of, DEVICE_CODE_TTL_MS};
use crate::store::BadgeStore;
use crate::types::{Fingerprint, InviteOffer, Kind, SessionVia, DEFAULT_INVITE_TTL_MS};

fn fp(session: &str) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some(session.to_string()),
        host: "tailnet-host".to_string(),
        cwd: ".cache/sage-test/work".to_string(),
        pid: 42,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

#[test]
fn bearer_for_owner_is_person_others_agent() {
    assert_eq!(bearer_of(Kind::Owner), crate::types::Bearer::Person);
    assert_eq!(bearer_of(Kind::Worker), crate::types::Bearer::Agent);
    assert_eq!(bearer_of(Kind::Chief), crate::types::Bearer::Agent);
}

#[test]
fn invite_ttl_default_is_ten_minutes() {
    assert_eq!(DEFAULT_INVITE_TTL_MS, 600_000);
    assert_eq!(DEVICE_CODE_TTL_MS, 600_000);
}

#[test]
fn full_invite_and_device_flow_when_store_available() {
    let store = BadgeStore::open_in_memory().expect("open memory store");
    let owner = store
        .init_owner("ownerhandle", "Owner", 1_000, None)
        .expect("init owner");
    let offer = InviteOffer::NewBadge {
        kind: Kind::Worker,
        audience: crate::types::Audience::InHouse,
        project: Some("sage-badge".to_string()),
        manager: Some(owner.id),
        handle: Some("hopperx".to_string()),
        name: Some("Hopper X".to_string()),
        note: Some("test worker".to_string()),
        doors: vec![],
        limits: crate::types::Limits {
            crew_limit: 0,
            max_sessions: 1,
            max_web_sessions: 1,
        },
        term: crate::types::Term::Until { until: 9_999_999 },
    };
    let (_invite_id, code, _until) = store
        .mint_invite(owner.id, offer, 60_000, 2_000, None)
        .expect("mint invite");
    let (badge, _session, _secret) = store
        .redeem_invite(&code, fp("s-1"), 3_000)
        .expect("redeem invite");
    assert_eq!(badge.handle, "hopperx");
    assert!(path_ok(badge.kind, SessionVia::Invite, false, false).is_ok());
}
