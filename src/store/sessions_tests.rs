use super::*;
use crate::store::BadgeStore;
use crate::types::{SessionLife, SessionVia};

fn fp(session: &str, pid: u32) -> Fingerprint {
    Fingerprint {
        harness: "opencode".to_string(),
        harness_session: Some(session.to_string()),
        host: "tailnet-host".to_string(),
        cwd: ".cache/sage-test/work".to_string(),
        pid,
        process_start: "2026-01-01T00:00:00Z".to_string(),
    }
}

#[test]
fn via_and_channel_strings_roundtrip() {
    for via in [
        SessionVia::Passkey,
        SessionVia::Link,
        SessionVia::Invite,
        SessionVia::Launcher,
    ] {
        assert_eq!(parse_session_via(session_via_str(via)), Some(via));
    }
    assert_eq!(session_channel_str(SessionVia::Passkey.channel()), "web");
    assert_eq!(session_channel_str(SessionVia::Link.channel()), "web");
    assert_eq!(session_channel_str(SessionVia::Invite.channel()), "agent");
    assert_eq!(session_channel_str(SessionVia::Launcher.channel()), "agent");
}

#[test]
fn session_open_fresh_badge_via_store() {
    let store = BadgeStore::open_in_memory().expect("open memory store");
    let owner = store
        .init_owner("ownerhandle", "Owner", 1_000, None)
        .expect("init owner");
    let (session, secret) = store
        .open_session(
            owner.id,
            SessionVia::Passkey,
            fp("opencode-session-1", 100),
            60_000,
            true,
            None,
            2_000,
        )
        .expect("open session");
    assert_eq!(session.badge, owner.id);
    assert_eq!(session.life, SessionLife::Live);
    assert_eq!(session.via, SessionVia::Passkey);
    assert!(!secret.expose().is_empty());
    let listed = store
        .list_sessions(Some(owner.id), true, 2_500)
        .expect("list live sessions");
    assert_eq!(listed.len(), 1);
}

#[test]
fn second_session_and_binding_paths_are_pure() {
    // Pure-logic guard: mismatched bindings derive different strings,
    // which is what renew/check compare against the stored binding.
    assert_ne!(
        fp("session-a", 1).derive_binding(),
        fp("session-b", 1).derive_binding()
    );
    assert_eq!(
        session_next(SessionLife::Live, SessionEvent::End),
        Ok(SessionLife::Ended)
    );
    assert_eq!(
        session_next(SessionLife::Live, SessionEvent::Revoke),
        Ok(SessionLife::Revoked)
    );
    assert_eq!(
        session_next(SessionLife::Live, SessionEvent::Lapse),
        Ok(SessionLife::Lapsed)
    );
}
