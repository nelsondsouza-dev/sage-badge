use std::collections::BTreeSet;

use super::*;
use crate::types::MAX_SESSION_TTL_MS;

type Edge = (&'static str, &'static str, &'static str);

fn collect_badge_edges() -> BTreeSet<Edge> {
    let mut edges = BTreeSet::new();
    for &life in BadgeLife::ALL {
        for &event in BadgeEvent::ALL {
            if let Ok(to) = badge_next(life, event) {
                edges.insert((life.as_str(), event.as_str(), to.as_str()));
            }
        }
    }
    edges
}

fn collect_session_edges() -> BTreeSet<Edge> {
    let mut edges = BTreeSet::new();
    for &life in SessionLife::ALL {
        for &event in SessionEvent::ALL {
            if let Ok(to) = session_next(life, event) {
                edges.insert((life.as_str(), event.as_str(), to.as_str()));
            }
        }
    }
    edges
}

fn collect_invite_edges() -> BTreeSet<Edge> {
    let mut edges = BTreeSet::new();
    for &life in InviteLife::ALL {
        for &event in InviteEvent::ALL {
            if let Ok(to) = invite_next(life, event) {
                edges.insert((life.as_str(), event.as_str(), to.as_str()));
            }
        }
    }
    edges
}

#[test]
fn badge_edges_bidirectional_tla_conformance() {
    let expected: BTreeSet<Edge> = BTreeSet::from([
        ("none", "issue", "active"),
        ("active", "suspend", "suspended"),
        ("suspended", "reinstate", "active"),
        ("active", "retire", "retired"),
        ("suspended", "retire", "retired"),
        ("active", "term_end", "retired"),
        ("suspended", "term_end", "retired"),
    ]);
    assert_eq!(collect_badge_edges(), expected);
}

#[test]
fn session_edges_bidirectional_tla_conformance() {
    let expected: BTreeSet<Edge> = BTreeSet::from([
        ("none", "open", "live"),
        ("live", "renew", "live"),
        ("live", "end", "ended"),
        ("live", "revoke", "revoked"),
        ("live", "lapse", "lapsed"),
    ]);
    assert_eq!(collect_session_edges(), expected);
}

#[test]
fn invite_edges_bidirectional_tla_conformance() {
    let expected: BTreeSet<Edge> = BTreeSet::from([
        ("none", "mint", "minted"),
        ("minted", "redeem", "redeemed"),
        ("minted", "withdraw", "withdrawn"),
        ("minted", "lapse", "lapsed"),
    ]);
    assert_eq!(collect_invite_edges(), expected);
}

#[test]
fn as_str_names_match_spec_tables() {
    assert_eq!(BadgeLife::None.as_str(), "none");
    assert_eq!(BadgeLife::Active.as_str(), "active");
    assert_eq!(BadgeLife::Suspended.as_str(), "suspended");
    assert_eq!(BadgeLife::Retired.as_str(), "retired");
    assert_eq!(SessionLife::None.as_str(), "none");
    assert_eq!(SessionLife::Live.as_str(), "live");
    assert_eq!(SessionLife::Ended.as_str(), "ended");
    assert_eq!(SessionLife::Revoked.as_str(), "revoked");
    assert_eq!(SessionLife::Lapsed.as_str(), "lapsed");
    assert_eq!(InviteLife::None.as_str(), "none");
    assert_eq!(InviteLife::Minted.as_str(), "minted");
    assert_eq!(InviteLife::Redeemed.as_str(), "redeemed");
    assert_eq!(InviteLife::Withdrawn.as_str(), "withdrawn");
    assert_eq!(InviteLife::Lapsed.as_str(), "lapsed");
    assert_eq!(BadgeEvent::Issue.as_str(), "issue");
    assert_eq!(BadgeEvent::Suspend.as_str(), "suspend");
    assert_eq!(BadgeEvent::Reinstate.as_str(), "reinstate");
    assert_eq!(BadgeEvent::Retire.as_str(), "retire");
    assert_eq!(BadgeEvent::TermEnd.as_str(), "term_end");
    assert_eq!(SessionEvent::Open.as_str(), "open");
    assert_eq!(SessionEvent::Renew.as_str(), "renew");
    assert_eq!(SessionEvent::End.as_str(), "end");
    assert_eq!(SessionEvent::Revoke.as_str(), "revoke");
    assert_eq!(SessionEvent::Lapse.as_str(), "lapse");
    assert_eq!(InviteEvent::Mint.as_str(), "mint");
    assert_eq!(InviteEvent::Redeem.as_str(), "redeem");
    assert_eq!(InviteEvent::Withdraw.as_str(), "withdraw");
    assert_eq!(InviteEvent::Lapse.as_str(), "lapse");
}

#[test]
fn term_end_allowed_from_suspended_and_active() {
    assert_eq!(
        badge_next(BadgeLife::Suspended, BadgeEvent::TermEnd),
        Ok(BadgeLife::Retired)
    );
    assert_eq!(
        badge_next(BadgeLife::Active, BadgeEvent::TermEnd),
        Ok(BadgeLife::Retired)
    );
    // And retire likewise, while term_end from none/retired is refused.
    assert_eq!(
        badge_next(BadgeLife::Suspended, BadgeEvent::Retire),
        Ok(BadgeLife::Retired)
    );
    assert!(badge_next(BadgeLife::None, BadgeEvent::TermEnd).is_err());
    assert!(badge_next(BadgeLife::Retired, BadgeEvent::TermEnd).is_err());
}

#[test]
fn invalid_transitions_are_refused() {
    assert!(badge_next(BadgeLife::Retired, BadgeEvent::Issue).is_err());
    assert!(badge_next(BadgeLife::Active, BadgeEvent::Issue).is_err());
    assert!(badge_next(BadgeLife::Active, BadgeEvent::Reinstate).is_err());
    assert!(badge_next(BadgeLife::None, BadgeEvent::Suspend).is_err());
    assert!(session_next(SessionLife::Ended, SessionEvent::Renew).is_err());
    assert!(session_next(SessionLife::Live, SessionEvent::Open).is_err());
    assert!(session_next(SessionLife::None, SessionEvent::Renew).is_err());
    assert!(invite_next(InviteLife::Redeemed, InviteEvent::Redeem).is_err());
    assert!(invite_next(InviteLife::Minted, InviteEvent::Mint).is_err());
    assert!(invite_next(InviteLife::None, InviteEvent::Redeem).is_err());
}

#[test]
fn lazy_expiry_badge_validity() {
    // Standing active badge is valid at any time.
    assert!(is_badge_valid(BadgeLife::Active, Term::Standing, 0));
    assert!(is_badge_valid(
        BadgeLife::Active,
        Term::Standing,
        i64::MAX - 1
    ));
    // Time-boxed: strictly before `until` only (lazy, sweeper-independent).
    assert!(is_badge_valid(
        BadgeLife::Active,
        Term::Until { until: 1_000 },
        999
    ));
    assert!(!is_badge_valid(
        BadgeLife::Active,
        Term::Until { until: 1_000 },
        1_000
    ));
    assert!(!is_badge_valid(
        BadgeLife::Active,
        Term::Until { until: 1_000 },
        1_001
    ));
    // Non-active lives are never valid, even before term end.
    assert!(!is_badge_valid(
        BadgeLife::Suspended,
        Term::Until { until: 1_000 },
        0
    ));
    assert!(!is_badge_valid(BadgeLife::Suspended, Term::Standing, 0));
    assert!(!is_badge_valid(BadgeLife::Retired, Term::Standing, 0));
    assert!(!is_badge_valid(BadgeLife::None, Term::Standing, 0));
}

#[test]
fn lazy_expiry_session_liveness() {
    // Live with now < until and now < max_until.
    assert!(is_session_live(SessionLife::Live, 2_000, 3_000, 1_999));
    assert!(is_session_live(SessionLife::Live, 2_000, 3_000, 0));
    // At/past until: lazily dead even though life still says Live.
    assert!(!is_session_live(SessionLife::Live, 2_000, 3_000, 2_000));
    assert!(!is_session_live(SessionLife::Live, 2_000, 3_000, 2_500));
    // At/past max_until: lazily dead even if until is later.
    assert!(!is_session_live(SessionLife::Live, 5_000, 3_000, 3_000));
    assert!(!is_session_live(SessionLife::Live, 5_000, 3_000, 4_000));
    // Non-live lives are never live.
    assert!(!is_session_live(SessionLife::Ended, 2_000, 3_000, 0));
    assert!(!is_session_live(SessionLife::Revoked, 2_000, 3_000, 0));
    assert!(!is_session_live(SessionLife::Lapsed, 2_000, 3_000, 0));
    assert!(!is_session_live(SessionLife::None, 2_000, 3_000, 0));
}

#[test]
fn lazy_expiry_invite_liveness() {
    assert!(is_invite_live(InviteLife::Minted, 1_000, 999));
    assert!(!is_invite_live(InviteLife::Minted, 1_000, 1_000));
    assert!(!is_invite_live(InviteLife::Minted, 1_000, 1_001));
    assert!(!is_invite_live(InviteLife::Redeemed, 1_000, 0));
    assert!(!is_invite_live(InviteLife::Withdrawn, 1_000, 0));
    assert!(!is_invite_live(InviteLife::Lapsed, 1_000, 0));
    assert!(!is_invite_live(InviteLife::None, 1_000, 0));
}

#[test]
fn open_bounds_capped_at_twelve_hours() {
    assert_eq!(MAX_SESSION_TTL_MS, 43_200_000);
    assert_eq!(MAX_SESSION_TTL_MS, 12 * 60 * 60 * 1000);

    // Short renew: until = now + renew_length, max_until = now + 12h.
    let now = 1_000_000;
    assert_eq!(
        compute_open_bounds(now, 60_000),
        Ok((now + 60_000, now + MAX_SESSION_TTL_MS))
    );
    // Long renew: capped at max_until.
    assert_eq!(
        compute_open_bounds(now, MAX_SESSION_TTL_MS * 4),
        Ok((now + MAX_SESSION_TTL_MS, now + MAX_SESSION_TTL_MS))
    );
    // Exactly 12h: until lands exactly on the cap.
    assert_eq!(
        compute_open_bounds(now, MAX_SESSION_TTL_MS),
        Ok((now + MAX_SESSION_TTL_MS, now + MAX_SESSION_TTL_MS))
    );
    // Non-positive renew lengths are refused.
    assert!(compute_open_bounds(now, 0).is_err());
    assert!(compute_open_bounds(now, -1).is_err());
}

#[test]
fn renew_until_capped_and_lazy_refusals() {
    let now = 1_000;
    let current_until = 5_000;
    let max_until = now + MAX_SESSION_TTL_MS;
    // Ordinary renew extends from now, not from current_until.
    assert_eq!(
        compute_renew_until(now, current_until, max_until, 2_000),
        Ok(now + 2_000)
    );
    // Renew is capped at max_until.
    assert_eq!(
        compute_renew_until(now, current_until, max_until, MAX_SESSION_TTL_MS * 2),
        Ok(max_until)
    );
    // Lazy expiry: at current_until the session is already dead.
    assert!(compute_renew_until(current_until, current_until, max_until, 1_000).is_err());
    assert!(compute_renew_until(current_until + 1, current_until, max_until, 1_000).is_err());
    // At/past max_until renewal is refused even if current_until is later.
    assert!(compute_renew_until(max_until, max_until + 10_000, max_until, 1_000).is_err());
    assert!(compute_renew_until(max_until + 1, max_until + 10_000, max_until, 1_000).is_err());
    // Non-positive renew lengths are refused.
    assert!(compute_renew_until(now, current_until, max_until, 0).is_err());
    assert!(compute_renew_until(now, current_until, max_until, -5).is_err());
}

#[test]
fn path_ok_passkey_owner_on_device_only() {
    // Owner on own device: the one allowed passkey path (Finding #10).
    assert!(path_ok(Kind::Owner, SessionVia::Passkey, true, false).is_ok());
    assert!(path_ok(Kind::Owner, SessionVia::Passkey, true, true).is_ok());
    // Off-device owner passkey is rejected.
    assert!(path_ok(Kind::Owner, SessionVia::Passkey, false, false).is_err());
    assert!(path_ok(Kind::Owner, SessionVia::Passkey, false, true).is_err());
    // Passkey for every non-owner kind is rejected, on or off device.
    for kind in [
        Kind::Chief,
        Kind::Manager,
        Kind::Member,
        Kind::Session,
        Kind::Worker,
        Kind::Reviewer,
        Kind::Visitor,
    ] {
        assert!(path_ok(kind, SessionVia::Passkey, true, true).is_err());
        assert!(path_ok(kind, SessionVia::Passkey, false, false).is_err());
    }
}

#[test]
fn path_ok_rejects_invite_and_link_for_owner_and_chief() {
    for kind in [Kind::Owner, Kind::Chief] {
        // Invite may never offer owner/chief sessions (Finding #1),
        // regardless of device / live-session flags.
        assert!(path_ok(kind, SessionVia::Invite, true, true).is_err());
        assert!(path_ok(kind, SessionVia::Invite, false, false).is_err());
        // Link likewise, even with a live session.
        assert!(path_ok(kind, SessionVia::Link, true, true).is_err());
        assert!(path_ok(kind, SessionVia::Link, false, true).is_err());
        assert!(path_ok(kind, SessionVia::Link, true, false).is_err());
    }
}

#[test]
fn path_ok_link_requires_live_session() {
    for kind in [
        Kind::Manager,
        Kind::Member,
        Kind::Session,
        Kind::Worker,
        Kind::Reviewer,
        Kind::Visitor,
    ] {
        assert!(path_ok(kind, SessionVia::Link, false, true).is_ok());
        assert!(path_ok(kind, SessionVia::Link, false, false).is_err());
        assert!(path_ok(kind, SessionVia::Invite, false, false).is_ok());
    }
}

#[test]
fn path_ok_launcher_never_owner() {
    assert!(path_ok(Kind::Owner, SessionVia::Launcher, true, true).is_err());
    assert!(path_ok(Kind::Owner, SessionVia::Launcher, false, false).is_err());
    // All launched kinds are allowed via launcher (chief included).
    for kind in [
        Kind::Chief,
        Kind::Manager,
        Kind::Member,
        Kind::Session,
        Kind::Worker,
        Kind::Reviewer,
        Kind::Visitor,
    ] {
        assert!(path_ok(kind, SessionVia::Launcher, false, false).is_ok());
    }
}
