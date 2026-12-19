//! Pure state machines for badges, sessions, and invites (ADR-0054).
//!
//! The `*_next` functions encode the exact TLA+ edges from `SPEC.md`:
//! every allowed transition returns `Ok(next)`, every other
//! `(life, event)` pair returns `Err(Refusal)`.  The unit tests in this
//! module enumerate all `(life, event)` pairs and assert bidirectional
//! (exact-set) conformance against those tables.
//!
//! Validity helpers implement lazy expiry: callers must check timestamps
//! (`now < until`, `now < max_until`, `now < term`) on every operation,
//! regardless of sweeper progress.

use crate::error::Refusal;
use crate::types::{
    BadgeLife, InviteLife, Kind, SessionLife, SessionVia, Term, MAX_SESSION_TTL_MS,
};

/// Events that drive the [`BadgeLife`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BadgeEvent {
    Issue,
    Suspend,
    Reinstate,
    Retire,
    TermEnd,
}

impl BadgeEvent {
    /// All badge events, for exhaustive enumeration.
    pub const ALL: &[Self] = &[
        Self::Issue,
        Self::Suspend,
        Self::Reinstate,
        Self::Retire,
        Self::TermEnd,
    ];

    /// Stable snake-case name matching `SPEC.md` / TLA+.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Suspend => "suspend",
            Self::Reinstate => "reinstate",
            Self::Retire => "retire",
            Self::TermEnd => "term_end",
        }
    }
}

/// Events that drive the [`SessionLife`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SessionEvent {
    Open,
    Renew,
    End,
    Revoke,
    Lapse,
}

impl SessionEvent {
    /// All session events, for exhaustive enumeration.
    pub const ALL: &[Self] = &[
        Self::Open,
        Self::Renew,
        Self::End,
        Self::Revoke,
        Self::Lapse,
    ];

    /// Stable snake-case name matching `SPEC.md` / TLA+.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Renew => "renew",
            Self::End => "end",
            Self::Revoke => "revoke",
            Self::Lapse => "lapse",
        }
    }
}

/// Events that drive the [`InviteLife`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum InviteEvent {
    Mint,
    Redeem,
    Withdraw,
    Lapse,
}

impl InviteEvent {
    /// All invite events, for exhaustive enumeration.
    pub const ALL: &[Self] = &[Self::Mint, Self::Redeem, Self::Withdraw, Self::Lapse];

    /// Stable snake-case name matching `SPEC.md` / TLA+.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::Redeem => "redeem",
            Self::Withdraw => "withdraw",
            Self::Lapse => "lapse",
        }
    }
}

impl BadgeLife {
    /// All badge lives, for exhaustive enumeration.
    pub const ALL: &[Self] = &[Self::None, Self::Active, Self::Suspended, Self::Retired];

    /// Stable snake-case name matching `SPEC.md` / TLA+.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Retired => "retired",
        }
    }
}

impl SessionLife {
    /// All session lives, for exhaustive enumeration.
    pub const ALL: &[Self] = &[
        Self::None,
        Self::Live,
        Self::Ended,
        Self::Revoked,
        Self::Lapsed,
    ];

    /// Stable snake-case name matching `SPEC.md` / TLA+.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Live => "live",
            Self::Ended => "ended",
            Self::Revoked => "revoked",
            Self::Lapsed => "lapsed",
        }
    }
}

impl InviteLife {
    /// All invite lives, for exhaustive enumeration.
    pub const ALL: &[Self] = &[
        Self::None,
        Self::Minted,
        Self::Redeemed,
        Self::Withdrawn,
        Self::Lapsed,
    ];

    /// Stable snake-case name matching `SPEC.md` / TLA+.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minted => "minted",
            Self::Redeemed => "redeemed",
            Self::Withdrawn => "withdrawn",
            Self::Lapsed => "lapsed",
        }
    }
}

fn invalid_badge_transition(life: BadgeLife, event: BadgeEvent) -> Refusal {
    Refusal::new(
        "invalid_badge_transition",
        format!(
            "badge in state '{}' cannot handle event '{}'",
            life.as_str(),
            event.as_str()
        ),
        "use an event allowed from the badge's current state (see BadgeEdges)",
    )
}

fn invalid_session_transition(life: SessionLife, event: SessionEvent) -> Refusal {
    Refusal::new(
        "invalid_session_transition",
        format!(
            "session in state '{}' cannot handle event '{}'",
            life.as_str(),
            event.as_str()
        ),
        "use an event allowed from the session's current state (see SessionEdges)",
    )
}

fn invalid_invite_transition(life: InviteLife, event: InviteEvent) -> Refusal {
    Refusal::new(
        "invalid_invite_transition",
        format!(
            "invite in state '{}' cannot handle event '{}'",
            life.as_str(),
            event.as_str()
        ),
        "use an event allowed from the invite's current state (see InviteEdges)",
    )
}

/// Pure badge transition, matching `BadgeEdges` in `SPEC.md` exactly.
///
/// `TermEnd` is allowed from both `Active` and `Suspended` (Finding #7),
/// as is `Retire`.
pub fn badge_next(life: BadgeLife, event: BadgeEvent) -> Result<BadgeLife, Refusal> {
    match (life, event) {
        (BadgeLife::None, BadgeEvent::Issue) => Ok(BadgeLife::Active),
        (BadgeLife::Active, BadgeEvent::Suspend) => Ok(BadgeLife::Suspended),
        (BadgeLife::Suspended, BadgeEvent::Reinstate) => Ok(BadgeLife::Active),
        (BadgeLife::Active, BadgeEvent::Retire) => Ok(BadgeLife::Retired),
        (BadgeLife::Suspended, BadgeEvent::Retire) => Ok(BadgeLife::Retired),
        (BadgeLife::Active, BadgeEvent::TermEnd) => Ok(BadgeLife::Retired),
        (BadgeLife::Suspended, BadgeEvent::TermEnd) => Ok(BadgeLife::Retired),
        _ => Err(invalid_badge_transition(life, event)),
    }
}

/// Pure session transition, matching `SessionEdges` in `SPEC.md` exactly.
pub fn session_next(life: SessionLife, event: SessionEvent) -> Result<SessionLife, Refusal> {
    match (life, event) {
        (SessionLife::None, SessionEvent::Open) => Ok(SessionLife::Live),
        (SessionLife::Live, SessionEvent::Renew) => Ok(SessionLife::Live),
        (SessionLife::Live, SessionEvent::End) => Ok(SessionLife::Ended),
        (SessionLife::Live, SessionEvent::Revoke) => Ok(SessionLife::Revoked),
        (SessionLife::Live, SessionEvent::Lapse) => Ok(SessionLife::Lapsed),
        _ => Err(invalid_session_transition(life, event)),
    }
}

/// Pure invite transition, matching `InviteEdges` in `SPEC.md` exactly.
pub fn invite_next(life: InviteLife, event: InviteEvent) -> Result<InviteLife, Refusal> {
    match (life, event) {
        (InviteLife::None, InviteEvent::Mint) => Ok(InviteLife::Minted),
        (InviteLife::Minted, InviteEvent::Redeem) => Ok(InviteLife::Redeemed),
        (InviteLife::Minted, InviteEvent::Withdraw) => Ok(InviteLife::Withdrawn),
        (InviteLife::Minted, InviteEvent::Lapse) => Ok(InviteLife::Lapsed),
        _ => Err(invalid_invite_transition(life, event)),
    }
}

/// Lazy badge validity: `Active` and, for a time-boxed term, `now < until`.
pub fn is_badge_valid(life: BadgeLife, term: Term, now_ms: i64) -> bool {
    if life != BadgeLife::Active {
        return false;
    }
    match term {
        Term::Standing => true,
        Term::Until { until } => now_ms < until,
    }
}

/// Lazy session liveness: `Live`, `now < until`, and `now < max_until`.
pub fn is_session_live(life: SessionLife, until_ms: i64, max_until_ms: i64, now_ms: i64) -> bool {
    life == SessionLife::Live && now_ms < until_ms && now_ms < max_until_ms
}

/// Lazy invite liveness: `Minted` and `now < until`.
pub fn is_invite_live(life: InviteLife, until_ms: i64, now_ms: i64) -> bool {
    life == InviteLife::Minted && now_ms < until_ms
}

/// Session-opening path policy (ADR-0054 Findings #1 and #10).
///
/// - `Passkey`: only `Kind::Owner` on the owner's device (`on_owner_device`).
/// - `Link`: never `Owner`/`Chief`, and requires a live session.
/// - `Invite`: never `Owner`/`Chief`.
/// - `Launcher`: never `Owner` (launched kinds are `Chief`, `Manager`,
///   `Member`, `Session`, `Worker`, `Reviewer`, `Visitor`).
pub fn path_ok(
    kind: Kind,
    via: SessionVia,
    on_owner_device: bool,
    has_live_session: bool,
) -> Result<(), Refusal> {
    match via {
        SessionVia::Passkey => {
            if kind != Kind::Owner {
                return Err(Refusal::new(
                    "passkey_requires_owner",
                    format!("passkey sessions are owner-only, not {kind:?}"),
                    "open this session via invite, link, or launcher instead",
                ));
            }
            if !on_owner_device {
                return Err(Refusal::new(
                    "passkey_requires_owner_device",
                    "owner passkey ceremony must be bound to the owner's device",
                    "retry the passkey ceremony on the owner's own device",
                ));
            }
            Ok(())
        }
        SessionVia::Link => {
            if matches!(kind, Kind::Owner | Kind::Chief) {
                return Err(Refusal::new(
                    "link_forbidden_for_privileged_kind",
                    format!("link sessions may not be used for {kind:?} (owner/chief)"),
                    "owner uses passkey and chief uses its launcher; use those paths instead",
                ));
            }
            if !has_live_session {
                return Err(Refusal::new(
                    "link_requires_live_session",
                    "link sessions require an existing live session",
                    "open a session first, then use a link",
                ));
            }
            Ok(())
        }
        SessionVia::Invite => {
            if matches!(kind, Kind::Owner | Kind::Chief) {
                return Err(Refusal::new(
                    "invite_forbidden_for_privileged_kind",
                    format!("invites may not offer a session for {kind:?} (owner/chief)"),
                    "owner uses passkey and chief uses its launcher; mint no invite for them",
                ));
            }
            Ok(())
        }
        SessionVia::Launcher => {
            if kind == Kind::Owner {
                return Err(Refusal::new(
                    "launcher_forbidden_for_owner",
                    "launchers may never launch owner sessions",
                    "owner sessions open only via passkey on the owner's device",
                ));
            }
            Ok(())
        }
    }
}

/// Compute `(until, max_until)` for a newly opened session.
///
/// `max_until = now_ms + MAX_SESSION_TTL_MS` (12h) and
/// `until = (now_ms + renew_length_ms).min(max_until)`.
/// Rejects `renew_length_ms <= 0`.
pub fn compute_open_bounds(now_ms: i64, renew_length_ms: i64) -> Result<(i64, i64), Refusal> {
    if renew_length_ms <= 0 {
        return Err(Refusal::new(
            "invalid_renew_length",
            format!("renew length must be positive, got {renew_length_ms}"),
            "pass a positive renew length in milliseconds",
        ));
    }
    let max_until = now_ms.checked_add(MAX_SESSION_TTL_MS).ok_or_else(|| {
        Refusal::new(
            "session_bounds_overflow",
            "session max_until overflows i64 timestamps",
            "use a realistic current timestamp",
        )
    })?;
    let candidate = now_ms.checked_add(renew_length_ms).ok_or_else(|| {
        Refusal::new(
            "session_bounds_overflow",
            "session until overflows i64 timestamps",
            "use a realistic current timestamp and renew length",
        )
    })?;
    Ok((candidate.min(max_until), max_until))
}

/// Compute the new `until` for a renewal, capped at `max_until`.
///
/// Lazily refuses a renewal at or after `current_until` or at or after
/// `max_until` (regardless of sweeper progress), and rejects
/// `renew_length_ms <= 0`.  Otherwise returns
/// `(now_ms + renew_length_ms).min(max_until)`.
pub fn compute_renew_until(
    now_ms: i64,
    current_until: i64,
    max_until: i64,
    renew_length_ms: i64,
) -> Result<i64, Refusal> {
    if renew_length_ms <= 0 {
        return Err(Refusal::new(
            "invalid_renew_length",
            format!("renew length must be positive, got {renew_length_ms}"),
            "pass a positive renew length in milliseconds",
        ));
    }
    if now_ms >= current_until {
        return Err(Refusal::new(
            "session_expired",
            format!("session already expired at {current_until} (now {now_ms})"),
            "open a new session instead of renewing an expired one",
        ));
    }
    if now_ms >= max_until {
        return Err(Refusal::new(
            "session_past_max_until",
            format!("session is past its 12h cap at {max_until} (now {now_ms})"),
            "open a new session instead of renewing past max_until",
        ));
    }
    let candidate = now_ms.checked_add(renew_length_ms).ok_or_else(|| {
        Refusal::new(
            "session_bounds_overflow",
            "renewed until overflows i64 timestamps",
            "use a realistic current timestamp and renew length",
        )
    })?;
    Ok(candidate.min(max_until))
}

#[cfg(test)]
mod tests;
