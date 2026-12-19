//! Typed identifiers and the shared time constants.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1000;
pub const PHONE_SESSION_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const AUTH_CODE_TTL_MS: i64 = 60_000;
pub const DEFAULT_INVITE_TTL_MS: i64 = 10 * 60 * 1000;
pub const RESERVED_HANDLES: &[&str] = &[
    "nelson", "sage", "chief", "manager", "worker", "reviewer", "session", "member", "owner",
    "bob", "alfred", "commons", "badge", "docket", "visitor", "all", "here", "channel", "system",
    "root",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BadgeId(pub Uuid);

impl BadgeId {
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub Uuid);

impl SessionId {
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }
}
