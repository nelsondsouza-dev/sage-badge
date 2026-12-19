//! Persisted records, enums, and their pure helpers.

use serde::{Deserialize, Serialize};

use crate::types::ids::{BadgeId, SessionId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Owner,
    Chief,
    Manager,
    Member,
    Session,
    Worker,
    Reviewer,
    Visitor,
}

impl Kind {
    pub fn is_time_boxed(self) -> bool {
        matches!(self, Self::Worker | Self::Reviewer | Self::Visitor)
    }

    pub fn is_standing(self) -> bool {
        !self.is_time_boxed()
    }

    pub fn is_privileged(self) -> bool {
        matches!(self, Self::Owner | Self::Chief)
    }

    pub fn is_crew(self) -> bool {
        matches!(self, Self::Worker | Self::Reviewer)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bearer {
    Person,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    InHouse,
    Guest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Term {
    Standing,
    Until { until: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub crew_limit: u32,
    pub max_sessions: u32,
    pub max_web_sessions: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub harness: String,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeLife {
    None,
    Active,
    Suspended,
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLife {
    None,
    Live,
    Ended,
    Revoked,
    Lapsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteLife {
    None,
    Minted,
    Redeemed,
    Withdrawn,
    Lapsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionChannel {
    Agent,
    Web,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionVia {
    Passkey,
    Link,
    Invite,
    Launcher,
}

impl SessionVia {
    pub fn channel(self) -> SessionChannel {
        match self {
            Self::Passkey | Self::Link => SessionChannel::Web,
            Self::Invite | Self::Launcher => SessionChannel::Agent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Commons,
    Docket,
    Bob,
    Alfred,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "slug", rename_all = "snake_case")]
pub enum Scope {
    All,
    Channel(String),
    Project(String),
}

impl Scope {
    pub fn is_guest(&self) -> bool {
        match self {
            Self::All => false,
            Self::Channel(s) | Self::Project(s) => s == "guest" || s.starts_with("guest-"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub harness: String,
    pub harness_session: Option<String>,
    pub host: String,
    pub cwd: String,
    pub pid: u32,
    pub process_start: String,
}

impl Fingerprint {
    pub fn derive_binding(&self) -> String {
        if let Some(sid) = &self.harness_session {
            if !sid.is_empty() {
                return format!("{}:session:{}", self.harness, sid);
            }
        }
        format!(
            "{}:proc:{}:{}:{}",
            self.harness, self.host, self.pid, self.process_start
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Badge {
    pub schema_version: u32,
    pub id: BadgeId,
    pub handle: String,
    pub name: String,
    pub note: String,
    pub kind: Kind,
    pub bearer: Bearer,
    pub audience: Audience,
    pub project: Option<String>,
    pub manager: Option<BadgeId>,
    pub runtime: RuntimeInfo,
    pub term: Term,
    pub limits: Limits,
    pub created_by: BadgeId,
    pub requested_by: Option<BadgeId>,
    pub created_at: i64,
    pub life: BadgeLife,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Door {
    pub badge: BadgeId,
    pub service: Service,
    pub scope: Scope,
    pub right: String,
    pub max_live: Option<u32>,
}

impl Door {
    /// Returns `true` when this door grants `right` on `service` at `scope`.
    ///
    /// Matching is fail-closed and exact: the service and right must match
    /// exactly, and the scope must either match exactly or be the door's
    /// [`Scope::All`] wildcard. A narrowly scoped door therefore never
    /// satisfies a request for [`Scope::All`].
    pub fn matches(&self, service: Service, scope: &Scope, right: &str) -> bool {
        self.service == service
            && self.right == right
            && (self.scope == Scope::All || &self.scope == scope)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: SessionId,
    pub badge: BadgeId,
    pub binding: String,
    pub fingerprint: Fingerprint,
    pub via: SessionVia,
    pub opened_at: i64,
    pub until: i64,
    pub max_until: i64,
    pub launched_by: Option<String>,
    pub life: SessionLife,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "offer_type", rename_all = "snake_case")]
pub enum InviteOffer {
    NewBadge {
        kind: Kind,
        audience: Audience,
        project: Option<String>,
        manager: Option<BadgeId>,
        handle: Option<String>,
        name: Option<String>,
        note: Option<String>,
        doors: Vec<DoorSpec>,
        limits: Limits,
        term: Term,
    },
    NewSession {
        badge: BadgeId,
        renew_length_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorSpec {
    pub service: Service,
    pub scope: Scope,
    pub right: String,
    pub max_live: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub at: i64,
    pub actor_badge: Option<BadgeId>,
    pub session_id: Option<SessionId>,
    pub operation: String,
    pub target: String,
    pub outcome: String,
    pub command_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    SecondSession,
    BindingMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub seq: i64,
    pub badge: BadgeId,
    pub kind: AlertKind,
    pub first_fingerprint: Fingerprint,
    pub second_fingerprint: Fingerprint,
    pub at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEvent {
    pub seq: i64,
    pub at: i64,
    pub kind: String,
    pub badge: BadgeId,
    pub payload: serde_json::Value,
}
