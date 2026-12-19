//! Telemetry attribute contracts (ADR-0051) and the `Secret` boundary (ADR-0054 T14).
//!
//! Every event emitted by sage-badge uses the dotted attribute names below
//! (`gen_ai.agent.id`, `gen_ai.agent.name`, `sage.badge.session`,
//! `sage.badge.op`, `sage.badge.outcome`, `sage.trace_id`) so spans and log
//! lines join cleanly onto the Sage event spine.
//!
//! Credentials (session credentials, invite codes, launcher secrets) must
//! never appear in serialized telemetry or in log lines. [`TelemetryEvent::new`]
//! therefore scrubs free-text fields with
//! [`crate::secret::redact_credentials`], and
//! [`format_scrubbed_event`] re-scrubs every field (and the serialized JSON
//! itself) so that even an event constructed field-by-field, or deserialized
//! from untrusted input, cannot leak a credential. [`record_op_span`] applies
//! the same scrubbing to the `tracing` event it emits.

use serde::{Deserialize, Serialize};

use crate::secret::redact_credentials;
use crate::types::{BadgeId, SessionId};

/// `gen_ai.agent.id`: the durable badge (agent) identifier.
pub const GEN_AI_AGENT_ID: &str = "gen_ai.agent.id";
/// `gen_ai.agent.name`: the badge (agent) handle/name.
pub const GEN_AI_AGENT_NAME: &str = "gen_ai.agent.name";
/// `sage.badge.session`: the live session identifier.
pub const SAGE_BADGE_SESSION: &str = "sage.badge.session";
/// `sage.badge.op`: the badge operation being recorded.
pub const SAGE_BADGE_OP: &str = "sage.badge.op";
/// `sage.badge.outcome`: the (scrubbed) outcome of the operation.
pub const SAGE_BADGE_OUTCOME: &str = "sage.badge.outcome";
/// `sage.trace_id`: the caller's trace/correlator identifier.
pub const SAGE_TRACE_ID: &str = "sage.trace_id";

/// A structured telemetry event using the exact ADR-0051/ADR-0054 dotted
/// JSON field names.
///
/// Field values must be treated as log-bound: a `Secret` (session credential,
/// invite code, ...) must never be stored in any field. Construct events via
/// [`TelemetryEvent::new`] (which scrubs against the caller's secret list) or
/// render them via [`format_scrubbed_event`] (which scrubs again) instead of
/// serializing a hand-built event directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    #[serde(rename = "gen_ai.agent.id")]
    pub agent_id: String,
    #[serde(rename = "gen_ai.agent.name")]
    pub agent_name: String,
    #[serde(rename = "sage.badge.session")]
    pub session: String,
    #[serde(rename = "sage.badge.op")]
    pub op: String,
    #[serde(rename = "sage.badge.outcome")]
    pub outcome: String,
    #[serde(rename = "sage.trace_id")]
    pub trace_id: String,
}

impl TelemetryEvent {
    /// Builds an event, scrubbing secret material out of it.
    ///
    /// `outcome`, `agent_name`, and `trace_id` are free-text fields and are
    /// explicitly scrubbed with
    /// [`crate::secret::redact_credentials`]; `agent_id`, `session`, and
    /// `op` are scrubbed as well so that the invariant "no credential ever
    /// appears in serialized telemetry" holds regardless of which field a
    /// caller accidentally stuffs a secret into. Every occurrence of each
    /// entry in `secrets` is replaced with `<redacted>`.
    pub fn new(
        agent_id: impl Into<String>,
        agent_name: impl Into<String>,
        session: impl Into<String>,
        op: impl Into<String>,
        outcome: impl Into<String>,
        trace_id: impl Into<String>,
        secrets: &[&str],
    ) -> Self {
        Self {
            agent_id: agent_id.into(),
            agent_name: agent_name.into(),
            session: session.into(),
            op: op.into(),
            outcome: outcome.into(),
            trace_id: trace_id.into(),
        }
        .scrubbed(secrets)
    }

    /// Returns a copy of this event with every occurrence of each secret in
    /// `secrets` replaced by `<redacted>` in every field.
    pub fn scrubbed(&self, secrets: &[&str]) -> Self {
        Self {
            agent_id: redact_credentials(&self.agent_id, secrets),
            agent_name: redact_credentials(&self.agent_name, secrets),
            session: redact_credentials(&self.session, secrets),
            op: redact_credentials(&self.op, secrets),
            outcome: redact_credentials(&self.outcome, secrets),
            trace_id: redact_credentials(&self.trace_id, secrets),
        }
    }
}

/// Serializes `event` to a JSON log line after scrubbing.
///
/// Every field is scrubbed first (so a directly-constructed or deserialized
/// event cannot leak) and the serialized string is scrubbed again as
/// defense in depth. The result is guaranteed to contain none of the
/// supplied secrets: a credential or invite code in `secrets` can never
/// appear in the returned line, even if it was embedded in `outcome`,
/// `agent_name`, `trace_id`, or any other field.
pub fn format_scrubbed_event(event: &TelemetryEvent, secrets: &[&str]) -> String {
    let scrubbed = event.scrubbed(secrets);
    match serde_json::to_string(&scrubbed) {
        Ok(serialized) => redact_credentials(&serialized, secrets),
        // Serializing a struct of plain strings cannot realistically fail.
        // Fall back to a constant, secret-free line rather than unwrapping.
        Err(_) => r#"{"error":"telemetry_serialization_failed"}"#.to_string(),
    }
}

/// Installs a process-global JSON `tracing` subscriber writing to stdout.
///
/// Subsequent calls are no-ops: if a global subscriber has already been
/// installed [`tracing_subscriber::fmt::try_init`] fails and the error is
/// ignored, keeping initialization idempotent. Callers that must scrub
/// secrets from individual events should use [`TelemetryEvent::new`],
/// [`format_scrubbed_event`], and [`record_op_span`]; this subscriber only
/// guarantees the JSON line format, not redaction of arbitrary messages.
pub fn init_json_tracing() {
    let _ = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_writer(std::io::stdout)
        .with_max_level(tracing::Level::INFO)
        .try_init();
}

/// Records one badge operation as a scrubbed `tracing` event.
///
/// `op` and `outcome` are scrubbed against `secrets` before emission, as are
/// the derived agent/session identifiers, so neither a session credential
/// nor an invite code can appear in the emitted log line even if a caller
/// embeds one in the outcome text.
pub fn record_op_span(
    op: &str,
    badge: Option<BadgeId>,
    session: Option<SessionId>,
    outcome: &str,
    secrets: &[&str],
) {
    let safe_op = redact_credentials(op, secrets);
    let safe_outcome = redact_credentials(outcome, secrets);
    let agent_id = redact_credentials(&badge.map(|b| b.0.to_string()).unwrap_or_default(), secrets);
    let session_id = redact_credentials(
        &session.map(|s| s.0.to_string()).unwrap_or_default(),
        secrets,
    );
    tracing::info!(
        target: "sage_badge",
        op = %safe_op,
        agent_id = %agent_id,
        session_id = %session_id,
        outcome = %safe_outcome,
        "badge_op"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        format_scrubbed_event, init_json_tracing, record_op_span, TelemetryEvent, GEN_AI_AGENT_ID,
        GEN_AI_AGENT_NAME, SAGE_BADGE_OP, SAGE_BADGE_OUTCOME, SAGE_BADGE_SESSION, SAGE_TRACE_ID,
    };
    use crate::secret::Secret;
    use crate::types::{BadgeId, SessionId};
    use std::sync::{Arc, Mutex};

    const FAKE_SESSION_CRED: &str = "fake-session-cred-xyz";
    const FAKE_INVITE_CODE: &str = "fake-invite-code-999";

    fn assert_no_secrets(haystack: &str) {
        assert!(
            !haystack.contains(FAKE_SESSION_CRED),
            "serialized telemetry leaked the fake session credential: {haystack}"
        );
        assert!(
            !haystack.contains(FAKE_INVITE_CODE),
            "serialized telemetry leaked the fake invite code: {haystack}"
        );
    }

    fn serialize(event: &TelemetryEvent) -> String {
        match serde_json::to_string(event) {
            Ok(serialized) => serialized,
            Err(err) => panic!("telemetry event must serialize: {err}"),
        }
    }

    /// A `std::io::Write` sink shared between the test subscriber (which owns
    /// a clone) and the test body (which reads the captured lines back).
    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn captured(&self) -> String {
            let guard = match self.0.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            String::from_utf8_lossy(&guard).into_owned()
        }
    }

    impl std::io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut guard = match self.0.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn attribute_constants_use_exact_dotted_names() {
        assert_eq!(GEN_AI_AGENT_ID, "gen_ai.agent.id");
        assert_eq!(GEN_AI_AGENT_NAME, "gen_ai.agent.name");
        assert_eq!(SAGE_BADGE_SESSION, "sage.badge.session");
        assert_eq!(SAGE_BADGE_OP, "sage.badge.op");
        assert_eq!(SAGE_BADGE_OUTCOME, "sage.badge.outcome");
        assert_eq!(SAGE_TRACE_ID, "sage.trace_id");
    }

    #[test]
    fn telemetry_event_new_scrubs_secrets_from_outcome_agent_name_and_trace_id() {
        let session_cred = Secret::new(FAKE_SESSION_CRED);
        let invite_code = Secret::new(FAKE_INVITE_CODE);
        let secrets: &[&str] = &[session_cred.expose(), invite_code.expose()];

        let event = TelemetryEvent::new(
            "agent-123",
            format!("agent-{}", FAKE_SESSION_CRED),
            "session-123",
            "open_session",
            format!(
                "failed cred={} invite={}",
                FAKE_SESSION_CRED, FAKE_INVITE_CODE
            ),
            format!("trace-{}", FAKE_INVITE_CODE),
            secrets,
        );

        assert_eq!(event.agent_name, "agent-<redacted>");
        assert_eq!(event.outcome, "failed cred=<redacted> invite=<redacted>");
        assert_eq!(event.trace_id, "trace-<redacted>");

        let serialized = serialize(&event);
        assert_no_secrets(&serialized);
        assert!(
            serialized.contains("<redacted>"),
            "expected redaction marker in serialized telemetry: {serialized}"
        );
        for key in [
            "\"gen_ai.agent.id\"",
            "\"gen_ai.agent.name\"",
            "\"sage.badge.session\"",
            "\"sage.badge.op\"",
            "\"sage.badge.outcome\"",
            "\"sage.trace_id\"",
        ] {
            assert!(
                serialized.contains(key),
                "expected dotted key {key} in serialized telemetry: {serialized}"
            );
        }
        assert!(serialized.contains("\"gen_ai.agent.id\":\"agent-123\""));

        // The dotted names are the wire format: scrubbed JSON round-trips.
        let parsed = match serde_json::from_str::<TelemetryEvent>(&serialized) {
            Ok(parsed) => parsed,
            Err(err) => panic!("scrubbed telemetry must deserialize: {err}"),
        };
        assert_eq!(parsed, event);
        assert_no_secrets(&serialize(&parsed));
    }

    #[test]
    fn format_scrubbed_event_never_contains_secrets_even_for_direct_events() {
        let secrets: &[&str] = &[FAKE_SESSION_CRED, FAKE_INVITE_CODE];
        // Built field-by-field, bypassing `TelemetryEvent::new`, with secrets
        // stuffed into every field.
        let event = TelemetryEvent {
            agent_id: format!("agent-{}", FAKE_SESSION_CRED),
            agent_name: format!("name-{}", FAKE_INVITE_CODE),
            session: format!("session-{}", FAKE_SESSION_CRED),
            op: format!("op-{}", FAKE_INVITE_CODE),
            outcome: format!(
                "outcome cred={} invite={}",
                FAKE_SESSION_CRED, FAKE_INVITE_CODE
            ),
            trace_id: format!("trace-{}", FAKE_SESSION_CRED),
        };

        let formatted = format_scrubbed_event(&event, secrets);
        assert_no_secrets(&formatted);
        assert!(
            formatted.contains("<redacted>"),
            "expected redaction marker in scrubbed event: {formatted}"
        );
        for key in [
            "\"gen_ai.agent.id\"",
            "\"gen_ai.agent.name\"",
            "\"sage.badge.session\"",
            "\"sage.badge.op\"",
            "\"sage.badge.outcome\"",
            "\"sage.trace_id\"",
        ] {
            assert!(
                formatted.contains(key),
                "expected dotted key {key} in scrubbed event: {formatted}"
            );
        }
    }

    #[test]
    fn record_op_span_tracing_output_is_scrubbed() {
        let session_cred = Secret::new(FAKE_SESSION_CRED);
        let invite_code = Secret::new(FAKE_INVITE_CODE);
        let secrets: &[&str] = &[session_cred.expose(), invite_code.expose()];

        let buffer = SharedBuffer::default();
        let writer_buffer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer_buffer.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            record_op_span(
                "open_session",
                Some(BadgeId(uuid::Uuid::nil())),
                Some(SessionId(uuid::Uuid::nil())),
                &format!(
                    "failed cred={} invite={}",
                    FAKE_SESSION_CRED, FAKE_INVITE_CODE
                ),
                secrets,
            );
        });

        let captured = buffer.captured();
        assert_no_secrets(&captured);
        assert!(
            captured.contains("<redacted>"),
            "expected <redacted> in captured tracing line: {captured}"
        );
        assert!(
            captured.contains("open_session"),
            "expected the operation in captured tracing line: {captured}"
        );
        assert!(
            captured.contains("badge_op"),
            "expected the badge_op message in captured tracing line: {captured}"
        );
    }

    #[test]
    fn init_json_tracing_is_idempotent() {
        init_json_tracing();
        init_json_tracing();
    }
}
