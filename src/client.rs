//! Loopback HTTP client for the badge service.
//!
//! Every request carries the caller's client fingerprint so the server can
//! enforce client-bound sessions. Session, launcher, tailnet, and idempotency
//! credentials are attached only when present and are never rendered in
//! errors.

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{BadgeError, Refusal};
use crate::secret::Secret;
use crate::store::CheckOutcome;
use crate::types::{Fingerprint, Service, StreamEvent};

const FINGERPRINT_HEADER: &str = "X-Badge-Fingerprint";
const LAUNCHER_HEADER: &str = "X-Launcher-Secret";
const TAILNET_LOGIN_HEADER: &str = "Tailscale-User-Login";
const IDEMPOTENCY_HEADER: &str = "Idempotency-Key";
const INIT_TOKEN_HEADER: &str = "X-Badge-Init-Token";

#[derive(Clone)]
pub struct BadgeClient {
    pub base_url: String,
    pub http: reqwest::Client,
    pub session_secret: Option<Secret>,
    pub launcher_secret: Option<Secret>,
    pub fingerprint: Fingerprint,
    pub tailnet_login: Option<String>,
    pub init_token: Option<Secret>,
}

impl BadgeClient {
    pub fn new(base_url: impl Into<String>, fingerprint: Fingerprint) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
            session_secret: None,
            launcher_secret: None,
            fingerprint,
            tailnet_login: None,
            init_token: None,
        }
    }

    pub fn with_init_token(mut self, token: Secret) -> Self {
        self.init_token = Some(token);
        self
    }

    pub fn with_session(mut self, secret: Secret) -> Self {
        self.session_secret = Some(secret);
        self
    }

    pub fn with_launcher(mut self, secret: Secret) -> Self {
        self.launcher_secret = Some(secret);
        self
    }

    pub fn with_tailnet_login(mut self, login: impl Into<String>) -> Self {
        self.tailnet_login = Some(login.into());
        self
    }

    pub async fn op(
        &self,
        op_name: &str,
        payload: Value,
        command_id: Option<&str>,
    ) -> Result<Value, BadgeError> {
        let url = format!("{}/api/badge/v1/ops/{op_name}", self.base_url);
        let response = self
            .authorized(self.http.post(url), command_id)
            .json(&payload)
            .send()
            .await
            .map_err(|error| transport_error(&error))?;
        let value = read_json(response).await?;
        decode_envelope(value)
    }

    pub async fn check(&self, service: Service) -> Result<CheckOutcome, BadgeError> {
        let url = format!("{}/api/badge/v1/check", self.base_url);
        let response = self
            .authorized(self.http.post(url), None)
            .json(&serde_json::json!({ "service": service }))
            .send()
            .await
            .map_err(|error| transport_error(&error))?;
        let value = read_json(response).await?;
        decode_into(decode_envelope(value)?)
    }

    pub async fn stream(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<StreamEvent>, BadgeError> {
        let url = format!(
            "{}/api/badge/v1/stream?after={after_seq}&limit={limit}",
            self.base_url
        );
        let response = self
            .authorized(self.http.get(url), None)
            .send()
            .await
            .map_err(|error| transport_error(&error))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|error| transport_error(&error))?;
        match serde_json::from_str::<Value>(&body) {
            Ok(value) => decode_stream(decode_envelope(value)?),
            Err(_) => decode_sse_stream(&body).ok_or_else(|| {
                BadgeError::Internal(format!(
                    "badge server returned an unreadable stream response (HTTP {status})"
                ))
            }),
        }
    }

    fn authorized(
        &self,
        mut request: reqwest::RequestBuilder,
        command_id: Option<&str>,
    ) -> reqwest::RequestBuilder {
        if let Ok(fingerprint) = serde_json::to_string(&self.fingerprint) {
            if let Ok(value) = reqwest::header::HeaderValue::from_bytes(fingerprint.as_bytes()) {
                request = request.header(FINGERPRINT_HEADER, value);
            }
        }
        if let Some(secret) = &self.session_secret {
            request = request.bearer_auth(secret.expose());
        }
        if let Some(secret) = &self.launcher_secret {
            request = request.header(LAUNCHER_HEADER, secret.expose());
        }
        if let Some(login) = &self.tailnet_login {
            request = request.header(TAILNET_LOGIN_HEADER, login.as_str());
        }
        if let Some(token) = &self.init_token {
            request = request.header(INIT_TOKEN_HEADER, token.expose());
        }
        if let Some(command_id) = command_id.filter(|id| !id.is_empty()) {
            request = request.header(IDEMPOTENCY_HEADER, command_id);
        }
        request
    }
}

fn transport_error(error: &reqwest::Error) -> BadgeError {
    BadgeError::Internal(format!("badge transport error: {error}"))
}

async fn read_json(response: reqwest::Response) -> Result<Value, BadgeError> {
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| transport_error(&error))?;
    serde_json::from_str(&body).map_err(|error| {
        BadgeError::Internal(format!(
            "badge server returned invalid JSON (HTTP {status}): {error}"
        ))
    })
}

/// Unwrap the `{ok, result | refusal}` envelope used by the operation routes.
fn decode_envelope(value: Value) -> Result<Value, BadgeError> {
    match value.get("ok").and_then(Value::as_bool) {
        Some(true) => value.get("result").cloned().ok_or_else(|| {
            BadgeError::Internal("badge server returned ok=true without a result".to_string())
        }),
        Some(false) => Err(envelope_refusal(&value)),
        None => {
            if value.get("refusal").is_some() {
                Err(envelope_refusal(&value))
            } else {
                Ok(value)
            }
        }
    }
}

fn envelope_refusal(value: &Value) -> BadgeError {
    match value.get("refusal") {
        Some(refusal) => match serde_json::from_value::<Refusal>(refusal.clone()) {
            Ok(refusal) => BadgeError::Refused(refusal),
            Err(error) => BadgeError::Internal(format!(
                "badge server returned a malformed refusal: {error}"
            )),
        },
        None => {
            BadgeError::Internal("badge server returned ok=false without a refusal".to_string())
        }
    }
}

fn decode_into<T: DeserializeOwned>(value: Value) -> Result<T, BadgeError> {
    serde_json::from_value(value)
        .map_err(|error| BadgeError::Internal(format!("unexpected badge response: {error}")))
}

/// Best-effort SSE decoding for servers that answer the stream route with
/// `text/event-stream`: each `data:` payload is one stream event (or an
/// envelope/array containing events).
fn decode_sse_stream(body: &str) -> Option<Vec<StreamEvent>> {
    let mut events = Vec::new();
    let mut saw_data = false;
    for line in body.lines() {
        let Some(payload) = line.trim().strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        saw_data = true;
        let Ok(value) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        if let Ok(event) = serde_json::from_value::<StreamEvent>(value.clone()) {
            events.push(event);
        } else if let Ok(mut batch) = decode_stream(value) {
            events.append(&mut batch);
        }
    }
    saw_data.then_some(events)
}

fn decode_stream(value: Value) -> Result<Vec<StreamEvent>, BadgeError> {
    let events = if value.is_array() {
        value
    } else if let Some(events) = value.get("events") {
        events.clone()
    } else if let Some(stream) = value.get("stream") {
        stream.clone()
    } else {
        return Err(BadgeError::Internal(
            "badge stream response is not an event array".to_string(),
        ));
    };
    decode_into(events)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::decode_envelope;
    use crate::error::BadgeError;

    #[test]
    fn envelope_ok_returns_result() {
        let decoded = decode_envelope(json!({ "ok": true, "result": { "answer": 42 } }));
        assert_eq!(
            decoded.expect("ok envelope decodes"),
            json!({ "answer": 42 })
        );
    }

    #[test]
    fn envelope_refusal_becomes_badge_refusal() {
        let decoded = decode_envelope(json!({
            "ok": false,
            "refusal": {
                "code": "invalid_payload",
                "cause": "missing field",
                "fix": "supply the field"
            }
        }));
        let error = decoded.expect_err("refusal envelope must be an error");
        assert!(matches!(
            error,
            BadgeError::Refused(refusal)
                if refusal.code == "invalid_payload"
                    && refusal.cause == "missing field"
                    && refusal.fix == "supply the field"
        ));
    }

    #[test]
    fn bare_result_is_accepted() {
        assert_eq!(
            decode_envelope(json!({ "events": [] })).expect("bare result decodes"),
            json!({ "events": [] })
        );
    }

    #[test]
    fn refusal_field_without_ok_is_a_refusal() {
        let decoded = decode_envelope(json!({
            "refusal": {
                "code": "admin_required",
                "cause": "owner or chief only",
                "fix": "call as owner or chief"
            }
        }));
        let error = decoded.expect_err("refusal field must be an error");
        assert_eq!(
            error.refusal().map(|refusal| refusal.code.as_str()),
            Some("admin_required")
        );
    }

    #[test]
    fn sse_stream_decodes_data_events() {
        let event = json!({
            "seq": 7,
            "at": 1_800_000_000_000_i64,
            "kind": "badge.issued",
            "badge": "00000000-0000-0000-0000-000000000001",
            "payload": { "handle": "memberone" },
        });
        let body = format!("event: badge.issued\ndata: {event}\n\n");
        let decoded = super::decode_sse_stream(&body).expect("sse stream decodes");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].seq, 7);
        assert_eq!(decoded[0].kind, "badge.issued");
    }

    #[test]
    fn malformed_envelopes_are_internal_errors() {
        assert!(matches!(
            decode_envelope(json!({ "ok": true })),
            Err(BadgeError::Internal(_))
        ));
        assert!(matches!(
            decode_envelope(json!({ "ok": false })),
            Err(BadgeError::Internal(_))
        ));
    }
}
