use std::fmt;

use serde_json::Value;

/// A wrapper around a credential that never renders or serializes its contents.
///
/// `Secret` deliberately does not implement [`serde::Serialize`] or
/// [`serde::Deserialize`], so a secret can never accidentally end up inside a
/// JSON payload, log line, audit event, or stream event. Use
/// [`Secret::expose`] at the small number of call sites that genuinely need the
/// raw value (hashing, constant-time comparison, or writing a session file).
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(val: impl Into<String>) -> Self {
        Self(val.into())
    }

    /// Returns the raw secret. Callers must not log or serialize the result.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Best-effort clearing of the owned buffer. `String` exposes no safe API
        // for overwriting its bytes, so we truncate it and release the backing
        // allocation rather than leaving the value behind in the struct.
        self.0.clear();
        self.0.shrink_to_fit();
    }
}

/// Replaces every occurrence of each supplied secret with `<redacted>`.
///
/// Longer secrets are replaced first so that a secret which is a prefix or
/// superstring of another secret cannot leave a fragment behind (for example,
/// redacting `ab` before `abc` would produce `<redacted>c`). Empty secrets are
/// ignored because replacing them would be meaningless.
pub fn redact_credentials(input: &str, secrets: &[&str]) -> String {
    let mut ordered: Vec<&str> = secrets
        .iter()
        .copied()
        .filter(|secret| !secret.is_empty())
        .collect();
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));

    let mut out = input.to_string();
    for secret in ordered {
        if out.contains(secret) {
            out = out.replace(secret, "<redacted>");
        }
    }
    out
}

/// Recursively redacts string values inside a JSON value.
///
/// Object keys are left untouched (they are structural, not secret material),
/// while every string in an object value or array element is passed through
/// [`redact_credentials`]. Non-string scalars are preserved.
pub fn redact_json(val: &mut Value, secrets: &[&str]) {
    match val {
        Value::String(text) => {
            *text = redact_credentials(text, secrets);
        }
        Value::Array(items) => {
            for item in items {
                redact_json(item, secrets);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_json(item, secrets);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{redact_credentials, redact_json, Secret};
    use serde_json::json;

    #[test]
    fn secret_debug_never_exposes_value() {
        let secret = Secret::new("super-secret-token");
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "Secret(<redacted>)");
        assert!(!rendered.contains("super-secret-token"));
    }

    #[test]
    fn secret_display_never_exposes_value() {
        let secret = Secret::new("super-secret-token");
        let rendered = format!("{secret}");
        assert_eq!(rendered, "<redacted>");
        assert!(!rendered.contains("super-secret-token"));
    }

    #[test]
    fn secret_exposes_and_compares() {
        let secret = Secret::new("abc123");
        assert_eq!(secret.expose(), "abc123");
        assert_eq!(secret, Secret::new("abc123"));
        assert_ne!(secret, Secret::new("abc124"));
        assert_eq!(secret.clone().expose(), "abc123");
    }

    #[test]
    fn dropping_a_clone_does_not_affect_the_original() {
        let secret = Secret::new("abc123");
        {
            let clone = secret.clone();
            drop(clone);
        }
        assert_eq!(secret.expose(), "abc123");
    }

    #[test]
    fn redact_credentials_replaces_every_occurrence() {
        let input = "token=abc123 and again abc123";
        assert_eq!(
            redact_credentials(input, &["abc123"]),
            "token=<redacted> and again <redacted>"
        );
    }

    #[test]
    fn redact_credentials_ignores_empty_secrets() {
        let input = "keep this text";
        assert_eq!(
            redact_credentials(input, &["", "keep"]),
            "<redacted> this text"
        );
        assert_eq!(redact_credentials(input, &[""]), input);
    }

    #[test]
    fn redact_credentials_prefers_longer_secrets() {
        // Redacting the shorter prefix first would leave "<redacted>c" behind.
        assert_eq!(redact_credentials("abc", &["ab", "abc"]), "<redacted>");
    }

    #[test]
    fn redact_credentials_without_secrets_is_identity() {
        let input = "nothing to hide";
        assert_eq!(redact_credentials(input, &[]), input);
    }

    #[test]
    fn redact_json_redacts_nested_strings() {
        let mut value = json!({
            "token": "abc123",
            "nested": {
                "items": ["abc123", "safe", 7],
                "deep": {"secret": "abc123"}
            },
            "count": 3,
            "enabled": true,
            "empty": null
        });

        redact_json(&mut value, &["abc123"]);

        assert_eq!(value["token"], json!("<redacted>"));
        assert_eq!(value["nested"]["items"][0], json!("<redacted>"));
        assert_eq!(value["nested"]["items"][1], json!("safe"));
        assert_eq!(value["nested"]["items"][2], json!(7));
        assert_eq!(value["nested"]["deep"]["secret"], json!("<redacted>"));
        assert_eq!(value["count"], json!(3));
        assert_eq!(value["enabled"], json!(true));
        assert!(value["empty"].is_null());
        assert!(value.get("token").is_some());
        assert!(!value.to_string().contains("abc123"));
    }

    #[test]
    fn redact_json_handles_top_level_strings_and_arrays() {
        let mut top = json!("abc123");
        redact_json(&mut top, &["abc123"]);
        assert_eq!(top, json!("<redacted>"));

        let mut list = json!(["abc123", ["nested abc123"]]);
        redact_json(&mut list, &["abc123"]);
        assert_eq!(list, json!(["<redacted>", ["nested <redacted>"]]));
    }
}
