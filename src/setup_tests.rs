use std::path::Path;

use super::SetupGate;

#[cfg(unix)]
fn write_mode(path: &Path, token: &str, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, token)?;
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(mode);
    std::fs::set_permissions(path, permissions)
}

#[test]
fn token_verification_is_constant_time_and_consumable() {
    let gate = SetupGate::from_token("setup-secret");
    assert!(gate.is_configured());
    assert!(!gate.verify(None));
    assert!(!gate.verify(Some("wrong-secret")));
    assert!(!gate.verify(Some("   ")));
    assert!(gate.verify(Some("setup-secret")));

    gate.consume();
    assert!(!gate.is_configured());
    assert!(!gate.verify(Some("setup-secret")));
}

#[test]
fn no_token_configured_fails_closed() {
    let gate = SetupGate::load(None, None).expect("unconfigured gate loads");
    assert!(!gate.is_configured());
    assert!(!gate.verify(Some("anything")));
}

#[cfg(unix)]
#[test]
fn token_file_must_be_mode_0600() {
    let dir = tempfile::tempdir().expect("tempdir");
    let insecure = dir.path().join("insecure.token");
    write_mode(&insecure, "setup-secret", 0o644).expect("write insecure token");
    let error = SetupGate::from_file(&insecure).expect_err("0644 token file must be refused");
    assert!(error.to_string().contains("insecure_init_token"));

    let secure = dir.path().join("secure.token");
    write_mode(&secure, "setup-secret", 0o600).expect("write secure token");
    let gate = SetupGate::from_file(&secure).expect("0600 token file loads");
    assert!(gate.verify(Some("setup-secret")));
    gate.consume();
    assert!(!secure.exists(), "consumed token file must be removed");
}

#[cfg(unix)]
#[test]
fn empty_token_file_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("empty.token");
    write_mode(&path, "", 0o600).expect("write empty token");
    let error = SetupGate::from_file(&path).expect_err("empty token file must be refused");
    assert!(error.to_string().contains("empty_init_token"));
}

#[test]
fn json_credential_requires_supported_fields() {
    let error = super::super::passkey_store::PasskeyCredential::from_json("not-json")
        .expect_err("malformed credential JSON must be refused");
    assert_eq!(error.code, "invalid_passkey_credential");
}
