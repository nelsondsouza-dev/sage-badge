use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn badge_serve_wires_auth_callback_and_exits_cleanly_on_sigint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("badge.db");
    let child = Command::new(env!("CARGO_BIN_EXE_badge"))
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--db",
            db.to_str().expect("utf-8"),
            "--owner-login",
            "owner@example.com",
            "--auth-callback",
            "https://board.example/web/badge-callback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn badge serve");
    let mut guard = ChildGuard(child);
    let pid = guard.0.id();
    let stdout = guard.0.stdout.take().expect("stdout pipe");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read listening line");
    let addr = line
        .trim()
        .strip_prefix("badge server listening on http://")
        .expect("listening prefix");

    let client = reqwest::Client::new();
    let allowed = client
        .get(format!(
            "http://{addr}/web/authorize?door=commons&return_to=https://board.example/web/badge-callback&state=s1"
        ))
        .send()
        .await
        .expect("allowed authorize");
    assert_eq!(allowed.status(), 200);

    let disallowed = client
        .get(format!(
            "http://{addr}/web/authorize?door=commons&return_to=https://evil.example/cb&state=s1"
        ))
        .send()
        .await
        .expect("disallowed authorize");
    assert_eq!(disallowed.status(), 403);

    let sig = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("send sigint");
    assert!(sig.success());
    let status = guard.0.wait().expect("wait badge serve");
    assert!(status.success(), "expected clean exit, got {status}");
}
