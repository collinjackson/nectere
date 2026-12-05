//! End-to-end: spawn the real `nectere-server` binary and drive the core flows over HTTP with
//! `nectere-client` (our own client). Hermetic — no network, no external binaries. The `nexus`-CLI
//! interop runs as a separate CI job (`.github/workflows/interop.yml`).

use nectere_client::Client;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Kills the child server when the test ends.
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn spawn(port: u16) -> Server {
    let child = Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
        .env("PORT", port.to_string())
        .env("BIND", "127.0.0.1")
        .env("PUBLIC_URL", format!("http://127.0.0.1:{port}"))
        .env("NECTERE_AUTO_APPROVE", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nectere-server");
    Server(child)
}

#[tokio::test]
async fn device_login_then_list_devices() {
    let port = 18799;
    let base = format!("http://127.0.0.1:{port}");
    let _srv = spawn(port);
    let client = Client::new(&base);

    // Readiness: retry the first call until the server answers.
    let mut auth = None;
    for _ in 0..50 {
        if let Ok(d) = client.start_device_login("ci-test").await {
            auth = Some(d);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let auth = auth.expect("server did not come up");
    assert!(!auth.user_code.is_empty(), "a user_code is issued");

    // Auto-approve is on, so the poll returns a token.
    let token = client
        .poll_token(&auth.device_code, auth.interval, auth.expires_in)
        .await
        .expect("token granted")
        .access_token;
    assert!(!token.is_empty(), "a non-empty access token");

    // whoami with the token.
    let who = Client::new(&base)
        .with_token(token.clone())
        .whoami()
        .await
        .expect("whoami");
    assert_eq!(who.kind, "person");
    assert_eq!(who.email.as_deref(), Some("you@localhost"));

    // Device directory: empty, and trust is the secure "approvals" mode.
    let devices = Client::new(&base)
        .with_token(token)
        .list_devices()
        .await
        .expect("devices");
    assert_eq!(devices.trust, "approvals");
    assert!(devices.devices.is_empty());
}
