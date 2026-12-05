//! Rate limits per client address (src/limits.rs), as a server behind a proxy sees them.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn spawn(port: u16) -> (Server, reqwest::blocking::Client, String) {
    let base = format!("http://127.0.0.1:{port}");
    let srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("PUBLIC_URL", &base)
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .env("NECTERE_TRUST_PROXY", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn nectere-server"),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    (srv, http, base)
}

fn start_sign_in(http: &reqwest::blocking::Client, base: &str, from: Option<&str>) -> reqwest::blocking::Response {
    let mut req = http.post(format!("{base}/v1/auth/device")).json(&serde_json::json!({ "client_id": "test" }));
    if let Some(ip) = from {
        // A proxy appends the client's address; whatever the client sent comes before it.
        req = req.header("x-forwarded-for", format!("10.9.9.9, {ip}"));
    }
    req.send().unwrap()
}

#[test]
fn sign_in_attempts_are_limited_per_address() {
    let (_srv, http, base) = spawn(18890);

    for i in 0..20 {
        assert_eq!(start_sign_in(&http, &base, Some("203.0.113.7")).status(), 200, "attempt {i}");
    }
    let over = start_sign_in(&http, &base, Some("203.0.113.7"));
    assert_eq!(over.status(), 429);
    let wait: u64 = over.headers()["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=20).contains(&wait), "Retry-After {wait}");
    let body: serde_json::Value = over.json().unwrap();
    assert_eq!(body["error"]["code"], "rate_limited");

    // Another address has its own allowance, and what a client puts first in the header is ignored.
    assert_eq!(start_sign_in(&http, &base, Some("203.0.113.8")).status(), 200);
    // Signed-in reads from the limited address still work: they have their own, larger allowance.
    assert_eq!(
        http.get(format!("{base}/readyz")).header("x-forwarded-for", "203.0.113.7").send().unwrap().status(),
        200
    );
    // This machine (loopback, no proxy header) is never limited.
    for _ in 0..30 {
        assert_eq!(start_sign_in(&http, &base, None).status(), 200);
    }
}

#[test]
fn an_accounts_synced_threads_are_capped() {
    let port = 18891;
    let base = format!("http://127.0.0.1:{port}");
    let _srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("PUBLIC_URL", &base)
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .env("NECTERE_AUTO_APPROVE", "1")
            .env("NECTERE_SESSION_STORE_MB", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn nectere-server"),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let start: serde_json::Value =
        http.post(format!("{base}/v1/auth/device")).json(&serde_json::json!({})).send().unwrap().json().unwrap();
    let token: serde_json::Value = http
        .post(format!("{base}/v1/auth/token"))
        .json(&serde_json::json!({ "device_code": start["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code" }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let token = token["access_token"].as_str().unwrap().to_string();

    // 64 KiB events: the 16th would pass 1 MiB.
    let big = "x".repeat(64 * 1024);
    let thread = "0190f2a0-0000-7000-8000-000000000001";
    let post = |seq: i64| {
        http.post(format!("{base}/v1/threads/{thread}/events"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "events": [{ "seq": seq, "at": 1, "agent": "claude", "kind": "text", "text": big }] }))
            .send()
            .unwrap()
    };
    let mut seq = 0;
    loop {
        let r = post(seq);
        if r.status() == 413 {
            let body: serde_json::Value = r.json().unwrap();
            assert_eq!(body["error"]["code"], "session_store_full");
            break;
        }
        assert_eq!(r.status(), 200, "event {seq}");
        seq += 1;
        assert!(seq < 40, "the store never filled");
    }
    assert!((14..=16).contains(&seq), "filled after {seq} events");

    // A new thread is refused too, and is not left behind empty.
    let other = "0190f2a0-0000-7000-8000-000000000002";
    let r = http
        .post(format!("{base}/v1/threads/{other}/events"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "events": [{ "seq": 0, "at": 1, "agent": "claude", "kind": "text", "text": big }] }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 413);
    let list: serde_json::Value = http.get(format!("{base}/v1/threads")).bearer_auth(&token).send().unwrap().json().unwrap();
    assert_eq!(list["threads"].as_array().unwrap().len(), 1);
}
