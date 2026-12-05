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
