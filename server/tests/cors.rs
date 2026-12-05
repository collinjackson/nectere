//! CORS for a web app hosted elsewhere: only origins in NECTERE_WEB_ORIGINS, only on the API, never on
//! the sign-in pages; Chrome's private-network preflight is answered.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn only_listed_web_apps_may_call_the_api() {
    let port = 18910;
    let base = format!("http://127.0.0.1:{port}");
    let _srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("NECTERE_WEB_ORIGINS", "https://app.example, https://other.example/")
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(5)).build().unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let allow = |r: &reqwest::blocking::Response| {
        r.headers().get("access-control-allow-origin").map(|v| v.to_str().unwrap().to_string())
    };

    // Preflight from a listed app, reaching a server on the person's network.
    let pre = http
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/devices"))
        .header("origin", "https://app.example")
        .header("access-control-request-method", "GET")
        .header("access-control-request-headers", "authorization")
        .header("access-control-request-private-network", "true")
        .send()
        .unwrap();
    assert_eq!(pre.status(), 204);
    assert_eq!(allow(&pre).as_deref(), Some("https://app.example"));
    assert_eq!(pre.headers()["access-control-allow-private-network"], "true");
    assert!(pre.headers()["access-control-allow-headers"].to_str().unwrap().contains("authorization"));

    // A real request: the listed origin is echoed; a trailing slash in the setting does not matter.
    let r = http.get(format!("{base}/v1/devices")).header("origin", "https://other.example").send().unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(allow(&r).as_deref(), Some("https://other.example"));

    // Anyone else: no CORS headers.
    let r = http.get(format!("{base}/v1/devices")).header("origin", "https://evil.example").send().unwrap();
    assert_eq!(allow(&r), None);
    let pre = http
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/devices"))
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "GET")
        .send()
        .unwrap();
    assert_eq!(allow(&pre), None);

    // The sign-in pages are never opened to another origin.
    for path in ["/device", "/device/passkey/begin"] {
        let r = http.get(format!("{base}{path}")).header("origin", "https://app.example").send().unwrap();
        assert_eq!(allow(&r), None, "{path}");
    }
}
