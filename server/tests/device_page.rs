//! The `/device` sign-in approval page: it needs the owner token, approves a code once, never
//! echoes markup from the link, and sends headers that stop framing and scripts.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

const OWNER: &str = "correct-horse-battery";

#[test]
fn approving_a_sign_in_needs_the_owner_token() {
    let port = 18802;
    let base = format!("http://127.0.0.1:{port}");
    let _srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("NECTERE_OWNER_TOKEN", OWNER)
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn nectere-server"),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(5)).build().unwrap();
    let mut started = None;
    for _ in 0..100 {
        if let Ok(r) = http.post(format!("{base}/v1/auth/device")).json(&serde_json::json!({})).send() {
            started = Some(r.json::<serde_json::Value>().unwrap());
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let started = started.expect("server up");
    let user_code = started["user_code"].as_str().unwrap().to_string();
    let device_code = started["device_code"].as_str().unwrap().to_string();
    let poll = || {
        http.post(format!("{base}/v1/auth/token"))
            .json(&serde_json::json!({ "device_code": device_code, "grant_type": "urn:ietf:params:oauth:grant-type:device_code" }))
            .send()
            .unwrap()
    };

    // The link's code never reaches the page as markup.
    let page = http.get(format!("{base}/device?code=%3Cscript%3Ealert(1)%3C/script%3E")).send().unwrap();
    let csp = page.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("default-src 'none'"), "{csp}");
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    let html = page.text().unwrap();
    assert!(!html.contains("alert(1)") && !html.contains("<script>"), "nothing from the link reaches the page: {html}");

    // Without the owner token: refused, and the sign-in stays pending.
    let form = |token: &str| [("user_code", user_code.clone()), ("owner_token", token.to_string())];
    let r = http.post(format!("{base}/device/approve")).form(&form("")).send().unwrap();
    assert_eq!(r.status(), 403);
    let r = http.post(format!("{base}/device/approve")).form(&form("correct-horse-batterz")).send().unwrap();
    assert_eq!(r.status(), 403);
    let pending: serde_json::Value = poll().json().unwrap();
    assert_eq!(pending["error"]["code"], "authorization_pending");

    // With it: approved, and the CLI's poll gets a token.
    let r = http.post(format!("{base}/device/approve")).form(&form(OWNER)).send().unwrap();
    assert_eq!(r.status(), 200);
    let granted: serde_json::Value = poll().json().unwrap();
    assert!(granted["access_token"].is_string(), "{granted}");

    // A code approves once.
    let r = http.post(format!("{base}/device/approve")).form(&form(OWNER)).send().unwrap();
    assert_eq!(r.status(), 404);

    // The web app's pages get the strict CSP; API answers do not need it.
    let page = http.get(format!("{base}/")).send().unwrap();
    let csp = page.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval'") && csp.contains("frame-ancestors 'none'"), "{csp}");
    let script_src = csp.split(';').find(|d| d.trim().starts_with("script-src")).unwrap();
    assert!(!script_src.contains("unsafe-inline"), "inline scripts must not run: {csp}");
    let api = http.get(format!("{base}/v1/devices")).send().unwrap();
    assert!(api.headers().get("content-security-policy").is_none());

    // Sign-up is closed unless NECTERE_OPEN_SIGNUP is set.
    let r = http.post(format!("{base}/v1/tenants")).json(&serde_json::json!({ "name": "x" })).send().unwrap();
    assert_eq!(r.status(), 403);
}
