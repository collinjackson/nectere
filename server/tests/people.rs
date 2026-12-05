//! People: the owner invites; an invitee makes an account and signs in on `/device` with a login and
//! password; wrong passwords lock the login; only the owner manages accounts; removing a member ends
//! its tokens and deletes its file.

use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const OWNER_TOKEN: &str = "owner-token-for-tests";

struct Server {
    child: Child,
    base: String,
    http: reqwest::blocking::Client,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(port: u16, data: &str) -> Server {
    let base = format!("http://127.0.0.1:{port}");
    let child = Command::new(env!("CARGO_BIN_EXE_nectere-server"))
        .env("NECTERE_DATA", data)
        .env("PORT", port.to_string())
        .env("BIND", "127.0.0.1")
        .env("PUBLIC_URL", &base)
        .env("NECTERE_OWNER_TOKEN", OWNER_TOKEN)
        .env("NECTERE_WEB_DIR", "/nonexistent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let http = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Server { child, base, http }
}

impl Server {
    /// The device flow, approved on `/device` with `form`; the token, or the page's status.
    fn sign_in(&self, form: &[(&str, &str)]) -> Result<String, u16> {
        let da: Value = self.http.post(format!("{}/v1/auth/device", self.base)).json(&json!({})).send().unwrap().json().unwrap();
        let code = da["user_code"].as_str().unwrap().to_string();
        let mut fields: Vec<(&str, &str)> = vec![("user_code", code.as_str())];
        fields.extend_from_slice(form);
        let page = self.http.post(format!("{}/device/approve", self.base)).form(&fields).send().unwrap();
        if page.status() != 200 {
            return Err(page.status().as_u16());
        }
        let tok: Value = self
            .http
            .post(format!("{}/v1/auth/token", self.base))
            .json(&json!({ "device_code": da["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        Ok(tok["access_token"].as_str().expect("token").to_string())
    }

    fn api(&self, method: reqwest::Method, token: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut r = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(token);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.json().unwrap_or(Value::Null))
    }

    fn invite(&self, owner: &str) -> String {
        let (st, inv) = self.api(reqwest::Method::POST, owner, "/nectere/v1/invites", None);
        assert_eq!(st, 201, "{inv}");
        let url = inv["url"].as_str().unwrap().to_string();
        assert!(url.starts_with(&format!("{}/invite/", self.base)), "{url}");
        url
    }

    fn redeem(&self, url: &str, login: &str, password: &str, again: &str) -> (u16, String) {
        let r = self
            .http
            .post(url)
            .form(&[("name", "Ana"), ("login", login), ("password", password), ("password2", again)])
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    }
}

#[test]
fn an_invited_person_makes_an_account_and_signs_in() {
    let srv = start(18890, ":memory:");
    let owner = srv.sign_in(&[("owner_token", OWNER_TOKEN)]).expect("owner signs in");
    let url = srv.invite(&owner);

    // The page shows while the invite is open; its form refuses bad input and escapes what it echoes.
    assert_eq!(srv.http.get(&url).send().unwrap().status(), 200);
    let (st, _) = srv.redeem(&url, "ana", "long enough pw", "different pw!!");
    assert_eq!(st, 400);
    let (st, _) = srv.redeem(&url, "ana", "short", "short");
    assert_eq!(st, 400);
    let (st, html) = srv.redeem(&url, "<script>x</script>", "long enough pw", "long enough pw");
    assert_eq!(st, 400);
    assert!(!html.contains("<script>"), "the login is escaped: {html}");
    let (st, _) = srv.redeem(&url, "owner", "long enough pw", "long enough pw");
    assert_eq!(st, 400, "the owner's login is taken");
    let (st, html) = srv.redeem(&url, "ana", "long enough pw", "long enough pw");
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("<b>ana</b>"));
    // An invite works once.
    assert_eq!(srv.http.get(&url).send().unwrap().status(), 404);
    let (st, _) = srv.redeem(&url, "ana2", "long enough pw", "long enough pw");
    assert_eq!(st, 400);

    // Ana signs in with her login and password, as herself.
    let ana = srv.sign_in(&[("login", "ana"), ("password", "long enough pw")]).expect("ana signs in");
    let (_, me) = srv.api(reqwest::Method::GET, &ana, "/v1/auth/whoami", None);
    assert_ne!(me["userId"], "local-user");
    let (_, owner_me) = srv.api(reqwest::Method::GET, &owner, "/v1/auth/whoami", None);
    assert_eq!(owner_me["userId"], "local-user");

    // Wrong passwords: refused; five in a row lock the login, even for the right password.
    assert_eq!(srv.sign_in(&[("login", "ana"), ("password", "wrong password")]), Err(403));
    assert_eq!(srv.sign_in(&[("login", "nobody"), ("password", "whatever pw")]), Err(403));
    for _ in 0..4 {
        assert_eq!(srv.sign_in(&[("login", "ana"), ("password", "wrong password")]), Err(403));
    }
    assert_eq!(srv.sign_in(&[("login", "ana"), ("password", "long enough pw")]), Err(403), "locked");
    // Nothing at all: refused.
    assert_eq!(srv.sign_in(&[]), Err(403));

    // She can change her own password (the lock is per login, so test with the owner's).
    let (st, _) = srv.api(reqwest::Method::PUT, &ana, "/nectere/v1/password", Some(json!({ "password": "short" })));
    assert_eq!(st, 400);
    let (st, _) = srv.api(reqwest::Method::PUT, &owner, "/nectere/v1/password", Some(json!({ "password": "owner password!" })));
    assert_eq!(st, 204);
    assert!(srv.sign_in(&[("login", "owner"), ("password", "owner password!")]).is_ok());
}

#[test]
fn only_the_owner_manages_accounts_and_removing_one_ends_it() {
    let dir = std::env::temp_dir().join(format!("nectere-people-{}", uuid::Uuid::new_v4()));
    let data = dir.join("server.db");
    let srv = start(18891, data.to_str().unwrap());
    let owner = srv.sign_in(&[("owner_token", OWNER_TOKEN)]).unwrap();
    let url = srv.invite(&owner);
    assert_eq!(srv.redeem(&url, "ana", "long enough pw", "long enough pw").0, 200);
    let ana = srv.sign_in(&[("login", "ana"), ("password", "long enough pw")]).unwrap();

    // A member cannot invite, list or remove.
    assert_eq!(srv.api(reqwest::Method::POST, &ana, "/nectere/v1/invites", None).0, 403);
    assert_eq!(srv.api(reqwest::Method::GET, &ana, "/nectere/v1/accounts", None).0, 403);
    assert_eq!(srv.api(reqwest::Method::DELETE, &ana, "/nectere/v1/accounts/local-user", None).0, 403);
    assert_eq!(srv.api(reqwest::Method::GET, "nope", "/nectere/v1/accounts", None).0, 401);

    // The owner sees both, and never removes themself.
    let (st, list) = srv.api(reqwest::Method::GET, &owner, "/nectere/v1/accounts", None);
    assert_eq!(st, 200);
    let accounts = list["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 2);
    let ana_id = accounts.iter().find(|a| a["login"] == "ana").unwrap()["id"].as_str().unwrap().to_string();
    assert!(accounts.iter().all(|a| !a.to_string().contains("argon2")), "no password hash is listed");
    assert_eq!(srv.api(reqwest::Method::DELETE, &owner, "/nectere/v1/accounts/local-user", None).0, 409);

    // Ana stores something, so she has a file.
    let (st, _) = srv.api(reqwest::Method::PUT, &ana, "/v1/orgs/settings", Some(json!({ "sessionContent": "never" })));
    assert_eq!(st, 200);
    let file = dir.join("accounts").join(format!("{ana_id}.db"));
    assert!(file.is_file());

    // Removing her ends her token, deletes her file, and frees nothing of the owner's.
    assert_eq!(srv.api(reqwest::Method::DELETE, &owner, &format!("/nectere/v1/accounts/{ana_id}"), None).0, 204);
    assert_eq!(srv.api(reqwest::Method::GET, &ana, "/v1/auth/whoami", None).0, 401);
    assert!(!file.exists(), "her file is gone");
    assert_eq!(srv.sign_in(&[("login", "ana"), ("password", "long enough pw")]), Err(403));
    assert_eq!(srv.api(reqwest::Method::DELETE, &owner, &format!("/nectere/v1/accounts/{ana_id}"), None).0, 404);
    assert_eq!(srv.api(reqwest::Method::GET, &owner, "/v1/auth/whoami", None).0, 200);
    drop(srv);
    let _ = std::fs::remove_dir_all(&dir);
}
