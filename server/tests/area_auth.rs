//! Auth area: personal API keys, logout, scoped-key revocation, and approving a `nexus auth login`
//! from a signed-in app (`server/src/areas/auth.rs`).

mod common;
use common::{assert_conforms, contract, Checker, Server};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::time::Duration;

fn whoami(c: &mut Checker, token: &str) -> u16 {
    let saved = c.token.replace(token.to_string());
    let (status, _) = c.call("get", "/v1/auth/whoami", "/v1/auth/whoami", None);
    c.token = saved;
    status
}

#[test]
fn api_keys_list_create_page_and_revoke() {
    let (_srv, mut c) = common::start(18850);
    // A fresh account from sign-up: its only token is the sign-up API key.
    let signup = common::sign_up(&mut c, "keys");
    c.token = Some(signup.clone());

    // Signed out: refused.
    c.token = None;
    let (status, _) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    assert_eq!(status, 401);
    let (status, _) = c.call("post", "/v1/auth/tokens", "/v1/auth/tokens", Some(json!({ "label": "x" })));
    assert_eq!(status, 401);
    c.token = Some(signup.clone());

    // The sign-up key is listed, as the caller's, without its secret.
    let (status, list) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    assert_eq!(status, 200);
    let tokens = list["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0]["kind"], "api");
    assert_eq!(tokens[0]["current"], true);
    assert_eq!(tokens[0]["prefix"], &signup[..7]);
    assert!(!list.to_string().contains(&signup), "a listing never holds a token");
    let (status, all) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens?all=1", None);
    assert_eq!((status, all["tokens"].as_array().unwrap().len()), (200, 1));
    let (status, _) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens?all=yes", None);
    assert_eq!(status, 400);

    // Create: a label is required; the key is in this answer only, and works.
    let (status, _) = c.call("post", "/v1/auth/tokens", "/v1/auth/tokens", Some(json!({})));
    assert_eq!(status, 400);
    let (status, _) = c.call("post", "/v1/auth/tokens", "/v1/auth/tokens", Some(json!({ "label": "   " })));
    assert_eq!(status, 400);
    let (status, ci) = c.call("post", "/v1/auth/tokens", "/v1/auth/tokens", Some(json!({ "label": "CI deploys" })));
    assert_eq!(status, 201);
    let ci_token = ci["token"].as_str().unwrap().to_string();
    let ci_id = ci["id"].as_str().unwrap().to_string();
    assert!(ci_token.starts_with("nx_"));
    assert_eq!((ci["kind"].as_str(), ci["label"].as_str()), (Some("api"), Some("CI deploys")));
    assert_eq!(whoami(&mut c, &ci_token), 200);
    std::thread::sleep(Duration::from_millis(5));
    let (_, laptop) = c.call("post", "/v1/auth/tokens", "/v1/auth/tokens", Some(json!({ "label": "laptop" })));
    let laptop_id = laptop["id"].as_str().unwrap().to_string();

    // Newest first, and pages.
    let (_, list) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    let ids: Vec<&str> = list["tokens"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(&ids[..2], &[laptop_id.as_str(), ci_id.as_str()]);
    assert!(list.get("nextCursor").is_none());
    let (_, p1) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens?limit=2", None);
    assert_eq!(p1["tokens"].as_array().unwrap().len(), 2);
    let cursor = p1["nextCursor"].as_str().expect("a next page").to_string();
    let (_, p2) = c.call("get", "/v1/auth/tokens", &format!("/v1/auth/tokens?limit=2&cursor={cursor}"), None);
    assert_eq!(p2["tokens"].as_array().unwrap().len(), 1);
    assert!(p2.get("nextCursor").is_none());
    let (status, bad) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens?cursor=key_gone", None);
    assert_eq!((status, bad["error"]["code"].as_str()), (400, Some("invalid_cursor")));
    let (status, _) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens?limit=0", None);
    assert_eq!(status, 400);

    // Revoke: the key stops working at once; a repeat or an unknown id is 404.
    let (status, revoked) = c.call("delete", "/v1/auth/tokens/{id}", &format!("/v1/auth/tokens/{ci_id}"), None);
    assert_eq!((status, &revoked), (200, &json!({ "revoked": true })));
    assert_eq!(whoami(&mut c, &ci_token), 401);
    let (status, _) = c.call("delete", "/v1/auth/tokens/{id}", &format!("/v1/auth/tokens/{ci_id}"), None);
    assert_eq!(status, 404);
    let (_, list) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    assert!(!list.to_string().contains(&ci_id));

    // Logout revokes the calling token only.
    let laptop_token = laptop["token"].as_str().unwrap().to_string();
    c.token = Some(laptop_token.clone());
    let (status, out) = c.call("post", "/v1/auth/logout", "/v1/auth/logout", Some(json!({})));
    assert_eq!((status, out["revoked"].as_bool()), (200, Some(true)));
    assert_eq!(whoami(&mut c, &laptop_token), 401);
    let (status, _) = c.call("post", "/v1/auth/logout", "/v1/auth/logout", Some(json!({})));
    assert_eq!(status, 401);
    c.token = Some(signup.clone());
    assert_eq!(whoami(&mut c, &signup), 200);

    // A token minted by device sign-in is listed as a CLI sign-in.
    let (_, da) = c.call("post", "/v1/auth/device", "/v1/auth/device", Some(json!({ "client_id": "t" })));
    let (_, tok) = c.call(
        "post",
        "/v1/auth/token",
        "/v1/auth/token",
        Some(json!({ "device_code": da["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code" })),
    );
    let cli = tok["access_token"].as_str().unwrap().to_string();
    // The test server approves device sign-ins as its owner: the token is the owner's, so this
    // account's list does not show it, and the owner's does.
    let (_, list) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    assert!(!list["tokens"].as_array().unwrap().iter().any(|t| t["prefix"] == cli[..7]), "{list}");
    let mine = c.token.replace(cli.clone());
    let (_, list) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    let ours = list["tokens"].as_array().unwrap().iter().find(|t| t["prefix"] == cli[..7]).cloned();
    assert_eq!(ours.as_ref().map(|t| t["kind"].clone()), Some(json!("cli")), "{list}");
    c.token = mine;

    // The iPhone app's sign-in through Nexus UI is not implemented.
    let (status, body) = c.call(
        "post",
        "/v1/auth/authorize",
        "/v1/auth/authorize",
        Some(json!({ "codeChallenge": "x", "codeChallengeMethod": "S256", "redirectUri": "xyz.nexus.app:/auth" })),
    );
    assert_eq!(status, 404);
    assert!(body["error"]["message"].as_str().unwrap().starts_with("not implemented"));
    assert_conforms(&c);
}

#[test]
fn scoped_key_revocations_are_recorded_once() {
    let (_srv, mut c) = common::start(18851);
    let path = "/v1/auth/scoped-keys/revoke";
    for bad in [json!({}), json!({ "id": "nxs_secret" }), json!({ "id": "scoped:wiki/smk_x" }), json!({ "id": "smk_" })] {
        let (status, body) = c.call("post", path, path, Some(bad));
        assert_eq!((status, body["error"]["code"].as_str()), (400, Some("invalid_scoped_key")));
    }
    let (status, dry) = c.call("post", path, path, Some(json!({ "id": "smk_R8tK2wQx5Lmb", "dryRun": true })));
    assert_eq!(status, 200);
    assert_eq!((dry["already"].as_bool(), dry["dryRun"].as_bool(), &dry["revokedAt"]), (Some(false), Some(true), &Value::Null));
    let (_, first) = c.call("post", path, path, Some(json!({ "id": "scoped:wiki/run/smk_R8tK2wQx5Lmb", "reason": "leaked" })));
    assert_eq!(first["id"], "smk_R8tK2wQx5Lmb");
    assert_eq!(first["keyId"], "scoped:wiki/run/smk_R8tK2wQx5Lmb");
    assert_eq!(first["already"], false);
    assert!(first["revokedAt"].is_string());
    let (_, again) = c.call("post", path, path, Some(json!({ "id": "smk_R8tK2wQx5Lmb" })));
    assert_eq!(again["already"], true);
    assert_eq!(again["revokedAt"], first["revokedAt"]);
    assert!(again.get("keyId").is_none());
    c.token = None;
    let (status, _) = c.call("post", path, path, Some(json!({ "id": "smk_abc" })));
    assert_eq!(status, 401);
    assert_conforms(&c);
}

/// A server that does not approve sign-ins by itself.
fn start_manual(port: u16) -> (Server, Checker) {
    let base = format!("http://127.0.0.1:{port}");
    let srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("PUBLIC_URL", &base)
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .env("NECTERE_OPEN_SIGNUP", "1")
            .env("NECTERE_OWNER_TOKEN", "owner-token-for-tests")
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
    let mut c = Checker { spec: contract(), http, base, token: None, failures: vec![], checked: 0 };
    let (_, signup) = c.call("post", "/v1/tenants", "/v1/tenants", Some(json!({ "name": "Test" })));
    c.token = Some(signup["apiKey"].as_str().unwrap().to_string());
    (srv, c)
}

/// Starts a `nexus auth login`; returns (device_code, user_code).
fn start_login(c: &mut Checker) -> (String, String) {
    let (_, da) = c.call("post", "/v1/auth/device", "/v1/auth/device", Some(json!({ "client_id": "t" })));
    (da["device_code"].as_str().unwrap().to_string(), da["user_code"].as_str().unwrap().to_string())
}

fn poll(c: &mut Checker, device_code: &str) -> (u16, Value) {
    c.call(
        "post",
        "/v1/auth/token",
        "/v1/auth/token",
        Some(json!({ "device_code": device_code, "grant_type": "urn:ietf:params:oauth:grant-type:device_code" })),
    )
}

#[test]
fn a_signed_in_app_approves_or_denies_a_cli_login_once() {
    let (_srv, mut c) = start_manual(18852);
    let (device_code, code) = start_login(&mut c);
    let (status, p) = poll(&mut c, &device_code);
    assert_eq!((status, p["error"]["code"].as_str()), (400, Some("authorization_pending")));

    // Looking up and approving need a signed-in caller.
    let owner = c.token.take();
    let (status, _) = c.call("get", "/v1/auth/device/{code}", &format!("/v1/auth/device/{code}"), None);
    assert_eq!(status, 401);
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code })));
    assert_eq!(status, 401);
    c.token = Some("not-a-token".into());
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code })));
    assert_eq!(status, 401);
    c.token = owner;
    let (status, p) = poll(&mut c, &device_code);
    assert_eq!((status, p["error"]["code"].as_str()), (400, Some("authorization_pending")));

    // Look it up, as typed with a dash and in lower case too.
    let (status, found) = c.call("get", "/v1/auth/device/{code}", &format!("/v1/auth/device/{code}"), None);
    assert_eq!(status, 200);
    assert_eq!(found["userCode"], code.as_str());
    assert!(found["createdAt"].as_str().unwrap() < found["expiresAt"].as_str().unwrap());
    let typed = format!("{}-{}", code[..4].to_lowercase(), &code[4..]);
    let (status, _) = c.call("get", "/v1/auth/device/{code}", &format!("/v1/auth/device/{typed}"), None);
    assert_eq!(status, 200);
    let (status, _) = c.call("get", "/v1/auth/device/{code}", "/v1/auth/device/NOPE-NOPE", None);
    assert_eq!(status, 404);
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({})));
    assert_eq!(status, 400);
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code, "approve": "yes" })));
    assert_eq!(status, 400);

    // Approve: the CLI gets its token, which works; the code is used up.
    let (status, ok) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": typed, "approve": true })));
    assert_eq!((status, &ok), (200, &json!({ "approved": true })));
    let (status, tok) = poll(&mut c, &device_code);
    assert_eq!(status, 200);
    let cli = tok["access_token"].as_str().unwrap().to_string();
    assert_eq!(whoami(&mut c, &cli), 200);
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code })));
    assert_eq!(status, 404, "a code approves once");
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code, "approve": false })));
    assert_eq!(status, 404, "an approved code cannot be denied afterwards");
    let (status, _) = c.call("get", "/v1/auth/device/{code}", &format!("/v1/auth/device/{code}"), None);
    assert_eq!(status, 404);
    // The owner-token page agrees: the code is gone.
    let page = c
        .http
        .post(format!("{}/device/approve", c.base))
        .form(&[("user_code", code.as_str()), ("owner_token", "owner-token-for-tests")])
        .send()
        .unwrap();
    assert_eq!(page.status().as_u16(), 404);

    // Deny: the CLI hears access_denied, and the code cannot be approved afterwards.
    let (device_code, code) = start_login(&mut c);
    let (status, no) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code, "approve": false })));
    assert_eq!((status, &no), (200, &json!({ "approved": false })));
    let (status, p) = poll(&mut c, &device_code);
    assert_eq!((status, p["error"]["code"].as_str()), (400, Some("access_denied")));
    let (status, _) = c.call("post", "/v1/auth/device/approve", "/v1/auth/device/approve", Some(json!({ "userCode": code })));
    assert_eq!(status, 404);
    let (status, p) = poll(&mut c, &device_code);
    assert_eq!((status, p["error"]["code"].as_str()), (400, Some("access_denied")));
    assert_conforms(&c);
}
