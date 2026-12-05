//! Accounts: each account's devices, sessions, settings and tokens are its own; a database from
//! before accounts becomes the owner's; a member's state survives a restart from its own file.

mod common;

use base64::Engine;
use common::{Checker, B64};
use nectere_crypto::e2e::{self, DeviceKey};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::time::Duration;

fn as_token(c: &mut Checker, token: &str) -> Option<String> {
    c.token.replace(token.to_string())
}

fn whoami(c: &mut Checker) -> Value {
    c.call("get", "/v1/auth/whoami", "/v1/auth/whoami", None).1
}

/// A thread with one sealed event, keyed for `dev`.
fn thread_for(c: &mut Checker, dev: (&str, &DeviceKey)) -> String {
    let thread = uuid::Uuid::new_v4().hyphenated().to_string();
    let content = e2e::ContentKey::generate(0);
    let locked = content.lock_for(&thread, dev.0, &dev.1.encryption_key()).unwrap();
    let sig = dev.1.sign(&e2e::thread_key_message(&thread, 0, dev.0, &locked).unwrap());
    let (st, _) = c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("/v1/threads/{thread}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": dev.0, "keys": [{ "deviceId": dev.0, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] })),
    );
    assert_eq!(st, 200);
    let sealed = content.seal_event(&thread, 0, b"secret").unwrap();
    let (st, _) = c.call(
        "post",
        "/v1/threads/{threadId}/events",
        &format!("/v1/threads/{thread}/events"),
        Some(json!({ "events": [{ "seq": 0, "at": 1, "agent": "claude", "keyVersion": 1, "sealed": B64.encode(&sealed) }] })),
    );
    assert_eq!(st, 200);
    thread
}

#[test]
fn accounts_are_isolated() {
    let (_srv, mut c) = common::start(18880);
    let owner = c.token.clone().unwrap();
    let ana = common::sign_up(&mut c, "ana");

    // Different people, different organizations.
    let me_owner = whoami(&mut c);
    as_token(&mut c, &ana);
    let me_ana = whoami(&mut c);
    assert_eq!(me_owner["userId"], "local-user");
    assert_ne!(me_ana["userId"], me_owner["userId"]);
    assert_ne!(me_ana["tenantId"], me_owner["tenantId"]);

    // Each account has its own trust root: Ana's first device is trusted, not pending under the owner's.
    as_token(&mut c, &owner);
    let (owner_dev, owner_key) = common::device(&mut c, "owner laptop");
    let owner_thread = thread_for(&mut c, (&owner_dev, &owner_key));
    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "sessionContent": "never" })));
    c.call("post", "/v1/agents/sessions", "/v1/agents/sessions", Some(json!({ "agent": "claude" })));

    as_token(&mut c, &ana);
    let (ana_dev, ana_key) = common::device(&mut c, "ana laptop");
    let (_, list) = c.call("get", "/v1/devices", "/v1/devices", None);
    let devices = list["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1, "Ana sees only her own device: {list}");
    assert_eq!(devices[0]["id"], ana_dev.as_str());
    assert_eq!(devices[0]["state"], "trusted");

    // Nothing of the owner's is in Ana's reach.
    let (_, threads) = c.call("get", "/v1/threads", "/v1/threads", None);
    assert_eq!(threads["threads"], json!([]));
    let (st, _) = c.call("get", "/v1/threads/{threadId}/events", &format!("/v1/threads/{owner_thread}/events?after=-1"), None);
    assert_eq!(st, 404);
    let (st, _) = c.call("get", "/v1/threads/{threadId}/keys", &format!("/v1/threads/{owner_thread}/keys?device={owner_dev}"), None);
    assert_eq!(st, 404);
    let (st, _) = c.call("delete", "/v1/threads/{threadId}", &format!("/v1/threads/{owner_thread}"), None);
    assert_eq!(st, 404);
    let (_, sessions) = c.call("get", "/v1/agents/sessions", "/v1/agents/sessions", None);
    assert_eq!(sessions["sessions"], json!([]));
    let (_, settings) = c.call("get", "/v1/orgs/settings", "/v1/orgs/settings", None);
    assert_eq!(settings["sessionContent"], "user", "the owner's settings are not Ana's");
    // Ana's trusted device cannot approve, revoke or key anything of the owner's.
    let msg = e2e::approval_message(&owner_dev, &owner_key.encryption_key(), &owner_key.signing_key()).unwrap();
    let (st, _) = c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{owner_dev}/approve"),
        Some(json!({ "approverDeviceId": ana_dev, "signature": B64.encode(ana_key.sign(&msg)) })),
    );
    assert_eq!(st, 404);
    let (_, tokens) = c.call("get", "/v1/auth/tokens", "/v1/auth/tokens", None);
    assert_eq!(tokens["tokens"].as_array().unwrap().len(), 1, "only Ana's own token: {tokens}");

    // And the owner still sees exactly their own.
    as_token(&mut c, &owner);
    let (_, list) = c.call("get", "/v1/devices", "/v1/devices", None);
    assert_eq!(list["devices"].as_array().unwrap().len(), 1);
    assert_eq!(list["devices"][0]["id"], owner_dev.as_str());
    let (st, _) = c.call("get", "/v1/threads/{threadId}", &format!("/v1/threads/{owner_thread}"), None);
    assert_eq!(st, 200);

    // Logging out ends only that token.
    as_token(&mut c, &ana);
    let (st, _) = c.call("post", "/v1/auth/logout", "/v1/auth/logout", Some(json!({})));
    assert!(st == 200 || st == 204, "{st}");
    let (st, _) = c.call("get", "/v1/devices", "/v1/devices", None);
    assert_eq!(st, 401);
    as_token(&mut c, &owner);
    let (st, _) = c.call("get", "/v1/devices", "/v1/devices", None);
    assert_eq!(st, 200);
    common::assert_conforms(&c);
}

struct Proc(std::process::Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_on(port: u16, data: &std::path::Path) -> Proc {
    let child = Command::new(env!("CARGO_BIN_EXE_nectere-server"))
        .env("NECTERE_DATA", data)
        .env("PORT", port.to_string())
        .env("BIND", "127.0.0.1")
        .env("NECTERE_OPEN_SIGNUP", "1")
        .env("NECTERE_WEB_DIR", "/nonexistent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let http = reqwest::blocking::Client::new();
    for _ in 0..200 {
        if http.get(format!("http://127.0.0.1:{port}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Proc(child)
}

fn get(port: u16, token: &str, path: &str) -> (u16, Value) {
    let r = reqwest::blocking::Client::new().get(format!("http://127.0.0.1:{port}{path}")).bearer_auth(token).send().unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

fn sha256_hex(text: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_database_from_before_accounts_becomes_the_owners() {
    let dir = std::env::temp_dir().join(format!("nectere-migrate-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let data = dir.join("server.db");
    // The single-user layout: a token hash in `tokens`, a device in `devices`, no accounts.
    let old_token = "0123456789abcdef0123456789abcdef";
    {
        let db = rusqlite::Connection::open(&data).unwrap();
        db.execute_batch(
            "CREATE TABLE tokens (hash TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
             CREATE TABLE devices (pos INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, doc TEXT NOT NULL);",
        )
        .unwrap();
        db.execute("INSERT INTO tokens (hash) VALUES (?1)", [sha256_hex(old_token)]).unwrap();
        let device = json!({ "id": "dev_old", "name": "old laptop", "kind": "device", "state": "trusted" });
        db.execute("INSERT INTO devices (id, doc) VALUES ('dev_old', ?1)", [device.to_string()]).unwrap();
    }
    let port = 18881;
    {
        let _srv = start_on(port, &data);
        let (st, me) = get(port, old_token, "/v1/auth/whoami");
        assert_eq!(st, 200, "the old token still signs in");
        assert_eq!(me["userId"], "local-user");
        let (_, list) = get(port, old_token, "/v1/devices");
        assert_eq!(list["devices"][0]["id"], "dev_old");
    }
    // And again after a restart (the migration ran once and was saved).
    let _srv = start_on(port, &data);
    assert_eq!(get(port, old_token, "/v1/devices").1["devices"][0]["id"], "dev_old");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_members_state_survives_a_restart_in_its_own_file() {
    let dir = std::env::temp_dir().join(format!("nectere-member-{}", uuid::Uuid::new_v4()));
    let data = dir.join("server.db");
    let port = 18882;
    let (key, user) = {
        let _srv = start_on(port, &data);
        let r: Value = reqwest::blocking::Client::new()
            .post(format!("http://127.0.0.1:{port}/v1/tenants"))
            .json(&json!({ "name": "ana", "email": "ana@example.test" }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let key = r["apiKey"].as_str().unwrap().to_string();
        let dk = DeviceKey::generate();
        let st = reqwest::blocking::Client::new()
            .post(format!("http://127.0.0.1:{port}/v1/devices"))
            .bearer_auth(&key)
            .json(&json!({ "name": "ana laptop", "encryptionKey": B64.encode(dk.encryption_key()), "signingKey": B64.encode(dk.signing_key()) }))
            .send()
            .unwrap()
            .status();
        assert_eq!(st, 201);
        (key, r["user"]["id"].as_str().unwrap().to_string())
    };
    assert!(dir.join("accounts").join(format!("{user}.db")).is_file(), "the member has its own file");
    let _srv = start_on(port, &data);
    let (st, list) = get(port, &key, "/v1/devices");
    assert_eq!(st, 200);
    assert_eq!(list["devices"][0]["name"], "ana laptop");
    assert_eq!(get(port, &key, "/v1/auth/whoami").1["userId"], user.as_str());
    let _ = std::fs::remove_dir_all(&dir);
}
