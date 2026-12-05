//! State survives a restart: sign-in tokens, devices, settings, agent sessions, synced events and
//! key copies. Tokens are stored only as hashes.

use base64::Engine;
use nectere_crypto::e2e::{self, DeviceKey};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(port: u16, data: &std::path::Path) -> Server {
    let child = Command::new(env!("CARGO_BIN_EXE_nectere-server"))
        .env("NECTERE_DATA", data)
        .env("PORT", port.to_string())
        .env("BIND", "127.0.0.1")
        .env("NECTERE_AUTO_APPROVE", "1")
        .env("NECTERE_WEB_DIR", "/nonexistent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nectere-server");
    let http = reqwest::blocking::Client::new();
    for _ in 0..200 {
        if http.get(format!("http://127.0.0.1:{port}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Server(child)
}

#[test]
fn state_survives_a_restart() {
    let port = 18803;
    let base = format!("http://127.0.0.1:{port}");
    let dir = std::env::temp_dir().join(format!("nectere-persist-{}", uuid::Uuid::new_v4()));
    let data = dir.join("server.db");
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(5)).build().unwrap();
    let get = |token: &str, path: &str| -> (u16, Value) {
        let r = http.get(format!("{base}{path}")).bearer_auth(token).send().unwrap();
        (r.status().as_u16(), r.json().unwrap_or(Value::Null))
    };
    let send = |method: reqwest::Method, token: &str, path: &str, body: Value| -> Value {
        let r = http.request(method, format!("{base}{path}")).bearer_auth(token).json(&body).send().unwrap();
        assert!(r.status().is_success(), "{path}: {}", r.status());
        r.json().unwrap()
    };

    // First run: sign in, pair a device, change a setting, open a session, sync one event.
    let srv = start(port, &data);
    let da: Value = http.post(format!("{base}/v1/auth/device")).json(&json!({})).send().unwrap().json().unwrap();
    let tok: Value = http
        .post(format!("{base}/v1/auth/token"))
        .json(&json!({ "device_code": da["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code" }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let token = tok["access_token"].as_str().unwrap().to_string();
    let key = DeviceKey::generate();
    let dev = send(
        reqwest::Method::POST,
        &token,
        "/v1/devices",
        json!({ "name": "laptop", "encryptionKey": B64.encode(key.encryption_key()), "signingKey": B64.encode(key.signing_key()) }),
    );
    let dev_id = dev["id"].as_str().unwrap().to_string();
    send(reqwest::Method::PUT, &token, "/v1/orgs/settings", json!({ "sessionContent": "never" }));
    let sess = send(reqwest::Method::POST, &token, "/v1/agents/sessions", json!({ "agent": "claude" }));
    let thread = uuid::Uuid::new_v4().hyphenated().to_string();
    let content = e2e::ContentKey::generate(0);
    let locked = content.lock_for(&thread, &dev_id, &key.encryption_key()).unwrap();
    let sig = key.sign(&e2e::thread_key_message(&thread, 0, &dev_id, &locked).unwrap());
    send(
        reqwest::Method::PUT,
        &token,
        &format!("/v1/threads/{thread}/keys"),
        json!({ "keyVersion": 1, "senderDeviceId": dev_id, "keys": [{ "deviceId": dev_id, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] }),
    );
    let sealed = content.seal_event(&thread, 0, b"hello").unwrap();
    send(
        reqwest::Method::POST,
        &token,
        &format!("/v1/threads/{thread}/events"),
        json!({ "events": [{ "seq": 0, "at": 1, "agent": "claude", "keyVersion": 1, "sealed": B64.encode(&sealed) }] }),
    );
    drop(srv);

    // The file holds no token in the clear.
    let raw = std::fs::read(&data).unwrap();
    let wal = std::fs::read(dir.join("server.db-wal")).unwrap_or_default();
    for bytes in [&raw, &wal] {
        assert!(!bytes.windows(token.len()).any(|w| w == token.as_bytes()), "the token is stored in the clear");
    }

    // Second run: everything is back, and the old token still works.
    let _srv = start(port, &data);
    let (status, devices) = get(&token, "/v1/devices");
    assert_eq!(status, 200, "the token survives");
    assert_eq!(devices["devices"][0]["id"], dev_id);
    assert_eq!(devices["devices"][0]["state"], "trusted");
    assert_eq!(get(&token, "/v1/orgs/settings").1["sessionContent"], "never");
    assert_eq!(get(&token, "/v1/agents/sessions").1["sessions"][0]["id"], sess["id"]);
    let (_, page) = get(&token, &format!("/v1/threads/{thread}/events?after=-1"));
    let (_, copy) = get(&token, &format!("/v1/threads/{thread}/keys?device={dev_id}&version=1"));
    let unlocked = key
        .unlock_content_key(&thread, 0, &dev_id, &B64.decode(copy["lockedKey"].as_str().unwrap()).unwrap())
        .unwrap();
    let opened = unlocked.open_event(&thread, 0, &B64.decode(page["events"][0]["sealed"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(opened, b"hello");
    // The next event continues the sequence.
    let sealed = unlocked.seal_event(&thread, 1, b"again").unwrap();
    send(
        reqwest::Method::POST,
        &token,
        &format!("/v1/threads/{thread}/events"),
        json!({ "events": [{ "seq": 1, "at": 2, "agent": "claude", "keyVersion": 1, "sealed": B64.encode(&sealed) }] }),
    );
    assert_eq!(get(&token, &format!("/v1/threads/{thread}")).1["lastSeq"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}
