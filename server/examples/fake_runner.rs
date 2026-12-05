//! A stand-in for a laptop running a Code session, to try phone control from the web app without a
//! real agent. It signs in as the owner (with the owner token), pairs as a device and waits for the
//! web app to approve it, syncs a short session with one tool approval waiting, holds the session's
//! signed control lease, and then claims, opens, prints and answers every command it receives.
//!
//!   NECTERE_URL=http://localhost:8799 NECTERE_OWNER_TOKEN=... cargo run -p nectere-server --example fake_runner

use base64::Engine;
use nectere_crypto::e2e::{self, ContentKey, DeviceKey};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

struct Gw {
    base: String,
    token: String,
    http: reqwest::blocking::Client,
}

impl Gw {
    fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut r = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.token);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let r = r.send().expect("request");
        (r.status().as_u16(), r.json().unwrap_or(Value::Null))
    }
    fn get(&self, path: &str) -> Value {
        self.call(reqwest::Method::GET, path, None).1
    }
    fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.call(reqwest::Method::POST, path, Some(body))
    }
}

fn main() {
    let base = std::env::var("NECTERE_URL").unwrap_or_else(|_| "http://localhost:8799".into());
    let owner = std::env::var("NECTERE_OWNER_TOKEN").expect("set NECTERE_OWNER_TOKEN");
    let http = reqwest::blocking::Client::new();

    // Sign in as the owner through the device flow.
    let da: Value = http.post(format!("{base}/v1/auth/device")).json(&json!({})).send().unwrap().json().unwrap();
    http.post(format!("{base}/device/approve"))
        .form(&[("user_code", da["user_code"].as_str().unwrap()), ("owner_token", owner.as_str())])
        .send()
        .unwrap();
    let tok: Value = http
        .post(format!("{base}/v1/auth/token"))
        .json(&json!({ "device_code": da["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code" }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let gw = Gw { base: base.clone(), token: tok["access_token"].as_str().expect("signed in").into(), http };

    // Pair, and wait for the web app to approve.
    let key = DeviceKey::generate();
    let (_, me) = gw.post(
        "/v1/devices",
        json!({ "name": "fake laptop", "encryptionKey": B64.encode(key.encryption_key()), "signingKey": B64.encode(key.signing_key()) }),
    );
    let me_id = me["id"].as_str().unwrap().to_string();
    let code = e2e::short_code(&key.fingerprint());
    println!("paired as {me_id} (code {code}); approve it in the web app (Devices → Approve)");
    loop {
        let list = gw.get("/v1/devices");
        if list["devices"].as_array().unwrap().iter().any(|d| d["id"] == me_id.as_str() && d["state"] == "trusted") {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    println!("approved");

    // A session, keyed for every trusted device, with one approval waiting.
    let thread = uuid::Uuid::new_v4().to_string();
    let content = ContentKey::generate(0);
    let devices = gw.get("/v1/devices")["devices"].as_array().unwrap().clone();
    let keys: Vec<Value> = devices
        .iter()
        .filter(|d| d["state"] == "trusted" && d["kind"] == "device")
        .map(|d| {
            let id = d["id"].as_str().unwrap();
            let enc: [u8; 32] = B64.decode(d["encryptionKey"].as_str().unwrap()).unwrap().try_into().unwrap();
            let locked = content.lock_for(&thread, id, &enc).unwrap();
            let sig = key.sign(&e2e::thread_key_message(&thread, 0, id, &locked).unwrap());
            json!({ "deviceId": id, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) })
        })
        .collect();
    let (st, _) = gw.call(reqwest::Method::PUT, &format!("/v1/threads/{thread}/keys"), Some(json!({ "keyVersion": 1, "senderDeviceId": me_id, "keys": keys })));
    assert_eq!(st, 200, "key copies");
    let mut seq = 0u64;
    let mut append = |events: Vec<Value>| {
        let sealed: Vec<Value> = events
            .iter()
            .map(|ev| {
                let plain = json!({ "event_json": ev.to_string(), "thread": { "title": "Try phone control", "project_name": "demo" } });
                let s = content.seal_event(&thread, seq, plain.to_string().as_bytes()).unwrap();
                let out = json!({ "seq": seq, "at": now_ms(), "agent": "claude", "keyVersion": 1, "sealed": B64.encode(s), "status": "running" });
                seq += 1;
                out
            })
            .collect();
        let (st, body) = gw.post(&format!("/v1/threads/{thread}/events"), json!({ "events": sealed }));
        assert_eq!(st, 200, "{body}");
    };
    append(vec![
        json!({ "kind": "session", "model": "stand-in", "via": "subscription", "resumed": false }),
        json!({ "kind": "user", "text": "Fix the flaky test", "images": [] }),
        json!({ "kind": "turnStart", "turnId": "t1" }),
        json!({ "kind": "approval", "requestId": "req-1", "tool": "Bash", "input": { "command": "cargo test" },
                "description": "Run cargo test", "suggestions": [] }),
    ]);
    println!("session {thread} synced; open it in the web app");

    // Hold the lease; claim, open and answer commands.
    let mut lease_until = 0;
    loop {
        if now_ms() > lease_until - 30_000 {
            let expires = now_ms() + 60_000;
            let msg = format!("nexus-code-control-v1\n{thread}\n{me_id}\ntrue\n{expires}");
            let (st, body) = gw.call(
                reqwest::Method::PUT,
                &format!("/v1/threads/{thread}/control"),
                Some(json!({ "runnerDeviceId": me_id, "enabled": true, "expiresAt": expires, "signature": B64.encode(key.sign(&msg)) })),
            );
            assert_eq!(st, 200, "lease: {body}");
            lease_until = expires;
        }
        let inbox = gw.get(&format!("/v1/threads/{thread}/commands?runnerDeviceId={me_id}"));
        for c in inbox["commands"].as_array().cloned().unwrap_or_default() {
            let id = c["id"].as_str().unwrap().to_string();
            let claim = format!("nexus-code-command-claim-v1\n{thread}\n{id}\n{me_id}");
            let (_, claimed) = gw.post(
                &format!("/v1/threads/{thread}/commands/{id}/claim"),
                json!({ "runnerDeviceId": me_id, "signature": B64.encode(key.sign(&claim)) }),
            );
            if claimed["claimed"] != true {
                continue;
            }
            // Check the sender's signature, then open.
            let sender = devices.iter().find(|d| d["id"] == c["senderDeviceId"]).cloned().unwrap_or(Value::Null);
            let msg = format!(
                "nexus-code-command-v1\n{thread}\n{id}\n{}\n{me_id}\n{}\n{}\n{}",
                c["senderDeviceId"].as_str().unwrap(),
                c["expiresAt"],
                c["lockedKey"].as_str().unwrap(),
                c["sealed"].as_str().unwrap()
            );
            let sender_key: [u8; 32] = B64.decode(sender["signingKey"].as_str().unwrap_or("")).unwrap_or_default().try_into().unwrap_or([0; 32]);
            let verified = e2e::verify(&sender_key, &msg, &B64.decode(c["signature"].as_str().unwrap()).unwrap());
            let opened = key
                .unlock_content_key(&id, 0, &me_id, &B64.decode(c["lockedKey"].as_str().unwrap()).unwrap())
                .and_then(|k| k.open_event(&id, 0, &B64.decode(c["sealed"].as_str().unwrap()).unwrap()));
            let state = match (&opened, verified) {
                (Ok(plain), true) => {
                    let body: Value = serde_json::from_slice(plain).unwrap();
                    println!("command {id}: {}", body["action"]);
                    let action = &body["action"];
                    match action["kind"].as_str() {
                        Some("send") => append(vec![
                            json!({ "kind": "user", "text": action["text"], "images": [] }),
                            json!({ "kind": "text", "id": format!("r{id}"), "text": format!("(fake runner) got your message: {}", action["text"].as_str().unwrap_or("")) }),
                        ]),
                        Some("approve") => append(vec![
                            json!({ "kind": "approvalResolved", "requestId": action["requestId"], "decision": action["decision"] }),
                            json!({ "kind": "text", "id": format!("r{id}"), "text": format!("(fake runner) approval answered: {}", action["decision"]) }),
                        ]),
                        Some("stop") => append(vec![json!({ "kind": "turnEnd", "turnId": "t1", "status": "interrupted", "durationMs": 0 })]),
                        _ => {}
                    }
                    "completed"
                }
                _ => {
                    println!("command {id}: REJECTED (verified: {verified}, opened: {})", opened.is_ok());
                    "rejected"
                }
            };
            let result = format!("nexus-code-command-result-v1\n{thread}\n{id}\n{me_id}\n{state}");
            gw.post(
                &format!("/v1/threads/{thread}/commands/{id}/result"),
                json!({ "runnerDeviceId": me_id, "state": state, "signature": B64.encode(key.sign(&result)) }),
            );
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}
