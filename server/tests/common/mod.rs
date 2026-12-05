//! Shared test support: start a nectere-server, sign in, and check every response against the
//! Nexus API contract (`conformance/nexus-openapi.json`). Use it from an area's test file with
//! `mod common;`.
#![allow(dead_code)]

use base64::Engine;
use nectere_crypto::e2e::DeviceKey;
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub struct Server(pub Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

pub fn contract() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/nexus-openapi.json");
    serde_json::from_slice(&std::fs::read(path).expect("read the contract")).expect("parse the contract")
}

/// Escapes a JSON-pointer segment.
fn seg(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1").replace('{', "%7B").replace('}', "%7D")
}

/// Follows a `#/components/...` `$ref` inside the contract.
fn resolve<'a>(spec: &'a Value, v: &'a Value) -> &'a Value {
    match v.get("$ref").and_then(Value::as_str) {
        Some(r) => spec.pointer(r.trim_start_matches('#')).expect("dangling $ref"),
        None => v,
    }
}

pub struct Checker {
    pub spec: Value,
    pub http: reqwest::blocking::Client,
    pub base: String,
    pub token: Option<String>,
    pub failures: Vec<String>,
    pub checked: usize,
}

impl Checker {
    /// Sends one request and checks the response against the contract for `method template`.
    pub fn call(&mut self, method: &str, template: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("{}{}", self.base, path);
        let mut req = match method {
            "get" => self.http.get(&url),
            "post" => self.http.post(&url),
            "put" => self.http.put(&url),
            "delete" => self.http.delete(&url),
            _ => unreachable!(),
        };
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().expect("request");
        let status = resp.status().as_u16();
        let text = resp.text().unwrap_or_default();
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        self.check(method, template, status, &value);
        (status, value)
    }

    pub fn check(&mut self, method: &str, template: &str, status: u16, body: &Value) {
        self.checked += 1;
        let label = format!("{} {template} → {status}", method.to_uppercase());
        let Some(op) = self.spec["paths"][template].get(method) else {
            self.failures.push(format!("{label}: the contract has no such operation"));
            return;
        };
        let responses = &op["responses"];
        let (key, response) = match responses.get(status.to_string()) {
            Some(r) => (status.to_string(), r),
            None => match responses.get("default") {
                // `default` covers errors; a success the contract doesn't list is a deviation.
                Some(r) if status >= 400 => ("default".to_string(), r),
                _ => {
                    let listed: Vec<&String> = responses.as_object().map(|o| o.keys().collect()).unwrap_or_default();
                    self.failures.push(format!("{label}: status not in the contract (lists {listed:?})"));
                    return;
                }
            },
        };
        let response = resolve(&self.spec, response);
        if response.pointer("/content/application~1json/schema").is_none() {
            return; // no body schema to check
        }
        // Validate against the schema in place, so its `$ref`s resolve within the contract.
        let pointer = if responses.get(&key).and_then(|r| r.get("$ref")).is_some() {
            format!("{}/content/application~1json/schema", responses[&key]["$ref"].as_str().unwrap())
        } else {
            format!("#/paths/{}/{method}/responses/{key}/content/application~1json/schema", seg(template))
        };
        let mut root = self.spec.clone();
        root["$ref"] = json!(pointer);
        root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        let validator = jsonschema::validator_for(&root).expect("compile the schema");
        let errors: Vec<String> = validator.iter_errors(body).take(5).map(|e| format!("{} at {}", e, e.instance_path)).collect();
        if !errors.is_empty() {
            self.failures.push(format!("{label}: body does not match the contract:\n      {}", errors.join("\n      ")));
        }
    }
}


/// Starts nectere-server on `port` with memory-only state, auto-approved sign-in and open sign-up,
/// waits until it answers, and returns it with a signed-in `Checker`.
pub fn start(port: u16) -> (Server, Checker) {
    let base = format!("http://127.0.0.1:{port}");
    let srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("PUBLIC_URL", &base)
            .env("NECTERE_AUTO_APPROVE", "1")
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .env("NECTERE_OPEN_SIGNUP", "1")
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
    c.token = Some(sign_in(&mut c));
    (srv, c)
}

/// Signs in with the device flow, which the test server auto-approves as its owner (person
/// `local-user`, organization `local`); returns the token.
pub fn sign_in(c: &mut Checker) -> String {
    let (_, da) = c.call("post", "/v1/auth/device", "/v1/auth/device", Some(json!({ "client_id": "test" })));
    let (_, tok) = c.call(
        "post",
        "/v1/auth/token",
        "/v1/auth/token",
        Some(json!({ "device_code": da["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code" })),
    );
    tok["access_token"].as_str().expect("access token").to_string()
}

/// Signs up a new account (`POST /v1/tenants`); returns its API key.
pub fn sign_up(c: &mut Checker, name: &str) -> String {
    let (_, signup) = c.call("post", "/v1/tenants", "/v1/tenants", Some(json!({ "name": name, "email": format!("{name}@example.test") })));
    signup["apiKey"].as_str().expect("api key").to_string()
}

/// Registers a device with fresh keys; returns its id and key. The first device is trusted.
pub fn device(c: &mut Checker, name: &str) -> (String, DeviceKey) {
    let key = DeviceKey::generate();
    let (_, d) = c.call(
        "post",
        "/v1/devices",
        "/v1/devices",
        Some(json!({ "name": name, "encryptionKey": B64.encode(key.encryption_key()), "signingKey": B64.encode(key.signing_key()) })),
    );
    (d["id"].as_str().expect("device id").to_string(), key)
}

/// Approves pending device `id` (with `key`) from trusted device `approver`.
pub fn approve(c: &mut Checker, approver: (&str, &DeviceKey), id: &str, key: &DeviceKey) {
    let message = nectere_crypto::e2e::approval_message(id, &key.encryption_key(), &key.signing_key()).unwrap();
    c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{id}/approve"),
        Some(json!({ "approverDeviceId": approver.0, "signature": B64.encode(approver.1.sign(&message)) })),
    );
}

/// Fails the test, listing every response that deviated from the contract.
pub fn assert_conforms(c: &Checker) {
    assert!(c.failures.is_empty(), "{} responses deviate from the Nexus contract:\n{}", c.failures.len(), c.failures.join("\n"));
}
