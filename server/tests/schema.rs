//! Schema conformance: drive nectere-server through a scripted session and check every response
//! against the Nexus API contract (`conformance/nexus-openapi.json`, MIT). A response must use a
//! status code the contract lists for that operation, and its JSON body must match the schema.
//!
//! It also probes every operation in the contract and prints how many nectere implements, as a
//! scoreboard (written to the GitHub job summary in CI). The probe never fails the test.

use base64::Engine;
use nectere_crypto::e2e::{self, DeviceKey};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn contract() -> Value {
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

struct Checker {
    spec: Value,
    http: reqwest::blocking::Client,
    base: String,
    token: Option<String>,
    failures: Vec<String>,
    checked: usize,
}

impl Checker {
    /// Sends one request and checks the response against the contract for `method template`.
    fn call(&mut self, method: &str, template: &str, path: &str, body: Option<Value>) -> (u16, Value) {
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

    fn check(&mut self, method: &str, template: &str, status: u16, body: &Value) {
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

#[test]
fn responses_match_the_nexus_contract() {
    let port = 18801;
    let base = format!("http://127.0.0.1:{port}");
    let _srv = Server(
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
    for _ in 0..100 {
        if http.get(format!("{base}/v1/modules")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut c = Checker { spec: contract(), http, base, token: None, failures: vec![], checked: 0 };

    // Signed out: protected endpoints refuse with the contract's error shape.
    c.call("get", "/v1/devices", "/v1/devices", None);
    c.call("post", "/v1/auth/token", "/v1/auth/token", Some(json!({ "device_code": "nope", "grant_type": "urn:ietf:params:oauth:grant-type:device_code" })));

    c.call("get", "/readyz", "/readyz", None);
    let (_, signup) = c.call("post", "/v1/tenants", "/v1/tenants", Some(json!({ "name": "Acme", "email": "ada@acme.test" })));
    assert!(signup["apiKey"].is_string());

    // Device-flow sign-in.
    let (_, da) = c.call("post", "/v1/auth/device", "/v1/auth/device", Some(json!({ "client_id": "nectere-schema-test" })));
    let device_code = da["device_code"].as_str().expect("device_code").to_string();
    let (_, tok) = c.call(
        "post",
        "/v1/auth/token",
        "/v1/auth/token",
        Some(json!({ "device_code": device_code, "grant_type": "urn:ietf:params:oauth:grant-type:device_code" })),
    );
    c.token = Some(tok["access_token"].as_str().expect("access_token").to_string());
    c.call("get", "/v1/auth/whoami", "/v1/auth/whoami", None);
    c.call("get", "/v1/modules", "/v1/modules", None);
    // A fresh server already has a content policy: sync clients refuse to run without one.
    let (_, fresh) = c.call("get", "/v1/orgs/settings", "/v1/orgs/settings", None);
    assert_eq!(fresh["sessionContent"], "user", "default content policy");
    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "sessionContent": "user" })));
    c.call("get", "/v1/orgs/settings", "/v1/orgs/settings", None);

    // Devices: the first is trusted, the second pending until the first approves it.
    let a = DeviceKey::generate();
    let b = DeviceKey::generate();
    let register = |k: &DeviceKey, name: &str| {
        json!({ "name": name, "encryptionKey": B64.encode(k.encryption_key()), "signingKey": B64.encode(k.signing_key()) })
    };
    let (_, da_) = c.call("post", "/v1/devices", "/v1/devices", Some(register(&a, "first")));
    let (_, db_) = c.call("post", "/v1/devices", "/v1/devices", Some(register(&b, "second")));
    c.call("get", "/v1/devices", "/v1/devices", None);
    let (a_id, b_id) = (da_["id"].as_str().unwrap_or_default().to_string(), db_["id"].as_str().unwrap_or_default().to_string());
    let bad = B64.encode([0u8; 64]);
    c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{b_id}/approve"),
        Some(json!({ "approverDeviceId": a_id, "signature": bad })),
    );
    let message = e2e::approval_message(&b_id, &b.encryption_key(), &b.signing_key()).expect("message");
    c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{b_id}/approve"),
        Some(json!({ "approverDeviceId": a_id, "signature": B64.encode(a.sign(&message)) })),
    );

    // Session sync: an agent session, then a thread with a sealed event and a signed key copy.
    c.call("get", "/v1/tenants/me", "/v1/tenants/me", None);
    c.call("get", "/v1/agents/access", "/v1/agents/access", None);
    c.call("post", "/v1/agents/check", "/v1/agents/check", Some(json!({ "agent": "claude" })));
    let (_, sess) = c.call("post", "/v1/agents/sessions", "/v1/agents/sessions", Some(json!({ "agent": "claude", "via": "subscription", "cwd": "/home/ada/acme" })));
    let sid = sess["id"].as_str().unwrap_or_default().to_string();
    c.call("post", "/v1/agents/sessions/{id}/heartbeat", &format!("/v1/agents/sessions/{sid}/heartbeat"), None);
    c.call("post", "/v1/agents/sessions/{id}/end", &format!("/v1/agents/sessions/{sid}/end"), Some(json!({ "exitCode": 0, "durationMs": 1200 })));
    let thread = uuid::Uuid::new_v4().hyphenated().to_string();
    let content = e2e::ContentKey::generate(0);
    let locked = content.lock_for(&thread, &a_id, &a.encryption_key()).expect("lock");
    let sig = a.sign(&e2e::thread_key_message(&thread, 0, &a_id, &locked).expect("message"));
    let tpath = format!("/v1/threads/{thread}");
    c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("{tpath}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": a_id, "keys": [{ "deviceId": a_id, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] })),
    );
    let sealed = content.seal_event(&thread, 0, br#"{"kind":"session"}"#).expect("seal");
    c.call(
        "post",
        "/v1/threads/{threadId}/events",
        &format!("{tpath}/events"),
        Some(json!({ "events": [{ "seq": 0, "at": 1, "agent": "claude", "keyVersion": 1, "sealed": B64.encode(&sealed), "status": "running" }] })),
    );
    c.call("get", "/v1/threads", "/v1/threads", None);
    c.call("get", "/v1/threads/{threadId}", &tpath, None);
    let (_, page) = c.call("get", "/v1/threads/{threadId}/events", &format!("{tpath}/events?after=-1&limit=500"), None);
    let (_, copy) = c.call("get", "/v1/threads/{threadId}/keys", &format!("{tpath}/keys?device={a_id}&version=1"), None);
    // The round trip: the device unlocks its copy and opens the event.
    let unlocked = a
        .unlock_content_key(&thread, 0, &a_id, &B64.decode(copy["lockedKey"].as_str().unwrap_or_default()).unwrap_or_default())
        .expect("unlock");
    let opened = unlocked
        .open_event(&thread, 0, &B64.decode(page["events"][0]["sealed"].as_str().unwrap_or_default()).unwrap_or_default())
        .expect("open");
    assert_eq!(opened, br#"{"kind":"session"}"#);

    // Scoreboard: which of the contract's operations does nectere answer at all?
    let scope: Value = serde_json::from_slice(
        &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/scope.json")).expect("scope.json"),
    )
    .expect("parse scope.json");
    let core: Vec<String> = scope["core"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().to_string()).collect();
    // area -> (implemented, total)
    let mut areas: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    let mut total = 0;
    let mut implemented = vec![];
    let paths: Vec<(String, Value)> =
        c.spec["paths"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (template, item) in &paths {
        for m in METHODS {
            if item.get(m).is_none() {
                continue;
            }
            total += 1;
            let tag = item[m]["tags"][0].as_str().unwrap_or("(untagged)").to_string();
            areas.entry(tag.clone()).or_default().1 += 1;
            let path = template.split('/').map(|s| if s.starts_with('{') { "x" } else { s }).collect::<Vec<_>>().join("/");
            let url = format!("{}{}", c.base, path);
            let req = match m {
                "get" => c.http.get(&url),
                "post" => c.http.post(&url).json(&json!({})),
                "put" => c.http.put(&url).json(&json!({})),
                "patch" => c.http.patch(&url).json(&json!({})),
                _ => c.http.delete(&url),
            };
            let resp = req.bearer_auth(c.token.as_deref().unwrap()).send().expect("probe");
            let status = resp.status().as_u16();
            let body: Value = resp.json().unwrap_or(Value::Null);
            // The router's fallback says "not implemented: <path>"; a real route's 404 is about the resource.
            let missing = status == 404 && body["error"]["message"].as_str().is_some_and(|m| m.starts_with("not implemented"));
            if !missing && status != 405 {
                implemented.push(format!("{} {template}", m.to_uppercase()));
                areas.entry(tag).or_default().0 += 1;
            }
        }
    }
    implemented.sort();

    // Checked-in scoreboard: the README badge (shields.io endpoint JSON) and a per-area table.
    // CI fails if they are stale, so run this test and commit them after changing the server.
    let (core_done, core_total) = areas
        .iter()
        .filter(|(t, _)| core.contains(t))
        .fold((0, 0), |(d, n), (_, (a, b))| (d + a, n + b));
    let color = match core_done * 100 / core_total.max(1) {
        90.. => "brightgreen",
        50..=89 => "yellowgreen",
        25..=49 => "yellow",
        _ => "orange",
    };
    let badge = json!({ "schemaVersion": 1, "label": "core protocol", "message": format!("{core_done}/{core_total}"), "color": color });
    let mut table = format!(
        "# Coverage\n\nGenerated by `server/tests/schema.rs`; do not edit. How many of the Nexus contract's \
         operations nectere-server answers, by area.\n\nCore areas (`scope.json`): **{core_done} of {core_total}**. \
         Whole contract: {} of {total}.\n\n| Area | Implemented | Core |\n|---|---|---|\n",
        implemented.len()
    );
    let mut rows: Vec<_> = areas.iter().collect();
    rows.sort_by_key(|(t, (_, n))| (!core.contains(t), std::cmp::Reverse(*n)));
    for (tag, (done, n)) in rows {
        let name = tag.trim_start_matches("Nexus Gateway › ");
        table += &format!("| {name} | {done}/{n} | {} |\n", if core.contains(tag) { "yes" } else { "" });
    }
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance");
    std::fs::write(format!("{dir}/coverage.json"), serde_json::to_string_pretty(&badge).unwrap() + "\n").unwrap();
    std::fs::write(format!("{dir}/COVERAGE.md"), table).unwrap();

    let mut report = format!(
        "## Nexus contract conformance\n\n**Core protocol: {core_done} of {core_total}.** Whole contract: {} of {total} ({:.1}%).\n\n\
         **Responses checked against the contract: {}, deviations: {}**\n\n",
        implemented.len(),
        100.0 * implemented.len() as f64 / total as f64,
        c.checked,
        c.failures.len()
    );
    report += "<details><summary>Implemented operations</summary>\n\n";
    for op in &implemented {
        report += &format!("- `{op}`\n");
    }
    report += "\n</details>\n\n";
    if !c.failures.is_empty() {
        report += "### Deviations\n\n```\n";
        for f in &c.failures {
            report += &format!("{f}\n");
        }
        report += "```\n";
    }
    println!("{report}");
    if let Ok(summary) = std::env::var("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(summary) {
            let _ = f.write_all(report.as_bytes());
        }
    }
    assert!(c.failures.is_empty(), "{} responses deviate from the Nexus contract (see above)", c.failures.len());
}
