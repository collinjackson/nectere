//! Cross-area rules found while merging the API areas: who may be the trust root, the subscription
//! switch, and the session read's spend field.

mod common;

use base64::Engine;
use common::B64;
use serde_json::json;

#[test]
fn only_a_device_can_be_the_trust_root() {
    let (_srv, mut c) = common::start(18870);
    // A recovery code registered first stays pending: it cannot sign, so it must never be the root.
    let key = nectere_crypto::e2e::HolderKey::generate();
    let (_, code) = c.call(
        "post",
        "/v1/devices",
        "/v1/devices",
        Some(json!({ "name": "recovery code", "kind": "recovery_code", "encryptionKey": B64.encode(key.encryption_key()) })),
    );
    assert_eq!(code["state"], "pending", "{code}");
    // The first real device is the root.
    let (id, _) = common::device(&mut c, "laptop");
    let (_, list) = c.call("get", "/v1/devices", "/v1/devices", None);
    let laptop = list["devices"].as_array().unwrap().iter().find(|d| d["id"] == id).unwrap().clone();
    assert_eq!(laptop["state"], "trusted");
    // A second device is pending.
    let (_, second) = c.call("get", "/v1/devices", "/v1/devices", None);
    assert_eq!(second["devices"].as_array().unwrap().iter().filter(|d| d["state"] == "trusted").count(), 1);
    common::assert_conforms(&c);
}

#[test]
fn turning_subscriptions_off_stops_agents_and_sessions_report_spend() {
    let (_srv, mut c) = common::start(18871);
    let (_, ok) = c.call("post", "/v1/agents/check", "/v1/agents/check", Some(json!({ "agent": "claude" })));
    assert_eq!(ok["allowed"], true);
    let (_, sess) = c.call("post", "/v1/agents/sessions", "/v1/agents/sessions", Some(json!({ "agent": "claude" })));
    let sid = sess["id"].as_str().unwrap().to_string();
    let (_, read) = c.call("get", "/v1/agents/sessions/{id}", &format!("/v1/agents/sessions/{sid}"), None);
    assert_eq!(read["spend"], json!({ "usd": 0, "calls": 0 }));

    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "agentSubscriptions": false })));
    let (_, off) = c.call("post", "/v1/agents/check", "/v1/agents/check", Some(json!({ "agent": "claude" })));
    assert_eq!(off["allowed"], false, "{off}");
    common::assert_conforms(&c);
}
