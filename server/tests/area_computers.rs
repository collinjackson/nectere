//! Computers area: signed presence, encrypted phone-to-computer requests (claim once, reply to
//! the exact sender), the live event stream, and the pairing relay. Every response is checked
//! against the Nexus contract.

mod common;
use common::{Checker, B64};
use base64::Engine;
use nectere_crypto::e2e::DeviceKey;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::sync::mpsc;
use std::time::Duration;

const COMPUTER: &str = "0192f3a4-0000-7000-8000-000000000001";

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn scope(c: &Checker) -> Value {
    json!({ "gateway": c.base, "tenantId": "local", "personId": "local-user" })
}

fn part(v: &str) -> String {
    format!("{}:{v}", v.len())
}

fn frame(domain: &str, scope: &Value, values: &[String]) -> String {
    let mut out = format!("{domain}\n");
    for k in ["gateway", "tenantId", "personId"] {
        out.push_str(&part(scope[k].as_str().unwrap()));
    }
    for v in values {
        out.push_str(&part(v));
    }
    out
}

fn sign(key: &DeviceKey, message: &str) -> String {
    B64.encode(key.sign(message))
}

/// Opaque bytes standing in for ciphertext (the server never opens it).
fn opaque(n: usize) -> String {
    B64.encode((0..n).map(|i| i as u8).collect::<Vec<u8>>())
}

fn presence(c: &Checker, runner: (&str, &DeviceKey), generation: i64, caps: &[&str]) -> Value {
    let now = now_ms();
    let s = scope(c);
    let m = frame(
        "nexus-computer-presence-v1",
        &s,
        &[
            COMPUTER.into(),
            runner.0.into(),
            "Ada’s laptop".into(),
            generation.to_string(),
            now.to_string(),
            (now + 45_000).to_string(),
            "true".into(),
            caps.join(","),
        ],
    );
    json!({
        "version": 1, "scope": s, "computerId": COMPUTER, "runnerDeviceId": runner.0, "name": "Ada’s laptop",
        "generation": generation, "issuedAt": now, "expiresAt": now + 45_000, "enabled": true,
        "capabilities": caps, "signature": sign(runner.1, &m),
    })
}

fn request(c: &Checker, id: &str, sender: (&str, &DeviceKey), runner: &str, generation: i64) -> Value {
    request_ttl(c, id, sender, runner, generation, 15_000)
}

fn request_ttl(c: &Checker, id: &str, sender: (&str, &DeviceKey), runner: &str, generation: i64, ttl: i64) -> Value {
    let now = now_ms();
    let s = scope(c);
    let (locked, sealed) = (opaque(80), opaque(100));
    let m = frame(
        "nexus-computer-request-v1",
        &s,
        &[
            COMPUTER.into(),
            id.into(),
            sender.0.into(),
            runner.into(),
            generation.to_string(),
            now.to_string(),
            (now + ttl).to_string(),
            locked.clone(),
            sealed.clone(),
        ],
    );
    json!({
        "version": 1, "scope": s, "computerId": COMPUTER, "id": id, "senderDeviceId": sender.0,
        "runnerDeviceId": runner, "generation": generation, "issuedAt": now, "expiresAt": now + ttl,
        "lockedKey": locked, "sealed": sealed, "signature": sign(sender.1, &m),
    })
}

fn claim_body(c: &Checker, id: &str, hash: &str, runner: (&str, &DeviceKey)) -> Value {
    let m = frame("nexus-computer-claim-v1", &scope(c), &[COMPUTER.into(), id.into(), hash.into(), runner.0.into()]);
    json!({ "runnerDeviceId": runner.0, "signature": sign(runner.1, &m) })
}

fn reply_body(c: &Checker, id: &str, hash: &str, runner: (&str, &DeviceKey), recipient: &str) -> Value {
    reply_sized(c, id, hash, runner, recipient, 200)
}

fn reply_sized(c: &Checker, id: &str, hash: &str, runner: (&str, &DeviceKey), recipient: &str, n: usize) -> Value {
    let s = scope(c);
    let (locked, sealed) = (opaque(80), opaque(n));
    let m = frame(
        "nexus-computer-reply-v1",
        &s,
        &[COMPUTER.into(), id.into(), hash.into(), runner.0.into(), recipient.into(), locked.clone(), sealed.clone()],
    );
    json!({
        "version": 1, "scope": s, "computerId": COMPUTER, "requestId": id, "requestHash": hash,
        "runnerDeviceId": runner.0, "recipientDeviceId": recipient, "lockedKey": locked, "sealed": sealed,
        "signature": sign(runner.1, &m),
    })
}

fn pairing(c: &Checker, id: &str, invite: &str, inviter: &str, sender: (&str, &DeviceKey), expires: i64) -> Value {
    let s = scope(c);
    let (locked, sealed) = (opaque(80), opaque(300));
    let m = frame(
        "nexus-phone-pairing-v1",
        &s,
        &[id.into(), invite.into(), inviter.into(), sender.0.into(), expires.to_string(), locked.clone(), sealed.clone()],
    );
    json!({
        "version": 1, "scope": s, "id": id, "inviteId": invite, "inviterDeviceId": inviter,
        "senderDeviceId": sender.0, "expiresAt": expires, "lockedKey": locked, "sealed": sealed,
        "signature": sign(sender.1, &m),
    })
}

fn decision(c: &Checker, invite: &str, inviter: (&str, &DeviceKey), expires: i64, approved: Option<(&str, &str)>) -> Value {
    let s = scope(c);
    let state = if approved.is_some() { "approved" } else { "cancelled" };
    let (rid, sid) = approved.unwrap_or(("", ""));
    let m = frame(
        "nexus-phone-pairing-decision-v1",
        &s,
        &[COMPUTER.into(), invite.into(), inviter.0.into(), expires.to_string(), state.into(), rid.into(), sid.into()],
    );
    let mut d = json!({
        "state": state, "scope": s, "computerId": COMPUTER, "inviteId": invite, "inviterDeviceId": inviter.0,
        "expiresAt": expires, "signature": sign(inviter.1, &m),
    });
    if let Some((r, sd)) = approved {
        d["requestId"] = json!(r);
        d["senderDeviceId"] = json!(sd);
    }
    json!({ "decision": d })
}

/// Opens the event stream and forwards each `event:`/`data:` pair it sends.
fn open_stream(c: &Checker) -> mpsc::Receiver<(String, Value)> {
    let resp = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap()
        .get(format!("{}/v1/computers/stream", c.base))
        .bearer_auth(c.token.as_deref().unwrap())
        .send()
        .expect("open the stream");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut kind = String::new();
        for line in BufReader::new(resp).lines() {
            let Ok(line) = line else { return };
            if let Some(k) = line.strip_prefix("event: ").or_else(|| line.strip_prefix("event:")) {
                kind = k.trim().to_string();
            } else if let Some(d) = line.strip_prefix("data: ").or_else(|| line.strip_prefix("data:")) {
                let v: Value = serde_json::from_str(d.trim()).unwrap_or(Value::Null);
                if tx.send((kind.clone(), v)).is_err() {
                    return;
                }
            }
        }
    });
    rx
}

/// Waits for a `request` event about `id` in `state`.
fn expect_event(rx: &mpsc::Receiver<(String, Value)>, id: &str, state: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        match rx.recv_timeout(left) {
            Ok((kind, data)) => {
                if kind == "request" && data["id"] == id && data["state"] == state {
                    assert_eq!(data["computerId"], COMPUTER);
                    assert_eq!(data.as_object().unwrap().len(), 3, "ids and state only, no ciphertext");
                    return;
                }
            }
            Err(_) => break,
        }
    }
    panic!("no `request` event for {id} in state {state}");
}

#[test]
fn computers_requests_stream_and_pairing() {
    let (_srv, mut c) = common::start(18830);
    let (runner, runner_key) = common::device(&mut c, "laptop");
    let (phone, phone_key) = common::device(&mut c, "phone");
    common::approve(&mut c, (&runner, &runner_key), &phone, &phone_key);
    let (stranger, stranger_key) = common::device(&mut c, "stranger"); // stays pending

    // Signed out: refused.
    let r = c.http.get(format!("{}/v1/computers", c.base)).send().unwrap();
    assert_eq!(r.status().as_u16(), 401);

    let (st, list) = c.call("get", "/v1/computers", "/v1/computers", None);
    assert_eq!(st, 200);
    assert_eq!(list["computers"], json!([]));

    // Presence.
    let pt = "/v1/computers/{computerId}/presence";
    let pp = format!("/v1/computers/{COMPUTER}/presence");
    let mut forged = presence(&c, (&runner, &runner_key), 7, &["projects", "start"]);
    forged["name"] = json!("Someone else");
    assert_eq!(c.call("put", pt, &pp, Some(forged)).0, 403, "a presence must verify");
    assert_eq!(c.call("put", pt, &pp, Some(presence(&c, (&stranger, &stranger_key), 7, &["start"]))).0, 403, "runner must be trusted");
    assert_eq!(c.call("put", pt, &pp, Some(presence(&c, (&runner, &runner_key), 7, &["teleport"]))).0, 400);
    let upper = format!("/v1/computers/{}/presence", COMPUTER.to_uppercase());
    assert_eq!(c.call("put", pt, &upper, Some(presence(&c, (&runner, &runner_key), 7, &["start"]))).0, 400);
    let mut wrong_scope = presence(&c, (&runner, &runner_key), 7, &["start"]);
    wrong_scope["scope"]["tenantId"] = json!("another-org");
    assert!(matches!(c.call("put", pt, &pp, Some(wrong_scope)).0, 400 | 403));
    let (st, p) = c.call("put", pt, &pp, Some(presence(&c, (&runner, &runner_key), 7, &["projects", "start"])));
    assert_eq!(st, 200);
    assert_eq!(p["generation"], 7);
    assert_eq!(c.call("put", pt, &pp, Some(presence(&c, (&runner, &runner_key), 6, &["start"]))).0, 409, "stale generation");
    // A second trusted device cannot take over the computer.
    assert_eq!(c.call("put", pt, &pp, Some(presence(&c, (&phone, &phone_key), 8, &["start"]))).0, 409);
    let (_, list) = c.call("get", "/v1/computers", "/v1/computers", None);
    assert_eq!(list["computers"].as_array().unwrap().len(), 1);
    assert_eq!(list["computers"][0]["runnerDeviceId"], runner.as_str());

    // The stream is open before anything happens to the request.
    let events = open_stream(&c);

    // Requests.
    let rt = "/v1/computers/{computerId}/requests";
    let rp = format!("/v1/computers/{COMPUTER}/requests");
    let id = uuid();
    let body = request(&c, &id, (&phone, &phone_key), &runner, 7);
    let mut tampered = body.clone();
    tampered["sealed"] = json!(opaque(101));
    assert_eq!(c.call("post", rt, &rp, Some(tampered)).0, 403, "request signature must verify");
    assert_eq!(c.call("post", rt, &rp, Some(request(&c, &uuid(), (&stranger, &stranger_key), &runner, 7))).0, 403, "sender must be trusted");
    assert_eq!(c.call("post", rt, &rp, Some(request(&c, &uuid(), (&phone, &phone_key), &runner, 6))).0, 409, "stale generation");
    let mut short = request(&c, &uuid(), (&phone, &phone_key), &runner, 7);
    short["lockedKey"] = json!(opaque(79));
    assert_eq!(c.call("post", rt, &rp, Some(short)).0, 400);
    let other = "0192f3a4-0000-7000-8000-0000000000ff";
    let mut elsewhere = request(&c, &uuid(), (&phone, &phone_key), &runner, 7);
    elsewhere["computerId"] = json!(other);
    assert_eq!(c.call("post", rt, &format!("/v1/computers/{other}/requests"), Some(elsewhere)).0, 403, "signature covers computerId");

    let (st, queued) = c.call("post", rt, &rp, Some(body.clone()));
    assert_eq!(st, 200);
    assert_eq!(queued["state"], "queued");
    assert_eq!(queued["reply"], Value::Null);
    let hash = queued["requestHash"].as_str().unwrap().to_string();
    expect_event(&events, &id, "queued");
    let (st, again) = c.call("post", rt, &rp, Some(body.clone()));
    assert_eq!((st, &again["requestHash"]), (200, &json!(hash)), "an identical retry reconciles");
    assert_eq!(c.call("post", rt, &rp, Some(request(&c, &id, (&phone, &phone_key), &runner, 7))).0, 409, "ids are immutable");

    let (st, inbox) = c.call("get", "/v1/computers/{computerId}/requests/inbox", &format!("{rp}/inbox"), None);
    assert_eq!(st, 200);
    assert_eq!(inbox["requests"].as_array().unwrap().len(), 1);
    assert_eq!(inbox["requests"][0]["envelope"], body);

    // A second request, never claimed: a reply to it is refused.
    let unclaimed = uuid();
    let (_, q2) = c.call("post", rt, &rp, Some(request(&c, &unclaimed, (&phone, &phone_key), &runner, 7)));
    let h2 = q2["requestHash"].as_str().unwrap().to_string();
    let rpt = "/v1/computers/{computerId}/requests/{id}/reply";
    assert_eq!(c.call("post", rpt, &format!("{rp}/{unclaimed}/reply"), Some(reply_body(&c, &unclaimed, &h2, (&runner, &runner_key), &phone))).0, 409);

    // Claim once, by the runner only.
    let ct = "/v1/computers/{computerId}/requests/{id}/claim";
    let cp = format!("{rp}/{id}/claim");
    assert_eq!(c.call("post", ct, &cp, Some(claim_body(&c, &id, &hash, (&phone, &phone_key)))).0, 403, "only the runner claims");
    let mut bad_sig = claim_body(&c, &id, &hash, (&runner, &runner_key));
    bad_sig["signature"] = claim_body(&c, &id, &"A".repeat(43), (&runner, &runner_key))["signature"].clone();
    assert_eq!(c.call("post", ct, &cp, Some(bad_sig)).0, 403);
    let (st, claimed) = c.call("post", ct, &cp, Some(claim_body(&c, &id, &hash, (&runner, &runner_key))));
    assert_eq!((st, &claimed["claimed"], &claimed["request"]["state"]), (200, &json!(true), &json!("claimed")));
    expect_event(&events, &id, "claimed");
    let (_, twice) = c.call("post", ct, &cp, Some(claim_body(&c, &id, &hash, (&runner, &runner_key))));
    assert_eq!(twice["claimed"], false, "a request is claimed once");
    let (_, inbox) = c.call("get", "/v1/computers/{computerId}/requests/inbox", &format!("{rp}/inbox"), None);
    assert_eq!(inbox["requests"].as_array().unwrap().len(), 1, "only the unclaimed one is still queued");

    // Reply: from the runner, to the exact sender, bound to the request hash.
    let rpp = format!("{rp}/{id}/reply");
    assert_eq!(c.call("post", rpt, &rpp, Some(reply_body(&c, &id, &hash, (&runner, &runner_key), &stranger))).0, 403, "not the sender");
    assert_eq!(c.call("post", rpt, &rpp, Some(reply_body(&c, &id, &hash, (&phone, &phone_key), &phone))).0, 403, "not the runner");
    assert_eq!(c.call("post", rpt, &rpp, Some(reply_body(&c, &id, &h2, (&runner, &runner_key), &phone))).0, 409, "another request's hash");
    let good = reply_body(&c, &id, &hash, (&runner, &runner_key), &phone);
    let (st, replied) = c.call("post", rpt, &rpp, Some(good.clone()));
    assert_eq!((st, &replied["state"]), (200, &json!("replied")));
    expect_event(&events, &id, "replied");
    assert_eq!(c.call("post", rpt, &rpp, Some(good.clone())).0, 200, "an identical retry reconciles");
    assert_eq!(c.call("post", rpt, &rpp, Some(reply_sized(&c, &id, &hash, (&runner, &runner_key), &phone, 201))).0, 409, "replies are immutable");

    let gt = "/v1/computers/{computerId}/requests/{id}";
    let (st, row) = c.call("get", gt, &format!("{rp}/{id}"), None);
    assert_eq!((st, &row["state"], &row["reply"]), (200, &json!("replied"), &good));
    assert_eq!(c.call("get", gt, &format!("{rp}/{}", uuid()), None).0, 404);
    assert_eq!(c.call("get", gt, &format!("/v1/computers/{other}/requests/{id}"), None).0, 404, "a request belongs to one computer");

    // Expiry: a queued request cannot be claimed once expired; a claimed one still takes a late reply.
    let (late, stale) = (uuid(), uuid());
    let (_, ql) = c.call("post", rt, &rp, Some(request_ttl(&c, &late, (&phone, &phone_key), &runner, 7, 1_500)));
    let (_, qs) = c.call("post", rt, &rp, Some(request_ttl(&c, &stale, (&phone, &phone_key), &runner, 7, 1_500)));
    let (hl, hs) = (ql["requestHash"].as_str().unwrap().to_string(), qs["requestHash"].as_str().unwrap().to_string());
    let (_, cl) = c.call("post", ct, &format!("{rp}/{late}/claim"), Some(claim_body(&c, &late, &hl, (&runner, &runner_key))));
    assert_eq!(cl["claimed"], true);
    std::thread::sleep(Duration::from_millis(1_700));
    let (_, cs) = c.call("post", ct, &format!("{rp}/{stale}/claim"), Some(claim_body(&c, &stale, &hs, (&runner, &runner_key))));
    assert_eq!((&cs["claimed"], &cs["request"]["state"]), (&json!(false), &json!("expired")));
    let (_, still) = c.call("get", gt, &format!("{rp}/{late}"), None);
    assert_eq!(still["state"], "claimed", "a claimed request reads as expired only two minutes after expiry");
    let (st, landed) = c.call("post", rpt, &format!("{rp}/{late}/reply"), Some(reply_body(&c, &late, &hl, (&runner, &runner_key), &phone)));
    assert_eq!((st, &landed["state"]), (200, &json!("replied")), "a late reply still lands");
    let mut stale_admission = request_ttl(&c, &uuid(), (&phone, &phone_key), &runner, 7, 1);
    stale_admission["x"] = json!(1);
    assert_eq!(c.call("post", rt, &rp, Some(stale_admission)).0, 400, "unknown fields are refused");

    // Pairing relay: the stranger (pending) scans the laptop's invitation.
    let lt = "/v1/devices/{inviterDeviceId}/pairing-requests";
    let lp = format!("/v1/devices/{runner}/pairing-requests");
    let invite = uuid();
    let expires = now_ms() + 300_000;
    let scan_id = uuid();
    let scan = pairing(&c, &scan_id, &invite, &runner, (&stranger, &stranger_key), expires);
    let mut forged = scan.clone();
    forged["sealed"] = json!(opaque(301));
    assert_eq!(c.call("post", lt, &lp, Some(forged)).0, 403);
    assert_eq!(c.call("post", lt, "/v1/devices/dev_nosuchdevice/pairing-requests", Some(pairing(&c, &uuid(), &invite, "dev_nosuchdevice", (&stranger, &stranger_key), expires))).0, 404);
    assert_eq!(c.call("post", lt, &lp, Some(pairing(&c, &uuid(), &invite, &runner, (&stranger, &stranger_key), now_ms() - 1))).0, 409, "expired invitation");
    let (st, pending) = c.call("post", lt, &lp, Some(scan.clone()));
    assert_eq!((st, &pending["state"]), (200, &json!("pending")));
    assert!(pending.get("decision").is_none());
    let rival_id = uuid();
    let rival = pairing(&c, &rival_id, &invite, &runner, (&phone, &phone_key), expires);
    assert_eq!(c.call("post", lt, &lp, Some(rival.clone())).0, 200);
    let (st, relay) = c.call("get", lt, &lp, None);
    assert_eq!(st, 200);
    assert_eq!(relay["requests"].as_array().unwrap().len(), 2);

    let ft = "/v1/devices/{inviterDeviceId}/pairing-requests/{id}/finish";
    let fp = format!("{lp}/{invite}/finish");
    let approve = decision(&c, &invite, (&runner, &runner_key), expires, Some((&scan_id, &stranger)));
    let forged = decision(&c, &invite, (&runner, &phone_key), expires, Some((&scan_id, &stranger)));
    assert_eq!(c.call("post", ft, &fp, Some(forged)).0, 403, "the inviting device signs its decision");
    let wrong = decision(&c, &invite, (&runner, &runner_key), expires, Some((&scan_id, &phone)));
    assert_eq!(c.call("post", ft, &fp, Some(wrong)).0, 409, "the approved sender must be the scanner");
    let (st, fin) = c.call("post", ft, &fp, Some(approve.clone()));
    assert_eq!((st, &fin["finished"]), (200, &json!(true)));
    assert_eq!(c.call("post", ft, &fp, Some(approve.clone())).0, 200, "identical decision reconciles");
    assert_eq!(c.call("post", ft, &fp, Some(decision(&c, &invite, (&runner, &runner_key), expires, None))).0, 409, "decisions are immutable");

    let (st, receipt) = c.call("post", lt, &lp, Some(scan.clone()));
    assert_eq!((st, &receipt["state"]), (200, &json!("finished")));
    assert_eq!(receipt["decision"], approve["decision"], "the approval goes to the approved request");
    assert_eq!(c.call("post", lt, &lp, Some(rival)).0, 409, "and to no one else");
    assert_eq!(c.call("post", lt, &lp, Some(pairing(&c, &uuid(), &invite, &runner, (&phone, &phone_key), expires))).0, 409, "the invitation is used");

    // A cancelled invitation refuses new scans.
    let invite2 = uuid();
    assert_eq!(c.call("post", ft, &format!("{lp}/{invite2}/finish"), Some(decision(&c, &invite2, (&runner, &runner_key), expires, None))).0, 200);
    assert_eq!(c.call("post", lt, &lp, Some(pairing(&c, &uuid(), &invite2, &runner, (&phone, &phone_key), expires))).0, 409);

    // Legacy finish: empty body, the route id is the relay request.
    let invite3 = uuid();
    let legacy_id = uuid();
    let legacy = pairing(&c, &legacy_id, &invite3, &runner, (&phone, &phone_key), expires);
    c.call("post", lt, &lp, Some(legacy.clone()));
    assert_eq!(c.call("post", ft, &format!("{lp}/{}/finish", uuid()), None).0, 404);
    assert_eq!(c.call("post", ft, &format!("{lp}/{legacy_id}/finish"), None).0, 200);
    let (_, legacy_receipt) = c.call("post", lt, &lp, Some(legacy));
    assert_eq!(legacy_receipt["state"], "finished");
    assert!(legacy_receipt.get("decision").is_none());

    common::assert_conforms(&c);
}

#[test]
fn the_stream_needs_a_token_and_is_bounded() {
    let (_srv, c) = common::start(18831);
    let r = c.http.get(format!("{}/v1/computers/stream", c.base)).send().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let open: Vec<_> = (0..8)
        .map(|_| {
            c.http
                .get(format!("{}/v1/computers/stream", c.base))
                .bearer_auth(c.token.as_deref().unwrap())
                .send()
                .unwrap()
        })
        .collect();
    assert!(open.iter().all(|r| r.status().as_u16() == 200));
    let ninth = c.http.get(format!("{}/v1/computers/stream", c.base)).bearer_auth(c.token.as_deref().unwrap()).send().unwrap();
    assert_eq!(ninth.status().as_u16(), 429);
    let body: Value = ninth.json().unwrap();
    assert_eq!(body["error"]["code"], "control_events_per_person");
}

/// A presence that lapses after `ttl` milliseconds.
fn presence_ttl(c: &Checker, runner: (&str, &DeviceKey), generation: i64, ttl: i64) -> Value {
    let mut p = presence(c, runner, generation, &["start"]);
    let now = p["issuedAt"].as_i64().unwrap();
    let s = scope(c);
    let m = frame(
        "nexus-computer-presence-v1",
        &s,
        &[COMPUTER.into(), runner.0.into(), "Ada’s laptop".into(), generation.to_string(), now.to_string(), (now + ttl).to_string(), "true".into(), "start".into()],
    );
    p["expiresAt"] = json!(now + ttl);
    p["signature"] = json!(sign(runner.1, &m));
    p
}

fn beat(c: &Checker, device: (&str, &DeviceKey), issued_at: i64) -> Value {
    let s = scope(c);
    let m = frame("nexus-device-presence-v1", &s, &[device.0.into(), issued_at.to_string()]);
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(device.1.sign(&m));
    json!({ "version": 1, "scope": s, "deviceId": device.0, "issuedAt": issued_at, "signature": sig })
}

#[test]
fn removing_a_computer_and_device_presence() {
    let (_srv, mut c) = common::start(18832);
    let (runner, runner_key) = common::device(&mut c, "laptop");
    let (phone, phone_key) = common::device(&mut c, "phone");
    common::approve(&mut c, (&runner, &runner_key), &phone, &phone_key);
    let (stranger, stranger_key) = common::device(&mut c, "stranger"); // stays pending

    // Removing a computer: unknown 404, online 409, offline 204 and gone from the list.
    let dt = "/v1/computers/{computerId}";
    let dp = format!("/v1/computers/{COMPUTER}");
    assert_eq!(c.call("delete", dt, &dp, None).0, 404);
    let pp = format!("/v1/computers/{COMPUTER}/presence");
    assert_eq!(c.call("put", "/v1/computers/{computerId}/presence", &pp, Some(presence_ttl(&c, (&runner, &runner_key), 1, 1_000))).0, 200);
    let (st, body) = c.call("delete", dt, &dp, None);
    assert_eq!((st, body["error"]["code"].as_str()), (409, Some("computer_online")));
    std::thread::sleep(Duration::from_millis(1_200));
    assert_eq!(c.call("delete", dt, &dp, None).0, 204);
    let (_, list) = c.call("get", "/v1/computers", "/v1/computers", None);
    assert_eq!(list["computers"], json!([]));
    assert_eq!(c.call("delete", dt, &dp, None).0, 404);

    // Device presence: a signed heartbeat, kept by our clock, listed latest first.
    let (st, empty) = c.call("get", "/v1/devices/presence", "/v1/devices/presence", None);
    assert_eq!((st, empty["devices"].clone()), (200, json!([])));
    let pt = "/v1/devices/{id}/presence";
    let pp = format!("/v1/devices/{phone}/presence");
    let (st, kept) = c.call("put", pt, &pp, Some(beat(&c, (&phone, &phone_key), now_ms())));
    assert_eq!((st, kept["deviceId"].as_str()), (200, Some(phone.as_str())));
    let first = kept["lastSeenAt"].as_i64().unwrap();
    let (_, again) = c.call("put", pt, &pp, Some(beat(&c, (&phone, &phone_key), now_ms())));
    assert_eq!(again["lastSeenAt"].as_i64(), Some(first), "a heartbeat within 15 s answers the time kept");
    let (_, list) = c.call("get", "/v1/devices/presence", "/v1/devices/presence", None);
    assert_eq!(list["devices"][0]["deviceId"], phone.as_str());
    assert!(list["serverTime"].as_i64().unwrap() >= first);

    // Refusals.
    let signed_at = now_ms();
    let mut forged = beat(&c, (&phone, &phone_key), signed_at);
    forged["issuedAt"] = json!(signed_at - 1);
    assert_eq!(c.call("put", pt, &pp, Some(forged)).0, 403, "the signature must verify");
    let (st, body) = c.call("put", pt, &pp, Some(beat(&c, (&phone, &phone_key), now_ms() - 120_000)));
    assert_eq!((st, body["error"]["code"].as_str()), (409, Some("device_presence_stale")));
    let (st, body) = c.call("put", pt, &pp, Some(beat(&c, (&phone, &phone_key), now_ms() + 60_000)));
    assert_eq!((st, body["error"]["code"].as_str()), (409, Some("device_presence_stale")));
    let sp = format!("/v1/devices/{stranger}/presence");
    let (st, body) = c.call("put", pt, &sp, Some(beat(&c, (&stranger, &stranger_key), now_ms())));
    assert_eq!((st, body["error"]["code"].as_str()), (409, Some("device_not_trusted")));
    assert_eq!(c.call("put", pt, &pp, Some(beat(&c, (&runner, &runner_key), now_ms()))).0, 400, "deviceId must be the path's");
    let mut wrong = beat(&c, (&phone, &phone_key), now_ms());
    wrong["scope"]["tenantId"] = json!("another-org");
    let (st, body) = c.call("put", pt, &pp, Some(wrong));
    assert_eq!((st, body["error"]["code"].as_str()), (403, Some("device_scope_mismatch")));
    let ghost = "dev_nobody";
    assert_eq!(c.call("put", pt, &format!("/v1/devices/{ghost}/presence"), Some(beat(&c, (ghost, &phone_key), now_ms()))).0, 404);
}
