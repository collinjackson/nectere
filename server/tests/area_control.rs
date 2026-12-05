//! Remote control of a Code session: the runner's lease and the phone's sealed, signed commands.
//! Drives the real server over HTTP and checks every answer against the Nexus contract.

mod common;

use common::B64;
use base64::Engine;
use nectere_crypto::e2e::{self, ContentKey, DeviceKey};
use serde_json::{json, Value};

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// Makes a synced thread by uploading one plain event.
fn thread(c: &mut common::Checker) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let event = json!({ "seq": 0, "at": now_ms(), "agent": "claude" });
    let (status, _) = c.call("post", "/v1/threads/{threadId}/events", &format!("/v1/threads/{id}/events"), Some(json!({ "events": [event] })));
    assert_eq!(status, 200, "thread created");
    id
}

/// A signed lease body.
fn lease(thread: &str, runner: (&str, &DeviceKey), enabled: bool, expires: i64) -> Value {
    let m = format!("nexus-code-control-v1\n{thread}\n{}\n{enabled}\n{expires}", runner.0);
    json!({ "runnerDeviceId": runner.0, "enabled": enabled, "expiresAt": expires, "signature": B64.encode(runner.1.sign(&m)) })
}

fn put_lease(c: &mut common::Checker, thread: &str, body: Value) -> (u16, Value) {
    c.call("put", "/v1/threads/{threadId}/control", &format!("/v1/threads/{thread}/control"), Some(body))
}

/// A command the phone seals for the runner alone and signs, as the Nexus clients do.
fn command(thread: &str, phone: (&str, &DeviceKey), runner: (&str, &DeviceKey), waits: bool) -> Value {
    let id = uuid::Uuid::new_v4().to_string();
    let key = ContentKey::generate(0);
    let expires = now_ms() + if waits { 3_600_000 } else { 50_000 };
    let payload = json!({ "version": if waits { 2 } else { 1 }, "threadId": thread, "action": { "kind": "send", "text": "hi" } });
    let locked = e2e::b64u(&key.lock_for(&id, runner.0, &runner.1.encryption_key()).unwrap());
    let sealed = e2e::b64u(&key.seal_event(&id, 0, payload.to_string().as_bytes()).unwrap());
    let routing = format!("{thread}\n{id}\n{}\n{}\n{expires}", phone.0, runner.0);
    let m = if waits {
        format!("nexus-code-command-v2\n{routing}\ntrue\n{locked}\n{sealed}")
    } else {
        format!("nexus-code-command-v1\n{routing}\n{locked}\n{sealed}")
    };
    let mut body = json!({ "id": id, "senderDeviceId": phone.0, "runnerDeviceId": runner.0, "expiresAt": expires,
        "lockedKey": locked, "sealed": sealed, "signature": B64.encode(phone.1.sign(&m)) });
    if waits {
        body["waits"] = json!(true);
    }
    body
}

fn send(c: &mut common::Checker, thread: &str, body: &Value) -> (u16, Value) {
    c.call("post", "/v1/threads/{threadId}/commands", &format!("/v1/threads/{thread}/commands"), Some(body.clone()))
}

fn signed(device: (&str, &DeviceKey), field: &str, message: &str) -> Value {
    json!({ field: device.0, "signature": B64.encode(device.1.sign(message)) })
}

fn claim(c: &mut common::Checker, thread: &str, id: &str, runner: (&str, &DeviceKey)) -> (u16, Value) {
    let body = signed(runner, "runnerDeviceId", &format!("nexus-code-command-claim-v1\n{thread}\n{id}\n{}", runner.0));
    let t = "/v1/threads/{threadId}/commands/{commandId}/claim";
    c.call("post", t, &format!("/v1/threads/{thread}/commands/{id}/claim"), Some(body))
}

fn finish(c: &mut common::Checker, thread: &str, id: &str, runner: (&str, &DeviceKey), state: &str) -> (u16, Value) {
    let mut body = signed(runner, "runnerDeviceId", &format!("nexus-code-command-result-v1\n{thread}\n{id}\n{}\n{state}", runner.0));
    body["state"] = json!(state);
    let t = "/v1/threads/{threadId}/commands/{commandId}/result";
    c.call("post", t, &format!("/v1/threads/{thread}/commands/{id}/result"), Some(body))
}

fn cancel(c: &mut common::Checker, thread: &str, id: &str, sender: (&str, &DeviceKey)) -> (u16, Value) {
    let body = signed(sender, "senderDeviceId", &format!("nexus-code-command-cancel-v1\n{thread}\n{id}\n{}", sender.0));
    let t = "/v1/threads/{threadId}/commands/{commandId}/cancel";
    c.call("post", t, &format!("/v1/threads/{thread}/commands/{id}/cancel"), Some(body))
}

fn get_command(c: &mut common::Checker, thread: &str, id: &str) -> (u16, Value) {
    c.call("get", "/v1/threads/{threadId}/commands/{commandId}", &format!("/v1/threads/{thread}/commands/{id}"), None)
}

fn thread_queue(c: &mut common::Checker, thread: &str, runner: &str) -> (u16, Value) {
    c.call("get", "/v1/threads/{threadId}/commands", &format!("/v1/threads/{thread}/commands?runnerDeviceId={runner}"), None)
}

fn inbox(c: &mut common::Checker, runner: &str) -> (u16, Value) {
    c.call("get", "/v1/devices/{runnerDeviceId}/code-commands", &format!("/v1/devices/{runner}/code-commands"), None)
}

fn ids(list: &Value) -> Vec<String> {
    list["commands"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap().to_string()).collect()
}

/// The person's devices: the computer (first, so trusted), a phone it approved, and a device
/// still waiting for approval.
struct Devices {
    computer: (String, DeviceKey),
    phone: (String, DeviceKey),
    pending: (String, DeviceKey),
}

impl Devices {
    fn new(c: &mut common::Checker) -> Devices {
        let computer = common::device(c, "Computer");
        let phone = common::device(c, "Phone");
        common::approve(c, (&computer.0, &computer.1), &phone.0, &phone.1);
        let pending = common::device(c, "Stranger");
        Devices { computer, phone, pending }
    }
    fn computer(&self) -> (&str, &DeviceKey) {
        (&self.computer.0, &self.computer.1)
    }
    fn phone(&self) -> (&str, &DeviceKey) {
        (&self.phone.0, &self.phone.1)
    }
    fn pending(&self) -> (&str, &DeviceKey) {
        (&self.pending.0, &self.pending.1)
    }
}

#[test]
fn every_operation_needs_a_sign_in() {
    let (_srv, c) = common::start(18820);
    let t = uuid::Uuid::new_v4();
    let k = uuid::Uuid::new_v4();
    let calls = [
        ("GET", format!("/v1/threads/{t}/control")),
        ("PUT", format!("/v1/threads/{t}/control")),
        ("POST", format!("/v1/threads/{t}/commands")),
        ("GET", format!("/v1/threads/{t}/commands?runnerDeviceId=dev_x")),
        ("GET", format!("/v1/threads/{t}/commands/{k}")),
        ("POST", format!("/v1/threads/{t}/commands/{k}/claim")),
        ("POST", format!("/v1/threads/{t}/commands/{k}/result")),
        ("POST", format!("/v1/threads/{t}/commands/{k}/cancel")),
        ("GET", "/v1/devices/dev_x/code-commands".to_string()),
    ];
    for (method, path) in calls {
        let url = format!("{}{path}", c.base);
        let req = match method {
            "GET" => c.http.get(&url),
            "PUT" => c.http.put(&url).json(&json!({})),
            _ => c.http.post(&url).json(&json!({})),
        };
        let resp = req.bearer_auth("not-a-token").send().unwrap();
        assert_eq!(resp.status().as_u16(), 401, "{method} {path}");
        let body: Value = resp.json().unwrap();
        assert_eq!(body["error"]["code"], "unauthenticated");
    }
}

#[test]
fn the_runner_lease() {
    let (_srv, mut c) = common::start(18821);
    let d = Devices::new(&mut c);
    let th = thread(&mut c);
    let path = format!("/v1/threads/{th}/control");
    let template = "/v1/threads/{threadId}/control";

    // A session that doesn't exist, or a malformed id.
    let (s, b) = c.call("get", template, &format!("/v1/threads/{}/control", uuid::Uuid::new_v4()), None);
    assert_eq!((s, b["error"]["code"].as_str()), (404, Some("thread_not_found")));
    assert_eq!(c.call("get", template, "/v1/threads/bad.id/control", None).0, 400);

    // No lease yet: nothing accepts control.
    let (s, b) = c.call("get", template, &path, None);
    assert_eq!(s, 200);
    assert_eq!(b["runnerDeviceId"], Value::Null);
    assert_eq!(b["enabled"], false);
    assert_eq!(b["expiresAt"], Value::Null);
    assert!(b["serverTime"].as_i64().unwrap() > 0);

    let exp = now_ms() + 45_000;
    // Signed by a different key than the runner's: refused.
    let mut forged = lease(&th, d.computer(), true, exp);
    forged["signature"] = lease(&th, (d.computer.0.as_str(), &d.phone.1), true, exp)["signature"].clone();
    assert_eq!(put_lease(&mut c, &th, forged).0, 403);
    // The signature binds the thread: a lease for another thread doesn't verify here.
    let other = lease("another-thread", d.computer(), true, exp);
    assert_eq!(put_lease(&mut c, &th, other).0, 403);
    // A device waiting for approval, or one that doesn't exist.
    let (s, b) = put_lease(&mut c, &th, lease(&th, d.pending(), true, exp));
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("device_not_trusted")));
    let ghost = DeviceKey::generate();
    assert_eq!(put_lease(&mut c, &th, lease(&th, ("dev_ghost", &ghost), true, exp)).0, 404);
    // Expiry already past, or more than 90 seconds ahead.
    assert_eq!(put_lease(&mut c, &th, lease(&th, d.computer(), true, now_ms() - 1)).0, 400);
    assert_eq!(put_lease(&mut c, &th, lease(&th, d.computer(), true, now_ms() + 120_000)).0, 400);
    // Fields outside the contract, or missing ones.
    let mut extra = lease(&th, d.computer(), true, exp);
    extra["extra"] = json!(1);
    assert_eq!(put_lease(&mut c, &th, extra).0, 400);
    assert_eq!(put_lease(&mut c, &th, json!({ "runnerDeviceId": d.computer.0, "enabled": true })).0, 400);

    // A good lease.
    let (s, b) = put_lease(&mut c, &th, lease(&th, d.computer(), true, exp));
    assert_eq!(s, 200);
    assert_eq!((b["runnerDeviceId"].as_str(), &b["enabled"], b["expiresAt"].as_i64()), (Some(d.computer.0.as_str()), &json!(true), Some(exp)));
    let (_, b) = c.call("get", template, &path, None);
    assert_eq!(b["enabled"], true);

    // Turned off locally.
    let (s, b) = put_lease(&mut c, &th, lease(&th, d.computer(), false, exp));
    assert_eq!((s, &b["enabled"]), (200, &json!(false)));

    // An organization that keeps content on computers refuses an enabled lease.
    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "sessionContent": "never" })));
    assert_eq!(put_lease(&mut c, &th, lease(&th, d.computer(), true, exp)).0, 409);
    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "sessionContent": "user" })));
    assert_eq!(put_lease(&mut c, &th, lease(&th, d.computer(), true, exp)).0, 200);
    common::assert_conforms(&c);
}

#[test]
fn a_command_from_phone_to_computer() {
    let (_srv, mut c) = common::start(18822);
    let d = Devices::new(&mut c);
    let th = thread(&mut c);
    assert_eq!(put_lease(&mut c, &th, lease(&th, d.computer(), true, now_ms() + 45_000)).0, 200);

    // Refusals before anything is queued.
    let mut forged = command(&th, d.phone(), d.computer(), false);
    forged["sealed"] = json!(e2e::b64u(b"something else"));
    let (s, b) = send(&mut c, &th, &forged);
    assert_eq!((s, b["error"]["code"].as_str()), (403, Some("invalid_signature")));
    let (s, b) = send(&mut c, &th, &command(&th, d.pending(), d.computer(), false));
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("device_not_trusted")));
    let (s, b) = send(&mut c, &th, &command(&th, d.computer(), d.phone(), false));
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("code_runner_changed")), "the phone holds no lease");
    let mut short_key = command(&th, d.phone(), d.computer(), false);
    short_key["lockedKey"] = json!(e2e::b64u(&[0u8; 32]));
    assert_eq!(send(&mut c, &th, &short_key).0, 400);
    let mut far = command(&th, d.phone(), d.computer(), false);
    let id = far["id"].as_str().unwrap().to_string();
    far["expiresAt"] = json!(now_ms() + 3_600_000);
    let m = format!(
        "nexus-code-command-v1\n{th}\n{id}\n{}\n{}\n{}\n{}\n{}",
        d.phone.0, d.computer.0, far["expiresAt"], far["lockedKey"].as_str().unwrap(), far["sealed"].as_str().unwrap()
    );
    far["signature"] = json!(B64.encode(d.phone.1.sign(&m)));
    let (s, b) = send(&mut c, &th, &far);
    assert_eq!((s, b["error"]["code"].as_str()), (400, Some("invalid_expiry")), "only a waiting command lives past a minute");
    assert_eq!(send(&mut c, &uuid::Uuid::new_v4().to_string(), &command(&th, d.phone(), d.computer(), false)).0, 404);
    assert!(ids(&inbox(&mut c, &d.computer.0).1).is_empty(), "nothing refused was queued");

    // Queued, and the server answers with exactly the ciphertext it was given.
    let cmd = command(&th, d.phone(), d.computer(), false);
    let id = cmd["id"].as_str().unwrap().to_string();
    let (s, b) = send(&mut c, &th, &cmd);
    assert_eq!(s, 200);
    assert_eq!(b["state"], "queued");
    for k in ["id", "senderDeviceId", "runnerDeviceId", "expiresAt", "lockedKey", "sealed", "signature"] {
        assert_eq!(b[k], cmd[k], "{k}");
    }
    assert_eq!(b["threadId"], th);
    // The runner can open it: the server relayed it untouched.
    let key = d.computer.1.unlock_content_key(&id, 0, &d.computer.0, &B64.decode(b["lockedKey"].as_str().unwrap()).unwrap()).unwrap();
    let plain = key.open_event(&id, 0, &B64.decode(b["sealed"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&plain).unwrap()["action"]["text"], "hi");

    // The same command again answers its state; a changed body under its id is a conflict.
    assert_eq!(send(&mut c, &th, &cmd).1["state"], "queued");
    let mut changed = command(&th, d.phone(), d.computer(), false);
    changed["id"] = json!(id);
    assert_eq!(send(&mut c, &th, &changed).0, 409);

    // The runner's queues.
    assert_eq!(ids(&thread_queue(&mut c, &th, &d.computer.0).1), std::slice::from_ref(&id));
    assert_eq!(ids(&inbox(&mut c, &d.computer.0).1), std::slice::from_ref(&id));
    assert!(ids(&inbox(&mut c, &d.phone.0).1).is_empty());
    assert_eq!(inbox(&mut c, &d.pending.0).0, 409);
    assert_eq!(inbox(&mut c, "dev_ghost").0, 404);
    assert_eq!(c.call("get", "/v1/threads/{threadId}/commands", &format!("/v1/threads/{th}/commands"), None).0, 400);

    // Only the addressed runner claims, with its own signature, and only once.
    assert_eq!(claim(&mut c, &th, &id, d.phone()).0, 403, "the phone is not the runner");
    let mut bad_sig = signed(d.computer(), "runnerDeviceId", "nexus-code-command-claim-v1\nwrong");
    let t = "/v1/threads/{threadId}/commands/{commandId}/claim";
    let (s, _) = c.call("post", t, &format!("/v1/threads/{th}/commands/{id}/claim"), Some(bad_sig.clone()));
    assert_eq!(s, 403);
    bad_sig["extra"] = json!(true);
    assert_eq!(c.call("post", t, &format!("/v1/threads/{th}/commands/{id}/claim"), Some(bad_sig)).0, 400);
    let (s, b) = claim(&mut c, &th, &id, d.computer());
    assert_eq!((s, &b["claimed"], &b["command"]["state"]), (200, &json!(true), &json!("claimed")));
    let (s, b) = claim(&mut c, &th, &id, d.computer());
    assert_eq!((s, &b["claimed"], &b["command"]["state"]), (200, &json!(false), &json!("claimed")), "never claimed twice");
    assert!(ids(&inbox(&mut c, &d.computer.0).1).is_empty(), "a claimed command leaves the queue");

    // A claimed command can't be cancelled: the computer may be running it.
    let (s, b) = cancel(&mut c, &th, &id, d.phone());
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("code_command_not_queued")));

    // The result, from the runner only.
    let (s, b) = finish(&mut c, &th, &id, d.phone(), "completed");
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("code_runner_changed")));
    let (s, b) = finish(&mut c, &th, &id, d.computer(), "completed");
    assert_eq!((s, &b["state"]), (200, &json!("completed")));
    assert_eq!(finish(&mut c, &th, &id, d.computer(), "completed").0, 200, "a repeated result is answered");
    let (s, b) = finish(&mut c, &th, &id, d.computer(), "rejected");
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("code_command_not_claimed")));
    assert_eq!(get_command(&mut c, &th, &id).1["state"], "completed");
    assert_eq!(send(&mut c, &th, &cmd).1["state"], "completed", "a resend never queues it again");
    assert_eq!(claim(&mut c, &th, &id, d.computer()).1["claimed"], false);

    // Unknown commands.
    let ghost = uuid::Uuid::new_v4().to_string();
    let (s, b) = get_command(&mut c, &th, &ghost);
    assert_eq!((s, b["error"]["code"].as_str()), (404, Some("code_command_not_found")));
    assert_eq!(claim(&mut c, &th, &ghost, d.computer()).0, 404);
    assert_eq!(get_command(&mut c, &th, "NOT-A-UUID").0, 400);
    common::assert_conforms(&c);
}

#[test]
fn cancel_before_a_computer_claims() {
    let (_srv, mut c) = common::start(18823);
    let d = Devices::new(&mut c);
    let th = thread(&mut c);
    put_lease(&mut c, &th, lease(&th, d.computer(), true, now_ms() + 45_000));
    let cmd = command(&th, d.phone(), d.computer(), false);
    let id = cmd["id"].as_str().unwrap().to_string();
    assert_eq!(send(&mut c, &th, &cmd).0, 200);

    // A result for a command nobody claimed.
    assert_eq!(finish(&mut c, &th, &id, d.computer(), "completed").1["error"]["code"], "code_command_not_claimed");
    // Only the sending device cancels, with its own signature.
    let (s, b) = cancel(&mut c, &th, &id, d.computer());
    assert_eq!((s, b["error"]["code"].as_str()), (403, Some("code_command_not_sender")));
    let mut forged = signed(d.phone(), "senderDeviceId", &format!("nexus-code-command-cancel-v1\n{th}\n{id}\n{}", d.computer.0));
    let t = "/v1/threads/{threadId}/commands/{commandId}/cancel";
    let (s, _) = c.call("post", t, &format!("/v1/threads/{th}/commands/{id}/cancel"), Some(forged.clone()));
    assert_eq!(s, 403);
    forged.as_object_mut().unwrap().remove("signature");
    assert_eq!(c.call("post", t, &format!("/v1/threads/{th}/commands/{id}/cancel"), Some(forged)).0, 400);

    let (s, b) = cancel(&mut c, &th, &id, d.phone());
    assert_eq!((s, &b["state"]), (200, &json!("cancelled")));
    assert_eq!(cancel(&mut c, &th, &id, d.phone()).1["state"], "cancelled", "a repeated cancel");
    assert_eq!(send(&mut c, &th, &cmd).1["state"], "cancelled", "a resend stays cancelled");
    assert_eq!(get_command(&mut c, &th, &id).1["state"], "cancelled");
    assert!(ids(&inbox(&mut c, &d.computer.0).1).is_empty(), "no computer receives it");
    let (s, b) = claim(&mut c, &th, &id, d.computer());
    assert_eq!((s, &b["claimed"]), (200, &json!(false)));
    common::assert_conforms(&c);
}

#[test]
fn offline_disabled_waiting_and_a_full_mailbox() {
    let (_srv, mut c) = common::start(18824);
    let d = Devices::new(&mut c);
    let th = thread(&mut c);

    // No lease at all: control is off.
    let (s, b) = send(&mut c, &th, &command(&th, d.phone(), d.computer(), false));
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("code_control_disabled")));
    // Turned off locally: nothing queues, not even a waiting command.
    put_lease(&mut c, &th, lease(&th, d.computer(), false, now_ms() + 45_000));
    assert_eq!(send(&mut c, &th, &command(&th, d.phone(), d.computer(), false)).1["error"]["code"], "code_control_disabled");
    assert_eq!(send(&mut c, &th, &command(&th, d.phone(), d.computer(), true)).1["error"]["code"], "code_control_disabled");

    // On, then the lease lapses: the computer is asleep.
    assert_eq!(put_lease(&mut c, &th, lease(&th, d.computer(), true, now_ms() + 300)).0, 200);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (s, b) = send(&mut c, &th, &command(&th, d.phone(), d.computer(), false));
    assert_eq!((s, b["error"]["code"].as_str()), (409, Some("code_control_offline")));
    // A waiting command needs the v2 signature that binds the choice to wait.
    let mut v1_signed = command(&th, d.phone(), d.computer(), false);
    v1_signed["waits"] = json!(true);
    assert_eq!(send(&mut c, &th, &v1_signed).0, 403);
    let waiting = command(&th, d.phone(), d.computer(), true);
    let (s, b) = send(&mut c, &th, &waiting);
    assert_eq!((s, &b["state"], &b["waits"]), (200, &json!("queued"), &json!(true)));
    assert_eq!(inbox(&mut c, &d.computer.0).1["commands"][0]["waits"], true);

    // The mailbox is bounded, and a page holds at most 20, oldest first.
    put_lease(&mut c, &th, lease(&th, d.computer(), true, now_ms() + 45_000));
    let mut queued = vec![waiting["id"].as_str().unwrap().to_string()];
    let full = loop {
        let cmd = command(&th, d.phone(), d.computer(), false);
        let (s, b) = send(&mut c, &th, &cmd);
        if s != 200 {
            break (s, b);
        }
        queued.push(cmd["id"].as_str().unwrap().to_string());
        assert!(queued.len() <= 100);
    };
    assert_eq!((full.0, full.1["error"]["code"].as_str()), (429, Some("code_mailbox_full")));
    assert_eq!(queued.len(), 100);
    assert_eq!(ids(&inbox(&mut c, &d.computer.0).1), queued[..20]);
    assert_eq!(ids(&thread_queue(&mut c, &th, &d.computer.0).1), queued[..20]);
    common::assert_conforms(&c);
}

#[test]
fn commands_stay_with_their_thread() {
    let (_srv, mut c) = common::start(18825);
    let d = Devices::new(&mut c);
    let (a, b) = (thread(&mut c), thread(&mut c));
    for th in [&a, &b] {
        put_lease(&mut c, th, lease(th, d.computer(), true, now_ms() + 45_000));
    }
    let in_a = command(&a, d.phone(), d.computer(), false);
    let in_b = command(&b, d.phone(), d.computer(), false);
    send(&mut c, &a, &in_a);
    send(&mut c, &b, &in_b);
    let (ia, ib) = (in_a["id"].as_str().unwrap(), in_b["id"].as_str().unwrap());
    // A command signed for thread a does not verify when posted to thread b.
    let mut moved = in_a.clone();
    moved["id"] = json!(uuid::Uuid::new_v4().to_string());
    assert_eq!(send(&mut c, &b, &moved).0, 403);
    assert_eq!(ids(&thread_queue(&mut c, &a, &d.computer.0).1), [ia]);
    assert_eq!(ids(&inbox(&mut c, &d.computer.0).1).len(), 2);
    // One thread's command can't be read or claimed through another.
    assert_eq!(get_command(&mut c, &b, ia).0, 404);
    assert_eq!(claim(&mut c, &b, ia, d.computer()).0, 404);
    assert_eq!(claim(&mut c, &b, ib, d.computer()).1["claimed"], true);
    common::assert_conforms(&c);
}
