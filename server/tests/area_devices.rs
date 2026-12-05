//! The Devices area: revocation, recovery, per-device copies, holders, and the organization's
//! recovery key and team key copies. Every response is checked against the contract.

mod common;

use base64::Engine;
use common::{approve, assert_conforms, device, start, Checker, B64};
use nectere_crypto::e2e::{self, ContentKey, DeviceKey, HolderKey, HolderKind, RecoveryCode};
use serde_json::{json, Value};

const PERSON: &str = "local-user";

fn new_thread() -> String {
    uuid::Uuid::new_v4().hyphenated().to_string()
}

/// The encryption key a device or holder lists.
fn enc_of(c: &mut Checker, id: &str) -> [u8; 32] {
    let (_, list) = c.call("get", "/v1/devices", "/v1/devices", None);
    let d = list["devices"].as_array().unwrap().iter().find(|d| d["id"] == id).unwrap().clone();
    B64.decode(d["encryptionKey"].as_str().unwrap()).unwrap().try_into().unwrap()
}

/// Stores copies of a fresh content key (version 1) for `holders`, signed by `sender`.
fn share_thread(c: &mut Checker, thread: &str, sender: (&str, &DeviceKey), holders: &[&str]) -> ContentKey {
    let key = ContentKey::generate(0);
    let mut keys = vec![];
    for h in holders {
        let enc = enc_of(c, h);
        let locked = key.lock_for(thread, h, &enc).unwrap();
        let sig = sender.1.sign(&e2e::thread_key_message(thread, 0, h, &locked).unwrap());
        keys.push(json!({ "deviceId": h, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }));
    }
    let (st, _) = c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("/v1/threads/{thread}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": sender.0, "keys": keys })),
    );
    assert_eq!(st, 200);
    key
}

fn revoke(c: &mut Checker, id: &str, revoker: &str, sig: Vec<u8>) -> (u16, Value) {
    c.call(
        "post",
        "/v1/devices/{id}/revoke",
        &format!("/v1/devices/{id}/revoke"),
        Some(json!({ "revokerDeviceId": revoker, "signature": B64.encode(sig) })),
    )
}

fn revocation(signer: &DeviceKey, id: &str) -> Vec<u8> {
    signer.sign(&e2e::revocation_message(id).unwrap()).to_vec()
}

fn device_keys(c: &mut Checker, id: &str, query: &str) -> (u16, Value) {
    c.call("get", "/v1/devices/{id}/keys", &format!("/v1/devices/{id}/keys{query}"), None)
}

#[test]
fn revocation_is_final_and_takes_effect_everywhere() {
    let (_srv, mut c) = start(18840);
    let (a, ka) = device(&mut c, "a");
    let (b, kb) = device(&mut c, "b");
    approve(&mut c, (&a, &ka), &b, &kb);
    let (p, kp) = device(&mut c, "pending");
    let (t1, t2) = (new_thread(), new_thread());
    share_thread(&mut c, &t1, (&a, &ka), &[&a, &b]);
    share_thread(&mut c, &t2, (&a, &ka), &[&a, &b]);

    // A trusted holder's copies, in pages.
    let (st, page) = device_keys(&mut c, &b, "?limit=1");
    assert_eq!(st, 200);
    assert_eq!(page["keys"].as_array().unwrap().len(), 1);
    let next = page["nextAfter"].as_str().unwrap().to_string();
    let (_, page2) = device_keys(&mut c, &b, &format!("?limit=1&after={next}"));
    assert_eq!(page2["keys"].as_array().unwrap().len(), 1);
    assert!(page2["nextAfter"].is_null());
    assert_ne!(page["keys"][0]["threadId"], page2["keys"][0]["threadId"]);
    let (_, all) = device_keys(&mut c, &b, "");
    assert_eq!(all["keys"].as_array().unwrap().len(), 2);
    assert_eq!(device_keys(&mut c, &b, "?limit=0").0, 400);
    assert_eq!(device_keys(&mut c, &b, "?after=nonsense").0, 400);
    assert_eq!(device_keys(&mut c, "dev_nope", "").0, 404);
    assert_eq!(device_keys(&mut c, &p, "").1["error"]["code"], "device_not_trusted");

    // Refusals: malformed, unknown revoker, untrusted revoker, wrong signer, wrong message.
    let (st, _) = c.call(
        "post",
        "/v1/devices/{id}/revoke",
        &format!("/v1/devices/{b}/revoke"),
        Some(json!({ "revokerDeviceId": a, "signature": "short" })),
    );
    assert_eq!(st, 400);
    assert_eq!(revoke(&mut c, &b, "dev_nope", revocation(&ka, &b)).0, 404);
    assert_eq!(revoke(&mut c, "dev_nope", &a, revocation(&ka, "dev_nope")).0, 404);
    let (st, e) = revoke(&mut c, &b, &p, revocation(&kp, &b));
    assert_eq!((st, e["error"]["code"].as_str()), (409, Some("device_not_trusted")));
    let (st, e) = revoke(&mut c, &b, &a, revocation(&kb, &b));
    assert_eq!((st, e["error"]["code"].as_str()), (403, Some("invalid_signature")));
    assert_eq!(revoke(&mut c, &b, &a, revocation(&ka, &a)).0, 403);
    // Without a token.
    let token = c.token.take();
    assert_eq!(revoke(&mut c, &b, &a, revocation(&ka, &b)).0, 401);
    c.token = token;

    // Revoke b with a's signature.
    let (st, d) = revoke(&mut c, &b, &a, revocation(&ka, &b));
    assert_eq!(st, 200);
    assert_eq!(d["state"], "revoked");
    assert!(d["revokedAt"].is_string());
    let (st, e) = revoke(&mut c, &b, &a, revocation(&ka, &b));
    assert_eq!((st, e["error"]["code"].as_str()), (409, Some("device_revoked")));

    // The directory says revoked, trust stays approvals, and its copies are gone.
    let (_, list) = c.call("get", "/v1/devices", "/v1/devices", None);
    assert_eq!(list["trust"], "approvals");
    assert_eq!(list["devices"].as_array().unwrap().iter().find(|d| d["id"] == b.as_str()).unwrap()["state"], "revoked");
    assert_eq!(device_keys(&mut c, &b, "").1["error"]["code"], "device_not_trusted");
    let (st, _) = c.call("get", "/v1/threads/{threadId}/keys", &format!("/v1/threads/{t1}/keys?device={b}"), None);
    assert_eq!(st, 404);
    assert_eq!(device_keys(&mut c, &a, "").1["keys"].as_array().unwrap().len(), 2);

    // A revoked device cannot upload copies, receive them, or approve.
    let key = ContentKey::generate(0);
    let t3 = new_thread();
    let locked = key.lock_for(&t3, &a, &ka.encryption_key()).unwrap();
    let sig = kb.sign(&e2e::thread_key_message(&t3, 0, &a, &locked).unwrap());
    let (st, _) = c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("/v1/threads/{t3}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": b, "keys": [{ "deviceId": a, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] })),
    );
    assert_eq!(st, 403, "a revoked sender is refused");
    let locked = key.lock_for(&t3, &b, &kb.encryption_key()).unwrap();
    let sig = ka.sign(&e2e::thread_key_message(&t3, 0, &b, &locked).unwrap());
    let (st, _) = c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("/v1/threads/{t3}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": a, "keys": [{ "deviceId": b, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] })),
    );
    assert_eq!(st, 403, "a revoked recipient is refused");
    let msg = e2e::approval_message(&p, &kp.encryption_key(), &kp.signing_key()).unwrap();
    let (st, _) = c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{p}/approve"),
        Some(json!({ "approverDeviceId": b, "signature": B64.encode(kb.sign(&msg)) })),
    );
    assert_eq!(st, 403, "a revoked device cannot approve");
    // Nor be approved again.
    let msg = e2e::approval_message(&b, &kb.encryption_key(), &kb.signing_key()).unwrap();
    let (st, _) = c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{b}/approve"),
        Some(json!({ "approverDeviceId": a, "signature": B64.encode(ka.sign(&msg)) })),
    );
    assert_eq!(st, 409, "revoked is final");

    // Holders: trusted and revoked, not pending; only the one member.
    let (st, h) = c.call("get", "/v1/orgs/members/{userId}/holders", &format!("/v1/orgs/members/{PERSON}/holders"), None);
    assert_eq!(st, 200);
    let ids: Vec<&str> = h["holders"].as_array().unwrap().iter().map(|h| h["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![a.as_str(), b.as_str()]);
    assert!(h["teamKeyId"].is_null());
    let (st, _) = c.call("get", "/v1/orgs/members/{userId}/holders", "/v1/orgs/members/someone/holders", None);
    assert_eq!(st, 404);

    // A device may revoke itself.
    let (st, d) = revoke(&mut c, &a, &a, revocation(&ka, &a));
    assert_eq!((st, d["state"].as_str()), (200, Some("revoked")));
    assert_conforms(&c);
}

/// Registers a recovery code for the person and approves it from `approver`; returns its id and key.
fn recovery_code(c: &mut Checker, approver: (&str, &DeviceKey)) -> (String, HolderKey) {
    let holder = HolderKey::from_recovery_code(&RecoveryCode::generate(), PERSON).unwrap();
    let (st, d) = c.call(
        "post",
        "/v1/devices",
        "/v1/devices",
        Some(json!({ "name": "recovery code", "kind": "recovery_code", "encryptionKey": B64.encode(holder.encryption_key()) })),
    );
    assert_eq!(st, 201);
    let id = d["id"].as_str().unwrap().to_string();
    let (st, _) = approve_holder(c, approver, &id, &holder);
    assert_eq!(st, 200);
    (id, holder)
}

fn approve_holder(c: &mut Checker, approver: (&str, &DeviceKey), id: &str, holder: &HolderKey) -> (u16, Value) {
    let msg = e2e::holder_approval_message(id, HolderKind::RecoveryCode, &holder.encryption_key()).unwrap();
    c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{id}/approve"),
        Some(json!({ "approverDeviceId": approver.0, "signature": B64.encode(approver.1.sign(&msg)) })),
    )
}

fn challenge(c: &mut Checker) -> (u16, Value) {
    c.call("post", "/v1/devices/recover/challenge", "/v1/devices/recover/challenge", None)
}

fn opened(ch: &Value, holder_id: &str, holder: &HolderKey) -> String {
    let item = ch["challenges"].as_array().unwrap().iter().find(|i| i["holderId"] == holder_id).unwrap();
    let sealed = B64.decode(item["sealed"].as_str().unwrap()).unwrap();
    B64.encode(*holder.open_recovery_challenge(PERSON, holder_id, &sealed).unwrap())
}

fn recover_body(new: &DeviceKey, holder_id: &str, proof: Option<&str>) -> Value {
    let mut body = json!({
        "name": "new laptop",
        "encryptionKey": B64.encode(new.encryption_key()),
        "signingKey": B64.encode(new.signing_key()),
        "holderId": holder_id,
    });
    if let Some(p) = proof {
        body["challenge"] = json!(p);
    }
    body
}

fn recover(c: &mut Checker, body: Value) -> (u16, Value) {
    c.call("post", "/v1/devices/recover", "/v1/devices/recover", Some(body))
}

#[test]
fn recovery_with_a_recovery_code() {
    let (_srv, mut c) = start(18841);
    let (a, ka) = device(&mut c, "a");
    let (st, e) = challenge(&mut c);
    assert_eq!((st, e["error"]["code"].as_str()), (409, Some("no_recovery_key")));

    let (r, hr) = recovery_code(&mut c, (&a, &ka));
    // A recovery key never signs, and a second one of the same kind is refused.
    let (p, kp) = device(&mut c, "pending");
    let msg = e2e::approval_message(&p, &kp.encryption_key(), &kp.signing_key()).unwrap();
    let (st, e) = c.call(
        "post",
        "/v1/devices/{id}/approve",
        &format!("/v1/devices/{p}/approve"),
        Some(json!({ "approverDeviceId": r, "signature": B64.encode(ka.sign(&msg)) })),
    );
    assert_eq!((st, e["error"]["code"].as_str()), (403, Some("recovery_key_cannot_sign")));
    assert_eq!(revoke(&mut c, &p, &r, revocation(&ka, &p)).1["error"]["code"], "recovery_key_cannot_sign");
    let thread = new_thread();
    share_thread(&mut c, &thread, (&a, &ka), &[&a, &r]);

    // The sealed challenge opens with the recovery code's key; a wrong proof closes it.
    let (st, ch) = challenge(&mut c);
    assert_eq!(st, 201);
    assert_eq!(ch["challenges"][0]["kind"], "recovery_code");
    let good = opened(&ch, &r, &hr);
    let new = DeviceKey::generate();
    let (st, e) = recover(&mut c, recover_body(&new, &r, None));
    assert_eq!((st, e["error"]["code"].as_str()), (403, Some("recovery_proof_required")));
    let (st, _) = recover(&mut c, recover_body(&new, &r, Some("not-base64!")));
    assert_eq!(st, 400);
    let mut bad_name = recover_body(&new, &r, Some(&good));
    bad_name["name"] = json!("");
    assert_eq!(recover(&mut c, bad_name).0, 400);
    let (st, e) = recover(&mut c, recover_body(&new, &r, Some(&B64.encode([7u8; 32]))));
    assert_eq!((st, e["error"]["code"].as_str()), (403, Some("invalid_recovery_proof")));
    let (st, _) = recover(&mut c, recover_body(&new, &r, Some(&good)));
    assert_eq!(st, 403, "a challenge is tried once");
    // A proof for one holder does not pass for another id.
    let (_, ch) = challenge(&mut c);
    let good = opened(&ch, &r, &hr);
    assert_eq!(recover(&mut c, recover_body(&new, &a, Some(&good))).0, 403);

    // Recover: every device is revoked, the recovery key stays trusted with its copies.
    let (_, ch) = challenge(&mut c);
    let good = opened(&ch, &r, &hr);
    let (st, d) = recover(&mut c, recover_body(&new, &r, Some(&good)));
    assert_eq!(st, 201);
    assert_eq!(d["state"], "trusted");
    assert!(d["approvedBy"].is_null());
    let n = d["id"].as_str().unwrap().to_string();
    let (_, list) = c.call("get", "/v1/devices", "/v1/devices", None);
    let state = |id: &str| list["devices"].as_array().unwrap().iter().find(|d| d["id"] == id).unwrap()["state"].clone();
    assert_eq!(state(&a), "revoked");
    assert_eq!(state(&p), "revoked");
    assert_eq!(state(&r), "trusted");
    assert_eq!(list["trust"], "approvals");
    assert_eq!(device_keys(&mut c, &r, "").1["keys"].as_array().unwrap().len(), 1);
    assert_eq!(device_keys(&mut c, &a, "").0, 409);
    let (st, _) = c.call("get", "/v1/threads/{threadId}/keys", &format!("/v1/threads/{thread}/keys?device={a}"), None);
    assert_eq!(st, 404);
    // The recovered device opens the history with the recovery key, then approves it again.
    let (_, copy) = device_keys(&mut c, &r, "");
    let locked = B64.decode(copy["keys"][0]["lockedKey"].as_str().unwrap()).unwrap();
    assert!(hr.unlock_content_key(&thread, 0, &r, &locked).is_ok());
    let (st, again) = approve_holder(&mut c, (&n, &new), &r, &hr);
    assert_eq!(st, 200);
    assert_eq!(again["approvedBy"], n.as_str());
    // A revoked device cannot take part any more.
    assert_eq!(approve_holder(&mut c, (&a, &ka), &r, &hr).0, 403);

    // At most five challenges an hour (three were issued above).
    assert_eq!(challenge(&mut c).0, 201);
    assert_eq!(challenge(&mut c).0, 201);
    let (st, e) = challenge(&mut c);
    assert_eq!((st, e["error"]["code"].as_str()), (429, Some("too_many_recovery_challenges")));
    assert_conforms(&c);
}

fn org_copy(thread: &str, version: i64, org: &str, sender: (&str, &DeviceKey), org_key: &[u8; 32]) -> Value {
    let key = ContentKey::generate((version - 1) as u64);
    let locked = key.lock_for(thread, org, org_key).unwrap();
    let sig = sender.1.sign(&e2e::org_thread_key_message(thread, (version - 1) as u64, org, &locked).unwrap());
    json!({ "keyVersion": version, "orgKeyId": org, "lockedKey": B64.encode(&locked), "senderDeviceId": sender.0, "signature": B64.encode(sig) })
}

fn put_org(c: &mut Checker, thread: &str, body: Value) -> (u16, Value) {
    c.call("put", "/v1/threads/{threadId}/org-key", &format!("/v1/threads/{thread}/org-key"), Some(body))
}

#[test]
fn organization_recovery_key() {
    let (_srv, mut c) = start(18842);
    let (a, ka) = device(&mut c, "a");
    let (b, kb) = device(&mut c, "b");
    approve(&mut c, (&a, &ka), &b, &kb);
    let thread = new_thread();
    share_thread(&mut c, &thread, (&a, &ka), &[&a, &b]);

    let (st, k) = c.call("get", "/v1/orgs/recovery-key", "/v1/orgs/recovery-key", None);
    assert_eq!((st, k["key"].is_null()), (200, true));
    let (_, cov) = c.call("get", "/v1/orgs/recovery-key/coverage", "/v1/orgs/recovery-key/coverage", None);
    assert!(cov["keyId"].is_null());
    let org = HolderKey::generate();
    let early = org_copy(&thread, 1, "ork_000000000000", (&a, &ka), &org.encryption_key());
    let (st, e) = put_org(&mut c, &thread, early);
    assert_eq!((st, e["error"]["code"].as_str()), (409, Some("org_recovery_key_required")));

    let (st, _) = c.call("put", "/v1/orgs/recovery-key", "/v1/orgs/recovery-key", Some(json!({ "encryptionKey": "short" })));
    assert_eq!(st, 400);
    let body = json!({ "encryptionKey": B64.encode(org.encryption_key()) });
    let (st, k) = c.call("put", "/v1/orgs/recovery-key", "/v1/orgs/recovery-key", Some(body.clone()));
    assert_eq!(st, 200);
    assert_eq!(k["key"]["fingerprint"], e2e::org_key_fingerprint(&org.encryption_key()));
    let ork = k["key"]["id"].as_str().unwrap().to_string();
    let (_, same) = c.call("put", "/v1/orgs/recovery-key", "/v1/orgs/recovery-key", Some(body));
    assert_eq!(same["key"]["id"], ork.as_str(), "the same key changes nothing");
    let (_, cov) = c.call("get", "/v1/orgs/recovery-key/coverage", "/v1/orgs/recovery-key/coverage", None);
    assert_eq!(cov["members"][0]["lockedThreads"], 0);
    assert_eq!(cov["members"][0]["confirmed"], false);

    // Refusals.
    let ek = org.encryption_key();
    assert_eq!(put_org(&mut c, &thread, org_copy(&thread, 1, "ork_other", (&a, &ka), &ek)).1["error"]["code"], "org_key_replaced");
    assert_eq!(put_org(&mut c, &thread, org_copy(&thread, 2, &ork, (&a, &ka), &ek)).1["error"]["code"], "key_version_not_held");
    assert_eq!(put_org(&mut c, "not-a-uuid", org_copy(&thread, 1, &ork, (&a, &ka), &ek)).0, 400);
    let mut forged = org_copy(&thread, 1, &ork, (&a, &kb), &ek);
    forged["senderDeviceId"] = json!(a);
    assert_eq!(put_org(&mut c, &thread, forged).1["error"]["code"], "invalid_signature");
    assert_eq!(put_org(&mut c, &thread, org_copy(&thread, 1, &ork, ("dev_nope", &ka), &ek)).0, 404);
    let (p, kp) = device(&mut c, "pending");
    assert_eq!(put_org(&mut c, &thread, org_copy(&thread, 1, &ork, (&p, &kp), &ek)).1["error"]["code"], "device_not_trusted");

    // Stored once; the auditor (the owner) reads it.
    let good = org_copy(&thread, 1, &ork, (&b, &kb), &ek);
    let (st, r) = put_org(&mut c, &thread, good.clone());
    assert_eq!((st, r["stored"].as_bool()), (200, Some(true)));
    assert_eq!(put_org(&mut c, &thread, good).1["stored"], false);
    let (st, list) = c.call("get", "/v1/threads/{threadId}/org-keys", &format!("/v1/threads/{thread}/org-keys"), None);
    assert_eq!(st, 200);
    let copy = &list["keys"][0];
    assert_eq!(copy["senderDeviceId"], b.as_str());
    let locked = B64.decode(copy["lockedKey"].as_str().unwrap()).unwrap();
    assert!(org.unlock_content_key(&thread, 0, &ork, &locked).is_ok());
    let (st, _) = c.call("get", "/v1/threads/{threadId}/org-keys", &format!("/v1/threads/{}/org-keys", new_thread()), None);
    assert_eq!(st, 404);
    let (_, cov) = c.call("get", "/v1/orgs/recovery-key/coverage", "/v1/orgs/recovery-key/coverage", None);
    assert_eq!(cov["members"][0]["lockedThreads"], 1);
    assert_eq!(cov["members"][0]["confirmed"], true);

    // A revoked sender is refused.
    revoke(&mut c, &b, &a, revocation(&ka, &b));
    assert_eq!(put_org(&mut c, &thread, org_copy(&thread, 1, &ork, (&b, &kb), &ek)).1["error"]["code"], "device_not_trusted");

    // Replacing the key keeps the old copies; a copy for the old key is refused.
    let org2 = HolderKey::generate();
    let (_, k2) = c.call("put", "/v1/orgs/recovery-key", "/v1/orgs/recovery-key", Some(json!({ "encryptionKey": B64.encode(org2.encryption_key()) })));
    assert_ne!(k2["key"]["id"], ork.as_str());
    assert_eq!(put_org(&mut c, &thread, org_copy(&thread, 1, &ork, (&a, &ka), &ek)).1["error"]["code"], "org_key_replaced");
    let (_, list) = c.call("get", "/v1/threads/{threadId}/org-keys", &format!("/v1/threads/{thread}/org-keys"), None);
    assert_eq!(list["keys"].as_array().unwrap().len(), 1);
    assert_conforms(&c);
}

fn team_copy(epoch: i32, holder: &str, holder_key: &[u8; 32], team: &HolderKey, sender: &DeviceKey) -> Value {
    let locked = team.lock_team_key_for("local", epoch, holder, holder_key).unwrap();
    let sig = sender.sign(&e2e::team_key_message("local", epoch, holder, &locked).unwrap());
    json!({ "epoch": epoch, "holderId": holder, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) })
}

fn create_team(c: &mut Checker, epoch: i32, team: &HolderKey, sender: &str, copies: Vec<Value>) -> (u16, Value) {
    c.call(
        "post",
        "/v1/orgs/team-key",
        "/v1/orgs/team-key",
        Some(json!({ "epoch": epoch, "encryptionKey": B64.encode(team.encryption_key()), "senderDeviceId": sender, "copies": copies })),
    )
}

fn put_copies(c: &mut Checker, sender: &str, copies: Vec<Value>) -> (u16, Value) {
    c.call("put", "/v1/orgs/team-key/copies", "/v1/orgs/team-key/copies", Some(json!({ "senderDeviceId": sender, "copies": copies })))
}

fn team_thread_copy(thread: &str, tk: &str, team: &HolderKey, sender: (&str, &DeviceKey)) -> Value {
    let key = ContentKey::generate(0);
    let locked = key.lock_for(thread, tk, &team.encryption_key()).unwrap();
    let sig = sender.1.sign(&e2e::team_thread_key_message(thread, 0, tk, &locked).unwrap());
    json!({ "keyVersion": 1, "teamKeyId": tk, "lockedKey": B64.encode(&locked), "senderDeviceId": sender.0, "signature": B64.encode(sig) })
}

fn put_team_thread(c: &mut Checker, thread: &str, body: Value) -> (u16, Value) {
    c.call("put", "/v1/threads/{threadId}/team-key", &format!("/v1/threads/{thread}/team-key"), Some(body))
}

fn team_key(c: &mut Checker, query: &str) -> (u16, Value) {
    c.call("get", "/v1/orgs/team-key", &format!("/v1/orgs/team-key{query}"), None)
}

#[test]
fn team_key_epochs_and_copies() {
    let (_srv, mut c) = start(18843);
    let (a, ka) = device(&mut c, "a");
    let (b, kb) = device(&mut c, "b");
    approve(&mut c, (&a, &ka), &b, &kb);
    let thread = new_thread();
    share_thread(&mut c, &thread, (&a, &ka), &[&a, &b]);

    let (st, k) = team_key(&mut c, "");
    assert_eq!((st, k["key"].is_null()), (200, true));
    let team = HolderKey::generate();
    let (st, e) = put_team_thread(&mut c, &thread, team_thread_copy(&thread, "tk_none", &team, (&a, &ka)));
    assert_eq!((st, e["error"]["code"].as_str()), (409, Some("team_key_retired")));

    // Epoch 1, with copies for a and b; refusals first.
    let copies = vec![team_copy(1, &a, &ka.encryption_key(), &team, &ka), team_copy(1, &b, &kb.encryption_key(), &team, &ka)];
    assert_eq!(create_team(&mut c, 2, &team, &a, copies.clone()).1["error"]["code"], "team_key_epoch_gap");
    let forged = vec![team_copy(1, &a, &ka.encryption_key(), &team, &kb)];
    assert_eq!(create_team(&mut c, 1, &team, &a, forged).1["error"]["code"], "invalid_signature");
    let (p, kp) = device(&mut c, "pending");
    let to_pending = vec![team_copy(1, &p, &kp.encryption_key(), &team, &ka)];
    assert_eq!(create_team(&mut c, 1, &team, &a, to_pending).1["error"]["code"], "device_not_trusted");
    assert_eq!(create_team(&mut c, 1, &team, &p, vec![]).1["error"]["code"], "device_not_trusted");
    let to_nobody = vec![team_copy(1, "dev_nobody", &kp.encryption_key(), &team, &ka)];
    assert_eq!(create_team(&mut c, 1, &team, &a, to_nobody).1["error"]["code"], "holder_not_found");
    let (st, k1) = create_team(&mut c, 1, &team, &a, copies);
    assert_eq!(st, 201);
    let tk1 = k1["id"].as_str().unwrap().to_string();
    assert_eq!(create_team(&mut c, 1, &team, &a, vec![]).1["error"]["code"], "team_key_epoch_taken");
    assert_eq!(create_team(&mut c, 2, &team, &a, vec![]).1["error"]["code"], "team_key_current");

    // A holder's copies, and the holders' coverage.
    let (st, mine) = team_key(&mut c, &format!("?holder={b}"));
    assert_eq!(st, 200);
    assert_eq!(mine["key"]["id"], tk1.as_str());
    let locked = B64.decode(mine["copies"][0]["lockedKey"].as_str().unwrap()).unwrap();
    let opened = kb.unlock_team_key("local", 1, &b, &locked).unwrap();
    assert_eq!(opened.encryption_key(), team.encryption_key());
    assert_eq!(team_key(&mut c, &format!("?holder={p}")).1["error"]["code"], "device_not_trusted");
    assert_eq!(team_key(&mut c, "?holder=dev_nope").0, 404);
    let (_, h) = c.call("get", "/v1/orgs/members/{userId}/holders", &format!("/v1/orgs/members/{PERSON}/holders"), None);
    assert_eq!(h["teamKeyId"], tk1.as_str());
    assert!(h["holders"].as_array().unwrap().iter().all(|h| h["hasCurrentTeamKey"] == true));

    // Hand epoch 1 to a newly approved device.
    let (d, kd) = device(&mut c, "d");
    approve(&mut c, (&a, &ka), &d, &kd);
    let for_d = team_copy(1, &d, &kd.encryption_key(), &team, &kb);
    assert_eq!(put_copies(&mut c, &d, vec![team_copy(1, &a, &ka.encryption_key(), &team, &kd)]).1["error"]["code"], "team_key_not_held");
    assert_eq!(put_copies(&mut c, &b, vec![team_copy(9, &d, &kd.encryption_key(), &team, &kb)]).1["error"]["code"], "team_key_not_found");
    assert_eq!(put_copies(&mut c, &b, vec![team_copy(1, &d, &kd.encryption_key(), &team, &ka)]).1["error"]["code"], "invalid_signature");
    assert_eq!(put_copies(&mut c, &b, vec![team_copy(1, &p, &kp.encryption_key(), &team, &kb)]).1["error"]["code"], "device_not_trusted");
    let (st, r) = put_copies(&mut c, &b, vec![for_d.clone()]);
    assert_eq!((st, r["stored"].as_i64()), (200, Some(1)));
    assert_eq!(put_copies(&mut c, &b, vec![for_d]).1["alreadyPresent"], 1);

    // A thread's copy for the team key.
    let good = team_thread_copy(&thread, &tk1, &team, (&a, &ka));
    let mut forged = team_thread_copy(&thread, &tk1, &team, (&a, &kb));
    forged["senderDeviceId"] = json!(a);
    assert_eq!(put_team_thread(&mut c, &thread, forged).1["error"]["code"], "invalid_signature");
    assert_eq!(put_team_thread(&mut c, &new_thread(), good.clone()).1["error"]["code"], "key_version_not_held");
    let (st, r) = put_team_thread(&mut c, &thread, good.clone());
    assert_eq!((st, r["stored"].as_bool()), (200, Some(true)));
    assert_eq!(put_team_thread(&mut c, &thread, good).1["stored"], false);
    let (st, list) = c.call("get", "/v1/threads/{threadId}/team-keys", &format!("/v1/threads/{thread}/team-keys"), None);
    assert_eq!(st, 200);
    let locked = B64.decode(list["keys"][0]["lockedKey"].as_str().unwrap()).unwrap();
    assert!(opened.unlock_content_key(&thread, 0, &tk1, &locked).is_ok());
    let (st, _) = c.call("get", "/v1/threads/{threadId}/team-keys", &format!("/v1/threads/{}/team-keys", new_thread()), None);
    assert_eq!(st, 404);

    // Revoking a holder of the current epoch retires it and deletes the holder's copies.
    revoke(&mut c, &d, &a, revocation(&ka, &d));
    let (_, k) = team_key(&mut c, "");
    assert_eq!(k["key"]["retiredReason"], "device_revoked");
    assert_eq!(team_key(&mut c, &format!("?holder={d}")).1["error"]["code"], "device_not_trusted");
    assert_eq!(put_team_thread(&mut c, &thread, team_thread_copy(&thread, &tk1, &team, (&a, &ka))).1["error"]["code"], "team_key_retired");
    let (_, h) = c.call("get", "/v1/orgs/members/{userId}/holders", &format!("/v1/orgs/members/{PERSON}/holders"), None);
    assert!(h["teamKeyId"].is_null());
    let team2 = HolderKey::generate();
    let (st, k2) = create_team(&mut c, 2, &team2, &a, vec![team_copy(2, &a, &ka.encryption_key(), &team2, &ka)]);
    assert_eq!((st, k2["epoch"].as_i64()), (201, Some(2)));
    let (_, mine) = team_key(&mut c, &format!("?holder={a}"));
    assert_eq!(mine["copies"].as_array().unwrap().len(), 2);
    assert_conforms(&c);
}
