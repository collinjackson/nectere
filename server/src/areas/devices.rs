//! Device revocation and recovery, per-device key listings, and organization/team key copies.
//!
//! Contract area "Nexus Gateway › Devices":
//!
//! - `POST /v1/devices/{id}/revoke` — a trusted device's signature over `revocation_message`; revoked is
//!   final, and the holder's locked copies (thread keys and team-key copies) are deleted.
//! - `POST /v1/devices/recover/challenge`, `POST /v1/devices/recover` — the way back after every device
//!   is lost: the server HPKE-seals a random challenge to each trusted recovery key and keeps only its
//!   SHA-256; the opened challenge is the proof.
//! - `GET /v1/devices/{id}/keys` — a trusted holder's locked copies, a page at a time.
//! - `GET /v1/orgs/members/{userId}/holders` — trusted and revoked holders, with public keys.
//! - `PUT/GET /v1/orgs/recovery-key`, `GET /v1/orgs/recovery-key/coverage` — the organization's
//!   recovery key (public half only).
//! - `PUT /v1/threads/{threadId}/org-key`, `GET /v1/threads/{threadId}/org-keys`
//! - `GET/POST /v1/orgs/team-key`, `PUT /v1/orgs/team-key/copies`
//! - `PUT /v1/threads/{threadId}/team-key`, `GET /v1/threads/{threadId}/team-keys`
//!
//! The server never makes a key holder on its own: every copy it stores is signed by a device that is
//! trusted in stored state (and is a `device`, since recovery keys never sign), and a revoked holder
//! stays revoked. nectere has one person (`local-user`) in one organization (`local`), its owner.

use crate::{account, api_error, key32, sync, unauthenticated, App, Store};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use base64::Engine;
use nectere_crypto::e2e;
use serde::Deserialize;
use serde_json::{json, Value};


const ORG_KEYS: &str = "devices.org_recovery_keys";
const ORG_THREAD_KEYS: &str = "devices.org_thread_keys";
const TEAM_KEYS: &str = "devices.team_keys";
const TEAM_COPIES: &str = "devices.team_key_copies";
const TEAM_THREAD_KEYS: &str = "devices.team_thread_keys";
const RECOVER: &str = "devices.recover";

/// How long a recovery challenge stays open, and how many may be issued an hour.
const CHALLENGE_SECS: u64 = 300;
const CHALLENGES_PER_HOUR: usize = 5;

/// This area's routes, merged into the server's router. Path parameters are named as the router's
/// existing routes name them (`:id`), which the router requires.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/devices/:id/revoke", post(revoke))
        .route("/v1/devices/:id/keys", get(device_keys))
        .route("/v1/devices/recover/challenge", post(recover_challenge))
        .route("/v1/devices/recover", post(recover))
        .route("/v1/orgs/members/:id/holders", get(member_holders))
        .route("/v1/orgs/recovery-key", get(get_org_key).put(put_org_key))
        .route("/v1/orgs/recovery-key/coverage", get(org_key_coverage))
        .route("/v1/threads/:id/org-key", put(put_org_thread_key))
        .route("/v1/threads/:id/org-keys", get(list_org_thread_keys))
        .route("/v1/orgs/team-key", get(get_team_key).post(create_team_key))
        .route("/v1/orgs/team-key/copies", put(put_team_copies))
        .route("/v1/threads/:id/team-key", put(put_team_thread_key))
        .route("/v1/threads/:id/team-keys", get(list_team_thread_keys))
}

// ---------------------------------------------------------------------------------------------
// Shared checks
// ---------------------------------------------------------------------------------------------

type Checked<T> = Result<T, Response>;

fn now() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn bad(message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, "invalid_request", message)
}

fn is_b64url(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A holder or thread id as the contract's path pattern allows: 1 to 128 of `A-Z a-z 0-9 _ -`.
fn is_id(text: &str) -> bool {
    text.len() <= 128 && is_b64url(text)
}

/// An Ed25519 signature: 86 base64url characters, 64 bytes.
fn signature(text: Option<&str>) -> Checked<Vec<u8>> {
    let bytes = text
        .filter(|t| t.len() == 86 && is_b64url(t))
        .and_then(|t| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t).ok())
        .filter(|b| b.len() == e2e::SIGNATURE_LEN);
    bytes.ok_or_else(|| bad("signature must be 64 bytes in base64url without padding"))
}

/// A locked copy: 1 to 512 base64url characters.
fn locked(text: Option<&str>) -> Checked<(String, Vec<u8>)> {
    let text = text.filter(|t| t.len() <= 512 && is_b64url(t));
    let bytes = text.and_then(|t| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t).ok());
    match (text, bytes) {
        (Some(t), Some(b)) => Ok((t.to_string(), b)),
        _ => Err(bad("lockedKey must be 1 to 512 base64url characters")),
    }
}

/// A 32-byte key: 43 base64url characters.
fn key43(text: Option<&str>) -> Option<[u8; 32]> {
    key32(text.filter(|t| t.len() == 43 && is_b64url(t)))
}

/// Thread ids are lowercase hyphenated UUIDs: the signed messages bind them in that form.
fn thread_id(id: &str) -> Checked<()> {
    match uuid::Uuid::try_parse(id) {
        Ok(u) if u.hyphenated().to_string() == id => Ok(()),
        _ => Err(bad("threadId must be a lowercase hyphenated UUID")),
    }
}

fn device<'a>(s: &'a Store, id: &str) -> Option<&'a Value> {
    s.devices.iter().find(|d| d["id"] == id)
}

fn is_recovery_key(d: &Value) -> bool {
    d["kind"].as_str().is_some_and(|k| k != "device")
}

/// The signing key of `id`, which must be the person's trusted *device* in stored state: the only
/// holders whose signatures the server accepts.
fn signer(s: &Store, id: &str) -> Checked<[u8; 32]> {
    let Some(d) = device(s, id) else {
        return Err(api_error(StatusCode::NOT_FOUND, "device_not_found", "not your device"));
    };
    if is_recovery_key(d) {
        return Err(api_error(StatusCode::FORBIDDEN, "recovery_key_cannot_sign", "a recovery key never signs"));
    }
    if d["state"] != "trusted" {
        return Err(api_error(StatusCode::CONFLICT, "device_not_trusted", "the device is pending or revoked"));
    }
    key32(d["signingKey"].as_str())
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "device_not_trusted", "the device has no signing key"))
}

/// A holder that may receive a copy: the person's, and trusted in stored state.
fn trusted_holder(s: &Store, id: &str, missing: &str) -> Checked<()> {
    match device(s, id) {
        None => Err(api_error(StatusCode::NOT_FOUND, missing, &format!("{id} is not a holder of yours"))),
        Some(d) if d["state"] != "trusted" => {
            Err(api_error(StatusCode::CONFLICT, "device_not_trusted", &format!("{id} is pending or revoked")))
        }
        Some(_) => Ok(()),
    }
}

fn invalid_signature(what: &str) -> Response {
    api_error(StatusCode::FORBIDDEN, "invalid_signature", &format!("{what} does not verify with the sender's signing key"))
}

/// Whether trusted recovery key `holder` was approved by a device that has since been revoked
/// (`approveDevice` then takes a new approval for it). Used by `approve_device` in `main.rs`.
pub(crate) fn approver_revoked(s: &Store, holder: &Value) -> bool {
    holder["approvedBy"].as_str().and_then(|a| device(s, a)).is_some_and(|a| a["state"] == "revoked")
}

/// Marks holder `id` revoked and deletes every copy locked to it. If it held the team key's current
/// epoch, that epoch retires (`device_revoked`): the next one is due.
fn revoke_holder(s: &mut Store, id: &str, stamp: &str) -> Option<Value> {
    let d = s.devices.iter_mut().find(|d| d["id"] == id)?;
    d["state"] = json!("revoked");
    d["revokedAt"] = json!(stamp);
    let d = d.clone();
    s.persist("a device", |db| db.put_device(&d));
    sync::delete_holder_copies(s, id);
    let current = current_team_key(s);
    let mut held_current = false;
    for copy in s.doc_list(TEAM_COPIES).into_iter().filter(|c| c["holderId"] == id) {
        held_current |= current.as_ref().is_some_and(|k| k["epoch"] == copy["epoch"]);
        s.doc_delete(TEAM_COPIES, &team_copy_id(copy["epoch"].as_i64().unwrap_or(0), id));
    }
    if let (true, Some(mut k)) = (held_current, current) {
        k["retiredAt"] = json!(stamp);
        k["retiredReason"] = json!("device_revoked");
        s.doc_put(TEAM_KEYS, &team_key_doc_id(k["epoch"].as_i64().unwrap_or(0)), k);
    }
    Some(d)
}

// ---------------------------------------------------------------------------------------------
// Revoke
// ---------------------------------------------------------------------------------------------

/// `POST /v1/devices/{id}/revoke`.
async fn revoke(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Ok(message) = e2e::revocation_message(&id) else {
        return bad("the device id is malformed");
    };
    let sig = match signature(body["signature"].as_str()) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(revoker_id) = body["revokerDeviceId"].as_str() else {
        return bad("revokerDeviceId is required");
    };
    let mut s = acct.lock().unwrap();
    let Some(target) = device(&s, &id) else {
        return api_error(StatusCode::NOT_FOUND, "device_not_found", "not your device");
    };
    if target["state"] == "revoked" {
        return api_error(StatusCode::CONFLICT, "device_revoked", "the device is already revoked");
    }
    let key = match signer(&s, revoker_id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if !e2e::verify(&key, &message, &sig) {
        return invalid_signature("the revocation signature");
    }
    match revoke_holder(&mut s, &id, &now()) {
        Some(d) => Json(d).into_response(),
        None => api_error(StatusCode::NOT_FOUND, "device_not_found", "not your device"),
    }
}

// ---------------------------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------------------------

/// HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM: the suite
/// `HolderKey::open_recovery_challenge` opens. `enc (32) || ciphertext (32) || tag (16)`.
fn seal_challenge(holder_key: &[u8; 32], info: &[u8], challenge: &[u8]) -> Option<Vec<u8>> {
    use hpke::{Deserializable, Serializable};
    type Kem = hpke::kem::X25519HkdfSha256;
    let public = <Kem as hpke::Kem>::PublicKey::from_bytes(holder_key).ok()?;
    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    let (enc, sealed) = hpke::single_shot_seal_with_rng::<hpke::aead::AesGcm256, hpke::kdf::HkdfSha256, Kem>(
        &hpke::OpModeS::Base,
        &public,
        info,
        challenge,
        &[],
        &mut rng,
    )
    .ok()?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&sealed);
    Some(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `POST /v1/devices/recover/challenge` — one challenge per trusted recovery key.
async fn recover_challenge(State(app): State<App>, headers: HeaderMap) -> Response {
    use ring::rand::SecureRandom;
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    let keys: Vec<Value> =
        s.devices.iter().filter(|d| is_recovery_key(d) && d["state"] == "trusted").cloned().collect();
    if keys.is_empty() {
        return api_error(
            StatusCode::CONFLICT,
            "no_recovery_key",
            "you have no trusted passkey or recovery code: your devices cannot be reset",
        );
    }
    let t = unix_now();
    let state = s.doc_get(RECOVER, "me").cloned().unwrap_or_else(|| json!({}));
    let mut issued: Vec<u64> =
        state["issued"].as_array().into_iter().flatten().filter_map(Value::as_u64).filter(|i| i + 3600 > t).collect();
    if issued.len() >= CHALLENGES_PER_HOUR {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_recovery_challenges", "at most 5 recovery challenges an hour");
    }
    let rng = ring::rand::SystemRandom::new();
    let (mut challenges, mut open) = (vec![], serde_json::Map::new());
    for k in &keys {
        let id = k["id"].as_str().unwrap_or_default();
        let mut challenge = [0u8; e2e::RECOVER_CHALLENGE_LEN];
        let (Some(key), Ok(info), Ok(())) =
            (key32(k["encryptionKey"].as_str()), e2e::recover_challenge_info(s.person(), id), rng.fill(&mut challenge))
        else {
            continue;
        };
        let Some(sealed) = seal_challenge(&key, &info, &challenge) else { continue };
        open.insert(id.to_string(), json!(sha256_hex(&challenge)));
        challenges.push(json!({ "holderId": id, "kind": k["kind"], "sealed": e2e::b64u(&sealed) }));
    }
    if challenges.is_empty() {
        return api_error(StatusCode::CONFLICT, "no_recovery_key", "no recovery key has a usable encryption key");
    }
    let expires = t + CHALLENGE_SECS;
    issued.push(t);
    // New challenges replace the open ones.
    s.doc_put(RECOVER, "me", json!({ "issued": issued, "open": open, "expires": expires }));
    let expires_at =
        humantime::format_rfc3339_seconds(std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires)).to_string();
    (StatusCode::CREATED, Json(json!({ "challenges": challenges, "expiresAt": expires_at }))).into_response()
}

/// `POST /v1/devices/recover` — with an opened challenge, revoke every device and register this one
/// as the new root. Recovery keys stay trusted, with their copies.
async fn recover(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let name = body["name"].as_str().unwrap_or_default();
    if !(1..=64).contains(&name.chars().count()) || name.chars().any(char::is_control) {
        return bad("name must be 1 to 64 characters, none a control character");
    }
    let (Some(enc), Some(sign)) = (key43(body["encryptionKey"].as_str()), key43(body["signingKey"].as_str())) else {
        return bad("encryptionKey and signingKey must be 32 bytes in base64url without padding");
    };
    let Some(holder) = body["holderId"].as_str().filter(|h| is_id(h)) else {
        return bad("holderId must be a recovery key's id");
    };
    let proof = match body["challenge"].as_str() {
        None | Some("") => {
            return api_error(StatusCode::FORBIDDEN, "recovery_proof_required", "send the opened challenge")
        }
        Some(c) => match key43(Some(c)) {
            Some(p) => p,
            None => return bad("challenge must be 32 bytes in base64url without padding"),
        },
    };
    let mut s = acct.lock().unwrap();
    // The challenges are tried once: close them all, right or wrong.
    let state = s.doc_get(RECOVER, "me").cloned().unwrap_or_else(|| json!({}));
    if state.get("open").is_some() {
        s.doc_put(RECOVER, "me", json!({ "issued": state["issued"], "open": {}, "expires": 0 }));
    }
    let expected = state["open"][holder].as_str().unwrap_or_default();
    let live = state["expires"].as_u64().is_some_and(|e| unix_now() <= e);
    let still_trusted = device(&s, holder).is_some_and(|d| is_recovery_key(d) && d["state"] == "trusted");
    if !live || !still_trusted || !same_bytes(sha256_hex(&proof).as_bytes(), expected.as_bytes()) {
        return api_error(
            StatusCode::FORBIDDEN,
            "invalid_recovery_proof",
            "the proof does not match an open challenge for that recovery key",
        );
    }
    let stamp = now();
    let lost: Vec<String> = s
        .devices
        .iter()
        .filter(|d| !is_recovery_key(d) && d["state"] != "revoked")
        .filter_map(|d| d["id"].as_str().map(str::to_string))
        .collect();
    for id in lost {
        revoke_holder(&mut s, &id, &stamp);
    }
    let d = json!({
        "id": format!("dev_{}", uuid::Uuid::new_v4().simple()),
        "name": name,
        "kind": "device",
        "encryptionKey": e2e::b64u(&enc),
        "signingKey": e2e::b64u(&sign),
        "state": "trusted",
        "approvedBy": Value::Null,
        "approvalSignature": Value::Null,
        "createdAt": stamp,
        "approvedAt": stamp,
        "revokedAt": Value::Null,
        "handover": Value::Null,
    });
    s.devices.push(d.clone());
    s.persist("a device", |db| db.put_device(&d));
    eprintln!("    devices.recovered: new root {} with recovery key {holder}", d["id"]);
    (StatusCode::CREATED, Json(d)).into_response()
}

// ---------------------------------------------------------------------------------------------
// Per-device copies and holders
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct PageQuery {
    after: Option<String>,
    limit: Option<String>,
}

/// `GET /v1/devices/{id}/keys` — a trusted holder's locked copies, in thread and key version order.
async fn device_keys(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PageQuery>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let limit = match q.limit.as_deref().map(str::parse::<usize>) {
        None => 100,
        Some(Ok(l)) if (1..=500).contains(&l) => l,
        _ => return bad("limit must be 1 to 500"),
    };
    let after = match q.after.as_deref() {
        None => None,
        Some(a) => match a.rsplit_once(':').map(|(t, v)| (t, v.parse::<i64>())) {
            Some((t, Ok(v))) if !t.is_empty() => Some((t.to_string(), v)),
            _ => return bad("after must be {threadId}:{keyVersion}"),
        },
    };
    let s = acct.lock().unwrap();
    match device(&s, &id) {
        None => return api_error(StatusCode::NOT_FOUND, "device_not_found", "not your device"),
        Some(d) if d["state"] != "trusted" => {
            return api_error(StatusCode::CONFLICT, "device_not_trusted", "the device is pending or revoked")
        }
        Some(_) => {}
    }
    let place =
        |k: &Value| (k["threadId"].as_str().unwrap_or_default().to_string(), k["keyVersion"].as_i64().unwrap_or(0));
    let rest: Vec<Value> = sync::holder_copies(&s, &id)
        .into_iter()
        .filter(|k| after.as_ref().is_none_or(|a| place(k) > *a))
        .collect();
    let page: Vec<Value> = rest.iter().take(limit).cloned().collect();
    let next = match page.last() {
        Some(k) if rest.len() > limit => {
            let (t, v) = place(k);
            json!(format!("{t}:{v}"))
        }
        _ => Value::Null,
    };
    Json(json!({ "keys": page, "nextAfter": next })).into_response()
}

/// `GET /v1/orgs/members/{userId}/holders` — trusted and revoked holders, oldest first.
async fn member_holders(State(app): State<App>, headers: HeaderMap, Path(user): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    if user != s.person() {
        return api_error(StatusCode::NOT_FOUND, "member_not_found", "not a member of this organization");
    }
    let current = current_team_key(&s);
    let epoch = current.as_ref().and_then(|k| k["epoch"].as_i64());
    let holders: Vec<Value> = s
        .devices
        .iter()
        .filter(|d| d["state"] == "trusted" || d["state"] == "revoked")
        .map(|d| {
            let id = d["id"].as_str().unwrap_or_default();
            let has = epoch.is_some_and(|e| s.doc_get(TEAM_COPIES, &team_copy_id(e, id)).is_some());
            json!({
                "id": id, "kind": d["kind"], "encryptionKey": d["encryptionKey"],
                "signingKey": if is_recovery_key(d) { Value::Null } else { d["signingKey"].clone() },
                "approvedBy": d["approvedBy"], "approvalSignature": d["approvalSignature"],
                "approvedAt": d["approvedAt"], "hasCurrentTeamKey": has, "state": d["state"],
            })
        })
        .collect();
    Json(json!({
        "personId": s.person(),
        "teamKeyId": current.as_ref().map(|k| k["id"].clone()).unwrap_or(Value::Null),
        "epoch": epoch,
        "holders": holders,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------------------------
// The organization's recovery key
// ---------------------------------------------------------------------------------------------

/// The current organization recovery key's stored document (with `replacedAt` null).
fn current_org_key(s: &Store) -> Option<Value> {
    s.doc_list(ORG_KEYS).into_iter().find(|k| k["replacedAt"].is_null())
}

fn org_key_wire(k: &Value) -> Value {
    json!({
        "id": k["id"], "encryptionKey": k["encryptionKey"], "fingerprint": k["fingerprint"],
        "registeredBy": k["registeredBy"], "createdAt": k["createdAt"],
    })
}

fn org_key_state(s: &Store) -> Value {
    json!({ "key": current_org_key(s).as_ref().map(org_key_wire) })
}

/// `GET /v1/orgs/recovery-key`.
async fn get_org_key(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    Json(org_key_state(&s)).into_response()
}

/// `PUT /v1/orgs/recovery-key` — register or replace (the old key is kept, replaced).
async fn put_org_key(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Some(key) = key43(body["encryptionKey"].as_str()) else {
        return bad("encryptionKey must be 32 bytes in base64url without padding");
    };
    let text = e2e::b64u(&key);
    let mut s = acct.lock().unwrap();
    let current = current_org_key(&s);
    if current.as_ref().is_some_and(|k| k["encryptionKey"] == text.as_str()) {
        return Json(org_key_state(&s)).into_response();
    }
    let stamp = now();
    if let Some(mut old) = current {
        old["replacedAt"] = json!(stamp);
        let id = old["id"].as_str().unwrap_or_default().to_string();
        s.doc_put(ORG_KEYS, &id, old);
    }
    let id = format!("ork_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let doc = json!({
        "id": id, "encryptionKey": text, "fingerprint": e2e::org_key_fingerprint(&key),
        "registeredBy": s.person(), "createdAt": stamp, "replacedAt": Value::Null,
    });
    s.doc_put(ORG_KEYS, &id, doc);
    eprintln!("    org.recovery_key_changed: {id}");
    Json(org_key_state(&s)).into_response()
}

/// `GET /v1/orgs/recovery-key/coverage` — counts only.
async fn org_key_coverage(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let Some(key) = current_org_key(&s) else {
        return Json(json!({ "keyId": null, "members": [] })).into_response();
    };
    let threads = sync::thread_ids(&s);
    if threads.is_empty() {
        return Json(json!({ "keyId": key["id"], "members": [] })).into_response();
    }
    let copies: Vec<Value> = s
        .doc_list(ORG_THREAD_KEYS)
        .into_iter()
        .filter(|c| c["orgKeyId"] == key["id"] && c["threadId"].as_str().is_some_and(|t| sync::has_thread(&s, t)))
        .collect();
    let mut locked: Vec<&str> = copies.iter().filter_map(|c| c["threadId"].as_str()).collect();
    locked.sort_unstable();
    locked.dedup();
    let last = copies.iter().filter_map(|c| c["createdAt"].as_str()).max();
    Json(json!({
        "keyId": key["id"],
        "members": [{
            "personId": s.person(), "threads": threads.len(), "lockedThreads": locked.len(),
            "confirmed": !locked.is_empty(), "lastLockedAt": last,
        }],
    }))
    .into_response()
}

// ---------------------------------------------------------------------------------------------
// Thread key copies for the organization's recovery key and the team key
// ---------------------------------------------------------------------------------------------

/// What `PUT /v1/threads/{threadId}/org-key` and `/team-key` share: a checked copy of a thread's
/// content key, from a trusted device of the person (its signature is checked by the caller).
struct ThreadCopy {
    version: i64,
    locked: String,
    locked_bytes: Vec<u8>,
    sender: String,
    sender_key: [u8; 32],
    signature: Vec<u8>,
    signature_text: String,
}

fn thread_copy(s: &Store, thread: &str, body: &Value) -> Checked<ThreadCopy> {
    thread_id(thread)?;
    let Some(version) = body["keyVersion"].as_i64().filter(|v| (1..=i64::from(i32::MAX)).contains(v)) else {
        return Err(bad("keyVersion must be a whole number of at least 1"));
    };
    let (locked, locked_bytes) = locked(body["lockedKey"].as_str())?;
    let signature = signature(body["signature"].as_str())?;
    let Some(sender) = body["senderDeviceId"].as_str() else {
        return Err(bad("senderDeviceId is required"));
    };
    let sender_key = signer(s, sender)?;
    Ok(ThreadCopy {
        version,
        locked,
        locked_bytes,
        sender: sender.to_string(),
        sender_key,
        signature,
        signature_text: body["signature"].as_str().unwrap_or_default().to_string(),
    })
}

fn thread_copy_id(thread: &str, version: i64, key_id: &str) -> String {
    format!("{thread}:{version:010}:{key_id}")
}

/// `PUT /v1/threads/{threadId}/org-key`.
async fn put_org_thread_key(
    State(app): State<App>,
    headers: HeaderMap,
    Path(thread): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    let copy = match thread_copy(&s, &thread, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(org_key_id) = body["orgKeyId"].as_str().filter(|k| is_id(k)) else {
        return bad("orgKeyId is required");
    };
    let Some(current) = current_org_key(&s) else {
        return api_error(StatusCode::CONFLICT, "org_recovery_key_required", "the organization has no recovery key");
    };
    if current["id"] != org_key_id {
        return api_error(StatusCode::CONFLICT, "org_key_replaced", "orgKeyId is not the organization's current key");
    }
    if !sync::holds_version(&s, &thread, copy.version) {
        return api_error(StatusCode::CONFLICT, "key_version_not_held", "none of your devices holds that keyVersion");
    }
    let ok = e2e::org_thread_key_message(&thread, (copy.version - 1) as u64, org_key_id, &copy.locked_bytes)
        .is_ok_and(|m| e2e::verify(&copy.sender_key, &m, &copy.signature));
    if !ok {
        return invalid_signature("the copy's signature");
    }
    let id = thread_copy_id(&thread, copy.version, org_key_id);
    let stored = s.doc_get(ORG_THREAD_KEYS, &id).is_none();
    if stored {
        let doc = json!({
            "threadId": thread, "keyVersion": copy.version, "orgKeyId": org_key_id, "personId": s.person(),
            "lockedKey": copy.locked, "senderDeviceId": copy.sender, "signature": copy.signature_text,
            "createdAt": now(),
        });
        s.doc_put(ORG_THREAD_KEYS, &id, doc);
    }
    Json(json!({ "threadId": thread, "keyVersion": copy.version, "orgKeyId": org_key_id, "stored": stored }))
        .into_response()
}

/// Every stored copy of `collection` for `thread`, in key version order (the ids sort so).
/// Drops the organization and team copies of a deleted thread's key (called by `areas/threads.rs`).
pub(crate) fn drop_thread_copies(s: &mut Store, thread: &str) {
    for collection in [ORG_THREAD_KEYS, TEAM_THREAD_KEYS] {
        let ids: Vec<String> = s
            .docs
            .get(collection)
            .map(|c| c.iter().filter(|(_, d)| d["threadId"] == thread).map(|(id, _)| id.clone()).collect())
            .unwrap_or_default();
        for id in ids {
            s.doc_delete(collection, &id);
        }
    }
}

fn copies_for(s: &Store, collection: &str, thread: &str) -> Vec<Value> {
    s.doc_list(collection).into_iter().filter(|c| c["threadId"] == thread).collect()
}

fn readable_thread(s: &Store, thread: &str) -> Checked<()> {
    if !is_id(thread) {
        return Err(bad("threadId is malformed"));
    }
    if !sync::has_thread(s, thread) {
        return Err(api_error(StatusCode::NOT_FOUND, "thread_not_found", "no such thread"));
    }
    Ok(())
}

/// `GET /v1/threads/{threadId}/org-keys` — for an auditor; the single person is the owner.
async fn list_org_thread_keys(State(app): State<App>, headers: HeaderMap, Path(thread): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    if let Err(r) = readable_thread(&s, &thread) {
        return r;
    }
    eprintln!("    synced_session.audit_read: thread {thread} of {}", s.person());
    Json(json!({ "threadId": thread, "keys": copies_for(&s, ORG_THREAD_KEYS, &thread) })).into_response()
}

// ---------------------------------------------------------------------------------------------
// The team key
// ---------------------------------------------------------------------------------------------

/// Epoch documents are named by the zero-padded epoch, so the store lists them in epoch order.
fn team_key_doc_id(epoch: i64) -> String {
    format!("{epoch:010}")
}

fn team_copy_id(epoch: i64, holder: &str) -> String {
    format!("{epoch:010}:{holder}")
}

fn newest_team_key(s: &Store) -> Option<Value> {
    s.doc_list(TEAM_KEYS).pop()
}

fn current_team_key(s: &Store) -> Option<Value> {
    newest_team_key(s).filter(|k| k["retiredAt"].is_null())
}

#[derive(Deserialize)]
struct HolderQuery {
    holder: Option<String>,
}

/// `GET /v1/orgs/team-key?holder=` — the newest epoch, and the holder's copies of every epoch.
async fn get_team_key(State(app): State<App>, headers: HeaderMap, Query(q): Query<HolderQuery>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let copies: Vec<Value> = match q.holder.as_deref() {
        None => vec![],
        Some(h) => {
            if let Err(r) = trusted_holder(&s, h, "device_not_found") {
                return r;
            }
            s.doc_list(TEAM_COPIES).into_iter().filter(|c| c["holderId"] == h).collect()
        }
    };
    Json(json!({ "key": newest_team_key(&s), "copies": copies })).into_response()
}

/// Checks team-key copies sent by `sender` (all or nothing) and returns them ready to store. With
/// `new_epoch`, each must be of that epoch (`POST`); otherwise each names a stored epoch the sender
/// holds (`PUT .../copies`).
fn team_copies(
    s: &Store,
    sender: &str,
    sender_key: &[u8; 32],
    copies: &[Value],
    new_epoch: Option<(i64, &str)>,
) -> Checked<Vec<(String, Value)>> {
    let stamp = now();
    let mut out: Vec<(String, Value)> = vec![];
    for c in copies {
        let Some(epoch) = c["epoch"].as_i64().filter(|e| (1..=i64::from(i32::MAX)).contains(e)) else {
            return Err(bad("each copy needs an epoch of at least 1"));
        };
        let Some(holder) = c["holderId"].as_str().filter(|h| is_id(h)) else {
            return Err(bad("each copy needs a holderId"));
        };
        let (locked, locked_bytes) = locked(c["lockedKey"].as_str())?;
        let sig = signature(c["signature"].as_str())?;
        let key_id = match new_epoch {
            Some((e, id)) if e == epoch => id.to_string(),
            Some(_) => return Err(bad("each copy must be of the new epoch")),
            None => {
                let Some(k) = s.doc_get(TEAM_KEYS, &team_key_doc_id(epoch)) else {
                    return Err(api_error(StatusCode::NOT_FOUND, "team_key_not_found", &format!("no epoch {epoch}")));
                };
                if s.doc_get(TEAM_COPIES, &team_copy_id(epoch, sender)).is_none() {
                    let msg = format!("the sender holds no copy of epoch {epoch}");
                    return Err(api_error(StatusCode::CONFLICT, "team_key_not_held", &msg));
                }
                k["id"].as_str().unwrap_or_default().to_string()
            }
        };
        trusted_holder(s, holder, "holder_not_found")?;
        let ok = e2e::team_key_message(s.tenant(), epoch as i32, holder, &locked_bytes)
            .is_ok_and(|m| e2e::verify(sender_key, &m, &sig));
        if !ok {
            return Err(invalid_signature(&format!("the copy for {holder}")));
        }
        let id = team_copy_id(epoch, holder);
        if out.iter().any(|(i, _)| *i == id) {
            return Err(bad("a holder is named twice for one epoch"));
        }
        let doc = json!({
            "teamKeyId": key_id, "epoch": epoch, "holderId": holder, "lockedKey": locked,
            "senderDeviceId": sender, "signature": c["signature"], "createdAt": stamp,
        });
        out.push((id, doc));
    }
    Ok(out)
}

/// `POST /v1/orgs/team-key` — the next epoch, one at a time.
async fn create_team_key(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Some(epoch) = body["epoch"].as_i64().filter(|e| (1..=i64::from(i32::MAX)).contains(e)) else {
        return bad("epoch must be a whole number of at least 1");
    };
    let Some(key) = key43(body["encryptionKey"].as_str()) else {
        return bad("encryptionKey must be 32 bytes in base64url without padding");
    };
    let copies = match &body["copies"] {
        Value::Null => vec![],
        Value::Array(a) if a.len() <= 500 => a.clone(),
        _ => return bad("copies must be a list of at most 500"),
    };
    let Some(sender) = body["senderDeviceId"].as_str() else {
        return bad("senderDeviceId is required");
    };
    let mut s = acct.lock().unwrap();
    let sender_key = match signer(&s, sender) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let newest = newest_team_key(&s);
    let newest_epoch = newest.as_ref().and_then(|k| k["epoch"].as_i64()).unwrap_or(0);
    if epoch <= newest_epoch {
        return api_error(StatusCode::CONFLICT, "team_key_epoch_taken", "that epoch is taken");
    }
    if epoch > newest_epoch + 1 {
        let msg = format!("the next epoch is {}", newest_epoch + 1);
        return api_error(StatusCode::BAD_REQUEST, "team_key_epoch_gap", &msg);
    }
    if newest.as_ref().is_some_and(|k| k["retiredAt"].is_null()) {
        return api_error(StatusCode::CONFLICT, "team_key_current", "the newest epoch is current");
    }
    let id = format!("tk_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let checked = match team_copies(&s, sender, &sender_key, &copies, Some((epoch, &id))) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let k = json!({
        "id": id, "epoch": epoch, "encryptionKey": e2e::b64u(&key), "createdBy": s.person(),
        "createdAt": now(), "retiredAt": null, "retiredReason": null,
    });
    s.doc_put(TEAM_KEYS, &team_key_doc_id(epoch), k.clone());
    for (cid, doc) in checked {
        s.doc_put(TEAM_COPIES, &cid, doc);
    }
    let reason = newest.as_ref().map_or(json!("first"), |n| n["retiredReason"].clone());
    eprintln!("    org.team_key_rotated: epoch {epoch} ({reason})");
    (StatusCode::CREATED, Json(k)).into_response()
}

/// `PUT /v1/orgs/team-key/copies` — hand epochs the sender holds to trusted holders.
async fn put_team_copies(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Some(copies) = body["copies"].as_array().filter(|a| (1..=500).contains(&a.len())) else {
        return bad("copies must hold 1 to 500 copies");
    };
    let Some(sender) = body["senderDeviceId"].as_str() else {
        return bad("senderDeviceId is required");
    };
    let mut s = acct.lock().unwrap();
    let sender_key = match signer(&s, sender) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let checked = match team_copies(&s, sender, &sender_key, copies, None) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (mut stored, mut already) = (0, 0);
    for (cid, doc) in checked {
        if s.doc_get(TEAM_COPIES, &cid).is_some() {
            already += 1;
        } else {
            s.doc_put(TEAM_COPIES, &cid, doc);
            stored += 1;
        }
    }
    Json(json!({ "stored": stored, "alreadyPresent": already })).into_response()
}

/// `PUT /v1/threads/{threadId}/team-key` — a copy locked to the team key's current epoch.
async fn put_team_thread_key(
    State(app): State<App>,
    headers: HeaderMap,
    Path(thread): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    let copy = match thread_copy(&s, &thread, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(team_key_id) = body["teamKeyId"].as_str().filter(|k| is_id(k)) else {
        return bad("teamKeyId is required");
    };
    if !current_team_key(&s).is_some_and(|k| k["id"] == team_key_id) {
        return api_error(StatusCode::CONFLICT, "team_key_retired", "teamKeyId is not the team key's current epoch");
    }
    if !sync::holds_version(&s, &thread, copy.version) {
        return api_error(StatusCode::CONFLICT, "key_version_not_held", "none of your devices holds that keyVersion");
    }
    let ok = e2e::team_thread_key_message(&thread, (copy.version - 1) as u64, team_key_id, &copy.locked_bytes)
        .is_ok_and(|m| e2e::verify(&copy.sender_key, &m, &copy.signature));
    if !ok {
        return invalid_signature("the copy's signature");
    }
    let id = thread_copy_id(&thread, copy.version, team_key_id);
    let stored = s.doc_get(TEAM_THREAD_KEYS, &id).is_none();
    if stored {
        let doc = json!({
            "threadId": thread, "keyVersion": copy.version, "teamKeyId": team_key_id, "personId": s.person(),
            "lockedKey": copy.locked, "senderDeviceId": copy.sender, "signature": copy.signature_text,
            "createdAt": now(),
        });
        s.doc_put(TEAM_THREAD_KEYS, &id, doc);
    }
    Json(json!({ "threadId": thread, "keyVersion": copy.version, "teamKeyId": team_key_id, "stored": stored }))
        .into_response()
}

/// `GET /v1/threads/{threadId}/team-keys`.
async fn list_team_thread_keys(State(app): State<App>, headers: HeaderMap, Path(thread): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    if let Err(r) = readable_thread(&s, &thread) {
        return r;
    }
    Json(json!({ "threadId": thread, "keys": copies_for(&s, TEAM_THREAD_KEYS, &thread) })).into_response()
}
