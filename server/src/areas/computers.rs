//! Phone-to-computer requests (encrypted, signed) and pairing by QR through the relay.
//!
//! Contract area "Nexus Gateway › Computers". This module owns these operations:
//!
//! - `GET /v1/computers`
//! - `GET /v1/computers/stream`
//! - `PUT /v1/computers/{computerId}/presence`
//! - `POST /v1/computers/{computerId}/requests`
//! - `GET /v1/computers/{computerId}/requests/inbox`
//! - `GET /v1/computers/{computerId}/requests/{id}`
//! - `POST /v1/computers/{computerId}/requests/{id}/claim`
//! - `POST /v1/computers/{computerId}/requests/{id}/reply`
//! - `POST /v1/devices/{inviterDeviceId}/pairing-requests`
//! - `GET /v1/devices/{inviterDeviceId}/pairing-requests`
//! - `POST /v1/devices/{inviterDeviceId}/pairing-requests/{id}/finish`
//!
//! The server is a relay: it never sees plaintext. It does check what it can. Every presence,
//! request, claim, reply, scan proof and pairing decision is Ed25519-signed by a device in the
//! directory, over the same length-prefixed frames the Nexus clients sign
//! (`nexus-computer-presence-v1`, `nexus-computer-request-v1`, `nexus-computer-claim-v1`,
//! `nexus-computer-reply-v1`, `nexus-phone-pairing-v1`, `nexus-phone-pairing-decision-v1`), and the
//! server verifies each against the signer's registered key before storing it. Computer traffic
//! needs trusted devices; a pairing scan proof may come from a pending device (that is how a new
//! phone joins), never from a revoked one.
//!
//! A request moves `queued -> claimed -> replied`, one way. It can be claimed once, only by the
//! runner it names, and only before it expires; a reply must come from that runner, bind the
//! request's hash, and be addressed to the exact device that sent the request. A claimed request
//! reads as `expired` two minutes after its expiry, but a late reply still lands. Requests are
//! pruned 24 hours after expiry; pairing requests and decisions five minutes after theirs.

use crate::{account, api_error, bearer, key32, unauthenticated, App, Store};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use nectere_crypto::e2e;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

const PRESENCE: &str = "computers.presence";
const REQUESTS: &str = "computers.requests";
const PAIRINGS: &str = "computers.pairing_requests";
const DECISIONS: &str = "computers.pairing_decisions";
/// Device heartbeats (`PUT /v1/devices/{id}/presence`): device id -> `{ lastSeenAt }`, our clock.
const DEVICE_PRESENCE: &str = "devices.presence";
/// A device heartbeat's `issuedAt` counts this long; its time is written at most this often.
const BEAT_TTL_MS: i64 = 60_000;
const BEAT_WRITE_MS: i64 = 15_000;

/// Presence lasts at most 45 seconds; a request's admission at most 60.
const PRESENCE_TTL_MS: i64 = 45_000;
const REQUEST_TTL_MS: i64 = 60_000;
/// How far ahead of our clock a signer's `issuedAt` may be.
const CLOCK_SKEW_MS: i64 = 5_000;
/// A claimed request reads as expired this long after its expiry.
const CLAIMED_GRACE_MS: i64 = 120_000;
/// Requests (with their replies) are kept this long after expiry, then pruned.
const RETAIN_MS: i64 = 24 * 60 * 60 * 1000;
/// At most this many queued requests wait for one computer (the inbox shows 20).
const MAILBOX: usize = 20;
/// At most this many requests are kept for one computer.
const RETAINED_PER_COMPUTER: usize = 512;
const LIST_COMPUTERS: usize = 32;
/// Pairing: five-minute invitations, five requests each, 128 kept, receipts readable five more minutes.
const INVITE_TTL_MS: i64 = 300_000;
const PAIRING_GRACE_MS: i64 = 300_000;
const PAIRINGS_PER_INVITE: usize = 5;
const PAIRINGS_RETAINED: usize = 128;
/// Live event streams of the (one) person.
const MAX_STREAMS: usize = 8;
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// How often a stream also looks for changes it was not told about (expiry, Code commands).
const RESCAN: Duration = Duration::from_secs(1);

const CAPABILITIES: [&str; 4] = ["changes", "projects", "settings", "start"];

/// This area's routes, merged into the server's router. Path parameters reuse the names other
/// routes use at the same position (`/v1/devices/:id/...`), which the router requires.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/computers", get(list_computers))
        .route("/v1/computers/stream", get(stream))
        .route("/v1/computers/:id", delete(remove_computer))
        .route("/v1/computers/:id/presence", put(publish_presence))
        .route("/v1/devices/presence", get(device_presence))
        .route("/v1/devices/:id/presence", put(device_heartbeat))
        .route("/v1/computers/:id/requests", post(submit_request))
        .route("/v1/computers/:id/requests/inbox", get(inbox))
        .route("/v1/computers/:id/requests/:request", get(get_request))
        .route("/v1/computers/:id/requests/:request/claim", post(claim))
        .route("/v1/computers/:id/requests/:request/reply", post(reply))
        .route("/v1/devices/:id/pairing-requests", get(list_pairings).post(submit_pairing))
        .route("/v1/devices/:id/pairing-requests/:request/finish", post(finish_pairing))
}

// ---------------------------------------------------------------------------------------------
// Wire types (additionalProperties: false in the contract, so unknown fields are refused)

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    gateway: String,
    tenant_id: String,
    person_id: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Presence {
    version: i64,
    scope: Scope,
    computer_id: String,
    runner_device_id: String,
    name: String,
    generation: i64,
    issued_at: i64,
    expires_at: i64,
    enabled: bool,
    capabilities: Vec<String>,
    signature: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestEnvelope {
    version: i64,
    scope: Scope,
    computer_id: String,
    id: String,
    sender_device_id: String,
    runner_device_id: String,
    generation: i64,
    issued_at: i64,
    expires_at: i64,
    locked_key: String,
    sealed: String,
    signature: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReplyEnvelope {
    version: i64,
    scope: Scope,
    computer_id: String,
    request_id: String,
    request_hash: String,
    runner_device_id: String,
    recipient_device_id: String,
    locked_key: String,
    sealed: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claim {
    runner_device_id: String,
    signature: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PairEnvelope {
    version: i64,
    scope: Scope,
    id: String,
    invite_id: String,
    inviter_device_id: String,
    sender_device_id: String,
    expires_at: i64,
    locked_key: String,
    sealed: String,
    signature: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Decision {
    state: String,
    scope: Scope,
    computer_id: String,
    invite_id: String,
    inviter_device_id: String,
    expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_device_id: Option<String>,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishBody {
    decision: Option<Decision>,
}

// ---------------------------------------------------------------------------------------------
// Signed frames: `{domain}\n` then `{len}:{value}` for the scope and each field (byte lengths).

fn part(value: &str) -> String {
    format!("{}:{value}", value.len())
}

fn frame(domain: &str, scope: &Scope, values: &[&str]) -> String {
    let mut out = format!("{domain}\n");
    for v in [scope.gateway.as_str(), &scope.tenant_id, &scope.person_id].into_iter().chain(values.iter().copied()) {
        out.push_str(&part(v));
    }
    out
}

impl Presence {
    fn message(&self) -> String {
        frame(
            "nexus-computer-presence-v1",
            &self.scope,
            &[
                &self.computer_id,
                &self.runner_device_id,
                &self.name,
                &self.generation.to_string(),
                &self.issued_at.to_string(),
                &self.expires_at.to_string(),
                if self.enabled { "true" } else { "false" },
                &self.capabilities.join(","),
            ],
        )
    }
}

impl RequestEnvelope {
    fn message(&self) -> String {
        frame(
            "nexus-computer-request-v1",
            &self.scope,
            &[
                &self.computer_id,
                &self.id,
                &self.sender_device_id,
                &self.runner_device_id,
                &self.generation.to_string(),
                &self.issued_at.to_string(),
                &self.expires_at.to_string(),
                &self.locked_key,
                &self.sealed,
            ],
        )
    }

    /// What a reply and a claim bind: SHA-256 of the signed frame followed by `{len}:{signature}`.
    fn hash(&self) -> String {
        let bytes = format!("{}{}", self.message(), part(&self.signature));
        e2e::b64u(ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes()).as_ref())
    }
}

fn claim_message(scope: &Scope, computer_id: &str, id: &str, hash: &str, runner: &str) -> String {
    frame("nexus-computer-claim-v1", scope, &[computer_id, id, hash, runner])
}

impl ReplyEnvelope {
    fn message(&self) -> String {
        frame(
            "nexus-computer-reply-v1",
            &self.scope,
            &[
                &self.computer_id,
                &self.request_id,
                &self.request_hash,
                &self.runner_device_id,
                &self.recipient_device_id,
                &self.locked_key,
                &self.sealed,
            ],
        )
    }
}

impl PairEnvelope {
    fn message(&self) -> String {
        frame(
            "nexus-phone-pairing-v1",
            &self.scope,
            &[
                &self.id,
                &self.invite_id,
                &self.inviter_device_id,
                &self.sender_device_id,
                &self.expires_at.to_string(),
                &self.locked_key,
                &self.sealed,
            ],
        )
    }
}

impl Decision {
    fn message(&self) -> String {
        frame(
            "nexus-phone-pairing-decision-v1",
            &self.scope,
            &[
                &self.computer_id,
                &self.invite_id,
                &self.inviter_device_id,
                &self.expires_at.to_string(),
                &self.state,
                self.request_id.as_deref().unwrap_or_default(),
                self.sender_device_id.as_deref().unwrap_or_default(),
            ],
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Checks

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// The contract's lower-case UUID pattern.
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// A device id: `dev_` and letters or digits. (The contract's path pattern says exactly 12 of them;
/// this server's ids are longer, so any length up to 64 is accepted, and the id must be registered.)
fn is_device_id(s: &str) -> bool {
    s.strip_prefix("dev_").is_some_and(|r| (1..=64).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Canonical unpadded base64url, decoded.
fn b64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()?;
    (e2e::b64u(&bytes) == text).then_some(bytes)
}

fn b64_len(text: &str, range: std::ops::RangeInclusive<usize>) -> bool {
    b64(text).is_some_and(|b| range.contains(&b.len()))
}

/// The HPKE-locked content key: 80 bytes.
fn locked_key_ok(text: &str) -> bool {
    b64_len(text, 80..=80)
}

fn signature_ok(text: &str) -> bool {
    b64_len(text, 64..=64)
}

fn bad(code: &str, message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, code, message)
}
fn forbidden(code: &str, message: &str) -> Response {
    api_error(StatusCode::FORBIDDEN, code, message)
}
fn missing(code: &str, message: &str) -> Response {
    api_error(StatusCode::NOT_FOUND, code, message)
}
fn conflict(code: &str, message: &str) -> Response {
    api_error(StatusCode::CONFLICT, code, message)
}

fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|e| bad("invalid_request", &format!("malformed body: {e}")))
}

/// The scope a signer binds must be this server's organization and person, and this server's
/// address: its public URL, or the scheme and `Host` the client reached it by (a proxy or a
/// container may use another name for it). Signatures cannot be replayed to another Gateway.
fn check_scope(app: &App, headers: &HeaderMap, scope: &Scope) -> Result<(), Response> {
    let g = scope.gateway.as_str();
    let normalized = (g.starts_with("http://") || g.starts_with("https://")) && !g.ends_with('/') && g.len() <= 2048;
    if !normalized {
        return Err(bad("invalid_scope", "scope.gateway must be an http(s) URL without a trailing slash"));
    }
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or_default();
    let ours = g == app.base.trim_end_matches('/')
        || (!host.is_empty() && (g == format!("http://{host}") || g == format!("https://{host}")));
    let Some(me) = crate::account_info(app, headers) else {
        return Err(forbidden("scope_mismatch", "the signed scope is not this Gateway, organization and person"));
    };
    if !ours || scope.tenant_id != me.tenant || scope.person_id != me.id {
        return Err(forbidden("scope_mismatch", "the signed scope is not this Gateway, organization and person"));
    }
    Ok(())
}

fn device<'a>(s: &'a Store, id: &str) -> Option<&'a Value> {
    s.devices.iter().find(|d| d["id"] == id)
}

fn is_trusted(d: &Value) -> bool {
    d["state"] == "trusted" && d["revokedAt"].is_null()
}

fn is_revoked(d: &Value) -> bool {
    d["state"] == "revoked" || !d["revokedAt"].is_null()
}

/// Whether `signature` is `d`'s Ed25519 signature over `message`.
fn signed_by(d: &Value, message: &str, signature: &str) -> bool {
    match (key32(d["signingKey"].as_str()), b64(signature)) {
        (Some(key), Some(sig)) => e2e::verify(&key, message, &sig),
        _ => false,
    }
}

/// A trusted device that signed `message`, or the contract's refusal.
fn trusted_signer(s: &Store, id: &str, message: &str, signature: &str) -> Result<(), Response> {
    let Some(d) = device(s, id) else {
        return Err(missing("device_not_found", "no such device"));
    };
    if !is_trusted(d) {
        return Err(forbidden("device_not_trusted", "the signing device is not trusted"));
    }
    if !signed_by(d, message, signature) {
        return Err(forbidden("invalid_signature", "the signature does not verify"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// State

/// Every change to a request wakes the live streams.
fn changes() -> &'static tokio::sync::broadcast::Sender<()> {
    static TX: OnceLock<tokio::sync::broadcast::Sender<()>> = OnceLock::new();
    TX.get_or_init(|| tokio::sync::broadcast::channel(64).0)
}

fn changed() {
    let _ = changes().send(());
}

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or_default()
}

/// Drops requests 24 hours after expiry, presence 24 hours after it lapsed, and pairing requests
/// and decisions five minutes after their invitation expired.
fn prune(s: &mut Store, now: i64) {
    let stale = |s: &Store, coll: &str, at: &dyn Fn(&Value) -> i64, keep: i64| -> Vec<String> {
        s.docs
            .get(coll)
            .map(|c| c.iter().filter(|(_, d)| at(d) + keep < now).map(|(id, _)| id.clone()).collect())
            .unwrap_or_default()
    };
    let mut gone = vec![];
    for id in stale(s, REQUESTS, &|d| int(&d["envelope"]["expiresAt"]), RETAIN_MS) {
        gone.push((REQUESTS, id));
    }
    // A computer whose link host is connected keeps its row: with the device link, a computer
    // publishes presence only when something changes, so its last presence can be old.
    for id in stale(s, PRESENCE, &|d| int(&d["expiresAt"]), RETAIN_MS) {
        if !crate::areas::link::is_connected(&s.account.id, &id) {
            gone.push((PRESENCE, id));
        }
    }
    for id in stale(s, PAIRINGS, &|d| int(&d["envelope"]["expiresAt"]), PAIRING_GRACE_MS) {
        gone.push((PAIRINGS, id));
    }
    for id in stale(s, DECISIONS, &|d| int(&d["expiresAt"]), PAIRING_GRACE_MS) {
        gone.push((DECISIONS, id));
    }
    for (coll, id) in gone {
        s.doc_delete(coll, &id);
    }
}

/// A stored request's state as callers see it: queued past its expiry, or claimed two minutes
/// past it, reads as `expired`.
fn request_state(doc: &Value, now: i64) -> &'static str {
    let expires = int(&doc["envelope"]["expiresAt"]);
    match doc["state"].as_str() {
        Some("replied") => "replied",
        Some("claimed") if now > expires + CLAIMED_GRACE_MS => "expired",
        Some("claimed") => "claimed",
        _ if now >= expires => "expired",
        _ => "queued",
    }
}

/// The wire `ComputerRequest`.
fn request_view(doc: &Value, now: i64) -> Value {
    json!({
        "envelope": doc["envelope"],
        "requestHash": doc["requestHash"],
        "state": request_state(doc, now),
        "reply": doc["reply"],
        "serverTime": now,
    })
}

/// The stored request `id` of computer `computer`.
fn find_request(s: &Store, computer: &str, id: &str) -> Option<Value> {
    s.doc_get(REQUESTS, id).filter(|d| d["envelope"]["computerId"] == computer).cloned()
}

fn not_found_request() -> Response {
    missing("computer_request_not_found", "no such computer request")
}

// ---------------------------------------------------------------------------------------------
// Computers

/// `GET /v1/computers` — the signed presence of each computer whose runner device is still
/// trusted, newest first. Lapsed presence stays listed (clients show it offline) until pruned.
async fn list_computers(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    let mut computers: Vec<Value> = s
        .doc_list(PRESENCE)
        .into_iter()
        .filter(|p| p["runnerDeviceId"].as_str().and_then(|id| device(&s, id)).is_some_and(is_trusted))
        .collect();
    computers.sort_by_key(|p| std::cmp::Reverse(int(&p["issuedAt"])));
    computers.truncate(LIST_COMPUTERS);
    Json(json!({ "computers": computers, "serverTime": now })).into_response()
}

/// `DELETE /v1/computers/{computerId}` — takes an offline computer off the list, with its
/// requests. Its device stays trusted; its next presence lists it again.
async fn remove_computer(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    let Some(presence) = s.doc_get(PRESENCE, &id).cloned() else {
        return missing("computer_not_found", "no such computer on your list");
    };
    if presence["runnerDeviceId"].as_str().and_then(|d| device(&s, d)).is_none_or(is_revoked) {
        return missing("computer_not_found", "no such computer on your list");
    }
    if int(&presence["expiresAt"]) > now {
        return conflict("computer_online", "the computer is online: quit Nexus on it first, or revoke its device");
    }
    let requests: Vec<String> = s
        .doc_list(REQUESTS)
        .into_iter()
        .filter(|d| d["envelope"]["computerId"] == id.as_str())
        .filter_map(|d| d["envelope"]["id"].as_str().map(str::to_string))
        .collect();
    for r in requests {
        s.doc_delete(REQUESTS, &r);
    }
    s.doc_delete(PRESENCE, &id);
    drop(s);
    changed();
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Beat {
    version: u8,
    scope: Scope,
    device_id: String,
    issued_at: i64,
    signature: String,
}

/// `PUT /v1/devices/{id}/presence` — a device (a phone with its app open) says it is here, signed
/// by its own key over `nexus-device-presence-v1` and the scope, device id and `issuedAt`.
async fn device_heartbeat(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let b: Beat = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if b.version != 1 || b.device_id != id || b64(&b.signature).is_none_or(|sig| sig.len() != 64) {
        return bad("invalid_request", "a malformed heartbeat, a deviceId that is not the path's, or a signature that is not 64 bytes");
    }
    if check_scope(&app, &headers, &b.scope).is_err() {
        return forbidden("device_scope_mismatch", "the signed scope is not this Gateway, organization and person");
    }
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    let Some(d) = device(&s, &id) else {
        return missing("device_not_found", "no such device");
    };
    let message = frame("nexus-device-presence-v1", &b.scope, &[&b.device_id, &b.issued_at.to_string()]);
    if !signed_by(d, &message, &b.signature) {
        return forbidden("invalid_signature", "the signature does not verify with the device's signing key");
    }
    if !is_trusted(d) {
        return conflict("device_not_trusted", "the device is not trusted");
    }
    if b.issued_at > now + CLOCK_SKEW_MS || b.issued_at + BEAT_TTL_MS <= now {
        return conflict("device_presence_stale", "issuedAt is stale or ahead of this Gateway's clock");
    }
    let kept = s.doc_get(DEVICE_PRESENCE, &id).map(|p| int(&p["lastSeenAt"]));
    let seen = match kept {
        Some(t) if now - t < BEAT_WRITE_MS => t,
        _ => {
            s.doc_put(DEVICE_PRESENCE, &id, json!({ "lastSeenAt": now }));
            now
        }
    };
    Json(json!({ "deviceId": id, "lastSeenAt": seen, "serverTime": now })).into_response()
}

/// `GET /v1/devices/presence` — each device's last heartbeat, latest first; revoked devices and
/// devices that never sent one are left out.
async fn device_presence(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let now = now_ms();
    let s = acct.lock().unwrap();
    let mut devices: Vec<Value> = s
        .docs
        .get(DEVICE_PRESENCE)
        .map(|c| {
            c.iter()
                .filter(|(id, _)| device(&s, id).is_some_and(|d| !is_revoked(d)))
                .map(|(id, p)| json!({ "deviceId": id, "lastSeenAt": int(&p["lastSeenAt"]) }))
                .collect()
        })
        .unwrap_or_default();
    devices.sort_by_key(|d| std::cmp::Reverse(int(&d["lastSeenAt"])));
    Json(json!({ "devices": devices, "serverTime": now })).into_response()
}

/// `PUT /v1/computers/{computerId}/presence` — a runner says it is online (or not), signed by its
/// trusted device. The runner device of a computer cannot change while it stays trusted, and a
/// presence cannot go back to an older generation or an earlier issue time.
async fn publish_presence(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_uuid(&id) {
        return bad("invalid_request", "computerId must be a lower-case UUID");
    }
    let p: Presence = match parse(&body) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let now = now_ms();
    let name_ok = !p.name.is_empty()
        && p.name.chars().count() <= 64
        && p.name.len() <= 160
        && !p.name.chars().any(char::is_control);
    let caps_ok = p.capabilities.len() <= CAPABILITIES.len()
        && p.capabilities
            .iter()
            .enumerate()
            .all(|(i, c)| CAPABILITIES.contains(&c.as_str()) && !p.capabilities[..i].contains(c));
    let ttl = p.expires_at.saturating_sub(p.issued_at);
    if p.version != 1
        || p.computer_id != id
        || !is_device_id(&p.runner_device_id)
        || !name_ok
        || !caps_ok
        || !(1..=9_007_199_254_740_991).contains(&p.generation)
        || p.issued_at < 0
        || !(1..=PRESENCE_TTL_MS).contains(&ttl)
        || !signature_ok(&p.signature)
    {
        return bad("invalid_request", "malformed presence");
    }
    if p.issued_at > now + CLOCK_SKEW_MS || p.expires_at <= now {
        return conflict("presence_expired", "the presence is not current by this Gateway's clock");
    }
    if let Err(r) = check_scope(&app, &headers, &p.scope) {
        return r;
    }
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    if let Err(r) = trusted_signer(&s, &p.runner_device_id, &p.message(), &p.signature) {
        return r;
    }
    if let Some(old) = s.doc_get(PRESENCE, &id) {
        let old_runner = old["runnerDeviceId"].as_str().unwrap_or_default();
        if old_runner != p.runner_device_id && device(&s, old_runner).is_some_and(is_trusted) {
            return conflict("computer_runner_changed", "this computer belongs to another trusted runner device");
        }
        if old_runner == p.runner_device_id {
            if int(&old["generation"]) > p.generation {
                return conflict("stale_generation", "a newer generation of this computer is published");
            }
            if int(&old["issuedAt"]) > p.issued_at {
                return conflict("stale_presence", "a newer presence of this computer is published");
            }
        }
    }
    let doc = serde_json::to_value(&p).unwrap_or_default();
    s.doc_put(PRESENCE, &id, doc.clone());
    Json(doc).into_response()
}

/// `POST /v1/computers/{computerId}/requests` — store a request a trusted device signed for the
/// computer's current runner and generation, while the computer is online and enabled. Retrying
/// the identical envelope returns its current state; another body under the same id is refused.
async fn submit_request(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_uuid(&id) {
        return bad("invalid_request", "computerId must be a lower-case UUID");
    }
    let e: RequestEnvelope = match parse(&body) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let now = now_ms();
    let ttl = e.expires_at.saturating_sub(e.issued_at);
    if e.version != 1
        || e.computer_id != id
        || !is_uuid(&e.id)
        || !is_device_id(&e.sender_device_id)
        || !is_device_id(&e.runner_device_id)
        || !(1..=9_007_199_254_740_991).contains(&e.generation)
        || e.issued_at < 0
        || !(1..=REQUEST_TTL_MS).contains(&ttl)
        || !locked_key_ok(&e.locked_key)
        || !b64_len(&e.sealed, 29..=65_565)
        || !signature_ok(&e.signature)
    {
        return bad("invalid_request", "malformed computer request");
    }
    if let Err(r) = check_scope(&app, &headers, &e.scope) {
        return r;
    }
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    // Request ids are immutable: an identical retry reconciles, anything else conflicts.
    if let Some(old) = s.doc_get(REQUESTS, &e.id) {
        if old["envelope"] == serde_json::to_value(&e).unwrap_or_default() {
            return Json(request_view(old, now)).into_response();
        }
        return conflict("computer_request_conflict", "another request already has this id");
    }
    if let Err(r) = trusted_signer(&s, &e.sender_device_id, &e.message(), &e.signature) {
        return r;
    }
    let Some(presence) = s.doc_get(PRESENCE, &id).cloned() else {
        return missing("computer_not_found", "no such computer");
    };
    if presence["runnerDeviceId"] != e.runner_device_id.as_str() || !device(&s, &e.runner_device_id).is_some_and(is_trusted) {
        return conflict("computer_runner_changed", "the request names another runner device than the computer's");
    }
    if int(&presence["generation"]) != e.generation {
        return conflict("stale_generation", "the request is for another generation of this computer");
    }
    if presence["enabled"] != true || int(&presence["expiresAt"]) <= now {
        return conflict("computer_offline", "the computer is offline or phone control is off");
    }
    if e.issued_at > now + CLOCK_SKEW_MS || e.expires_at <= now {
        return conflict("computer_request_expired", "the request's admission has expired");
    }
    let mine: Vec<Value> = s.doc_list(REQUESTS).into_iter().filter(|d| d["envelope"]["computerId"] == id.as_str()).collect();
    if mine.len() >= RETAINED_PER_COMPUTER || mine.iter().filter(|d| request_state(d, now) == "queued").count() >= MAILBOX {
        return conflict("computer_mailbox_full", "this computer's mailbox is full; try again shortly");
    }
    let doc = json!({
        "envelope": serde_json::to_value(&e).unwrap_or_default(),
        "requestHash": e.hash(),
        "state": "queued",
        "reply": Value::Null,
        "createdAt": now,
    });
    s.doc_put(REQUESTS, &e.id, doc.clone());
    drop(s);
    changed();
    Json(request_view(&doc, now)).into_response()
}

/// `GET /v1/computers/{computerId}/requests/inbox` — up to 20 queued requests, oldest first.
async fn inbox(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_uuid(&id) {
        return bad("invalid_request", "computerId must be a lower-case UUID");
    }
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    if s.doc_get(PRESENCE, &id).is_none() {
        return missing("computer_not_found", "no such computer");
    }
    let mut queued: Vec<Value> = s
        .doc_list(REQUESTS)
        .into_iter()
        .filter(|d| d["envelope"]["computerId"] == id.as_str() && request_state(d, now) == "queued")
        .collect();
    queued.sort_by_key(|d| (int(&d["createdAt"]), int(&d["envelope"]["issuedAt"])));
    let requests: Vec<Value> = queued.iter().take(MAILBOX).map(|d| request_view(d, now)).collect();
    Json(json!({ "requests": requests, "serverTime": now })).into_response()
}

/// `GET /v1/computers/{computerId}/requests/{id}` — a request's current state and reply.
async fn get_request(State(app): State<App>, Path((computer, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_uuid(&computer) || !is_uuid(&id) {
        return bad("invalid_request", "ids must be lower-case UUIDs");
    }
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    match find_request(&s, &computer, &id) {
        Some(doc) => Json(request_view(&doc, now)).into_response(),
        None => not_found_request(),
    }
}

/// `POST /v1/computers/{computerId}/requests/{id}/claim` — the named runner claims a queued,
/// unexpired request, once. Any later claim answers `claimed: false` with the current state.
async fn claim(
    State(app): State<App>,
    Path((computer, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_uuid(&computer) || !is_uuid(&id) {
        return bad("invalid_request", "ids must be lower-case UUIDs");
    }
    let c: Claim = match parse(&body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !is_device_id(&c.runner_device_id) || !signature_ok(&c.signature) {
        return bad("invalid_request", "malformed claim");
    }
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    let Some(mut doc) = find_request(&s, &computer, &id) else {
        return not_found_request();
    };
    let Ok(e) = serde_json::from_value::<RequestEnvelope>(doc["envelope"].clone()) else {
        return not_found_request();
    };
    if c.runner_device_id != e.runner_device_id {
        return forbidden("not_the_runner", "only the request's runner device can claim it");
    }
    let hash = doc["requestHash"].as_str().unwrap_or_default();
    let message = claim_message(&e.scope, &e.computer_id, &e.id, hash, &c.runner_device_id);
    if let Err(r) = trusted_signer(&s, &c.runner_device_id, &message, &c.signature) {
        return r;
    }
    if request_state(&doc, now) != "queued" {
        return Json(json!({ "claimed": false, "request": request_view(&doc, now) })).into_response();
    }
    doc["state"] = json!("claimed");
    doc["claimedAt"] = json!(now);
    s.doc_put(REQUESTS, &id, doc.clone());
    drop(s);
    changed();
    Json(json!({ "claimed": true, "request": request_view(&doc, now) })).into_response()
}

/// `POST /v1/computers/{computerId}/requests/{id}/reply` — the runner that claimed the request
/// stores its signed, encrypted reply, bound to the request's hash and addressed to the exact
/// device that sent it. A late reply (after expiry) still lands. Replies are immutable.
async fn reply(
    State(app): State<App>,
    Path((computer, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_uuid(&computer) || !is_uuid(&id) {
        return bad("invalid_request", "ids must be lower-case UUIDs");
    }
    let r: ReplyEnvelope = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if r.version != 1
        || r.computer_id != computer
        || r.request_id != id
        || !is_device_id(&r.runner_device_id)
        || !is_device_id(&r.recipient_device_id)
        || !b64_len(&r.request_hash, 32..=32)
        || !locked_key_ok(&r.locked_key)
        || !b64_len(&r.sealed, 29..=262_173)
        || !signature_ok(&r.signature)
    {
        return bad("invalid_request", "malformed computer reply");
    }
    if let Err(resp) = check_scope(&app, &headers, &r.scope) {
        return resp;
    }
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    let Some(mut doc) = find_request(&s, &computer, &id) else {
        return not_found_request();
    };
    let env = &doc["envelope"];
    if serde_json::from_value::<Scope>(env["scope"].clone()).ok().as_ref() != Some(&r.scope) {
        return forbidden("scope_mismatch", "the reply's scope is not the request's");
    }
    if doc["requestHash"] != r.request_hash.as_str() {
        return conflict("request_hash_mismatch", "the reply binds another request");
    }
    if env["runnerDeviceId"] != r.runner_device_id.as_str() {
        return forbidden("not_the_runner", "only the request's runner device can reply");
    }
    if env["senderDeviceId"] != r.recipient_device_id.as_str() {
        return forbidden("not_the_sender", "a reply goes to the exact device that sent the request");
    }
    if let Err(resp) = trusted_signer(&s, &r.runner_device_id, &r.message(), &r.signature) {
        return resp;
    }
    if !device(&s, &r.recipient_device_id).is_some_and(is_trusted) {
        return forbidden("device_not_trusted", "the request's sender is no longer trusted");
    }
    let stored = serde_json::to_value(&r).unwrap_or_default();
    match doc["state"].as_str() {
        Some("replied") if doc["reply"] == stored => return Json(request_view(&doc, now)).into_response(),
        Some("replied") => return conflict("computer_request_replied", "this request already has another reply"),
        Some("claimed") => {}
        _ => return conflict("computer_request_not_claimed", "claim the request before replying"),
    }
    doc["state"] = json!("replied");
    doc["reply"] = stored;
    doc["repliedAt"] = json!(now);
    s.doc_put(REQUESTS, &id, doc.clone());
    drop(s);
    changed();
    Json(request_view(&doc, now)).into_response()
}

// ---------------------------------------------------------------------------------------------
// Live events

static STREAMS: AtomicUsize = AtomicUsize::new(0);

/// One live stream's slot; frees itself when the stream ends.
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        STREAMS.fetch_sub(1, Ordering::SeqCst);
    }
}

const COMMAND_STATES: [&str; 6] = ["queued", "claimed", "completed", "rejected", "expired", "cancelled"];

/// What each event would say now, by key: every computer request, and every Code command another
/// area stored (read-only here) in a `control.*` collection, as `CodeCommandChanged` data. A
/// command document is recognised by its `threadId`, `id`, `runnerDeviceId` and `state`, at the
/// top level or under `command`.
fn snapshot(s: &Store, now: i64) -> HashMap<String, (&'static str, Value)> {
    let mut out = HashMap::new();
    for doc in s.doc_list(REQUESTS) {
        let (Some(c), Some(id)) = (doc["envelope"]["computerId"].as_str(), doc["envelope"]["id"].as_str()) else {
            continue;
        };
        out.insert(format!("r:{id}"), ("request", json!({ "computerId": c, "id": id, "state": request_state(&doc, now) })));
    }
    for (coll, docs) in s.docs.iter().filter(|(name, _)| name.starts_with("control.")) {
        for (key, doc) in docs {
            let cmd = if doc.get("command").is_some_and(Value::is_object) { &doc["command"] } else { doc };
            let (Some(thread), Some(id), Some(runner), Some(state)) = (
                cmd["threadId"].as_str(),
                cmd["id"].as_str(),
                cmd["runnerDeviceId"].as_str(),
                cmd["state"].as_str(),
            ) else {
                continue;
            };
            if !is_uuid(id) || !COMMAND_STATES.contains(&state) {
                continue;
            }
            let data = json!({ "threadId": thread, "id": id, "runnerDeviceId": runner, "state": state });
            out.insert(format!("c:{coll}:{key}"), ("command", data));
        }
    }
    out
}

/// `GET /v1/computers/stream` — server-sent events: `request` when a computer request's state
/// changes (including to `expired`), `command` when a Code command's does. Ids and states only.
/// A `: keep-alive` comment every 15 s, after the token is checked again; the stream ends if it
/// was revoked or the stream falls behind.
async fn stream(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let token = bearer(&headers).unwrap_or_default().to_string();
    if STREAMS.fetch_add(1, Ordering::SeqCst) >= MAX_STREAMS {
        STREAMS.fetch_sub(1, Ordering::SeqCst);
        return api_error(StatusCode::TOO_MANY_REQUESTS, "control_events_per_person", "too many live streams; close one");
    }
    let slot = Slot;
    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(64);
    let mut wake = changes().subscribe();
    let mut last = {
        let s = acct.lock().unwrap();
        snapshot(&s, now_ms())
    };
    tokio::spawn(async move {
        let _slot = slot;
        let mut rescan = tokio::time::interval(RESCAN);
        let mut keep = tokio::time::interval_at(tokio::time::Instant::now() + KEEP_ALIVE, KEEP_ALIVE);
        loop {
            tokio::select! {
                _ = tx.closed() => return,
                woke = wake.recv() => if woke.is_err() { return }, // fell behind, or shutting down
                _ = rescan.tick() => {}
                _ = keep.tick() => {
                    if !acct.lock().unwrap().has_token(&token) {
                        return;
                    }
                    if tx.send(Event::default().comment("keep-alive")).await.is_err() {
                        return;
                    }
                    continue;
                }
            }
            let current = {
                let s = acct.lock().unwrap();
                snapshot(&s, now_ms())
            };
            let mut news: Vec<(&String, &(&str, Value))> =
                current.iter().filter(|(k, v)| last.get(*k).map(|old| &old.1) != Some(&v.1)).collect();
            news.sort_by(|a, b| a.0.cmp(b.0));
            for (_, (kind, data)) in news {
                if tx.send(Event::default().event(*kind).data(data.to_string())).await.is_err() {
                    return;
                }
            }
            last = current;
        }
    });
    let events = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|e| (Ok::<_, std::convert::Infallible>(e), rx))
    });
    Sse::new(events).into_response()
}

// ---------------------------------------------------------------------------------------------
// Pairing relay

/// The wire `PhonePairingRequest` for a stored relay request, given its invitation's decision.
/// An approval is shown only to the request and sender it approved; a cancellation to all.
fn pairing_view(doc: &Value, decision: Option<&Value>) -> Value {
    let env = &doc["envelope"];
    let mut v = json!({ "envelope": env, "state": doc["state"] });
    if let Some(d) = decision.map(|d| &d["decision"]) {
        let ours = d["state"] == "approved" && d["requestId"] == env["id"] && d["senderDeviceId"] == env["senderDeviceId"];
        if ours || d["state"] == "cancelled" {
            v["decision"] = d.clone();
        }
        v["state"] = json!("finished");
    }
    v
}

/// `POST /v1/devices/{inviterDeviceId}/pairing-requests` — relay a phone's signed, encrypted scan
/// proof to the inviting device. The sender may be pending (that is how it joins) but not
/// revoked. Retrying the identical envelope reads the outcome.
async fn submit_pairing(State(app): State<App>, Path(inviter): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_device_id(&inviter) {
        return bad("invalid_request", "malformed inviter device id");
    }
    let e: PairEnvelope = match parse(&body) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let now = now_ms();
    if e.version != 1
        || e.inviter_device_id != inviter
        || !is_uuid(&e.id)
        || !is_uuid(&e.invite_id)
        || !is_device_id(&e.sender_device_id)
        || e.expires_at < 0
        || !locked_key_ok(&e.locked_key)
        || !b64_len(&e.sealed, 29..=8_221)
        || !signature_ok(&e.signature)
    {
        return bad("invalid_request", "malformed pairing request");
    }
    if e.expires_at > now + INVITE_TTL_MS + CLOCK_SKEW_MS {
        return bad("invalid_request", "an invitation lasts at most five minutes");
    }
    if let Err(r) = check_scope(&app, &headers, &e.scope) {
        return r;
    }
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    if !device(&s, &inviter).is_some_and(|d| !is_revoked(d)) {
        return missing("device_not_found", "no such inviting device");
    }
    let decision = s.doc_get(DECISIONS, &e.invite_id).cloned();
    if let Some(old) = s.doc_get(PAIRINGS, &e.id) {
        if old["envelope"] != serde_json::to_value(&e).unwrap_or_default() {
            return conflict("phone_pairing_conflict", "another pairing request already has this id");
        }
        if let Some(d) = decision.as_ref().map(|d| &d["decision"]) {
            if d["state"] == "approved" && (d["requestId"] != e.id.as_str() || d["senderDeviceId"] != e.sender_device_id.as_str()) {
                return conflict("phone_pairing_conflict", "this invitation was already used");
            }
        }
        return Json(pairing_view(old, decision.as_ref())).into_response();
    }
    if e.expires_at <= now {
        return conflict("phone_invitation_expired", "the invitation expired");
    }
    match decision.as_ref().map(|d| d["decision"]["state"].clone()) {
        Some(state) if state == "approved" => return conflict("phone_pairing_conflict", "this invitation was already used"),
        Some(_) => return conflict("phone_invitation_expired", "the invitation was cancelled"),
        None => {}
    }
    let Some(sender) = device(&s, &e.sender_device_id) else {
        return missing("device_not_found", "no such sending device");
    };
    if is_revoked(sender) {
        return forbidden("device_revoked", "the sending device is revoked");
    }
    if !signed_by(sender, &e.message(), &e.signature) {
        return forbidden("invalid_signature", "the scan proof's signature does not verify");
    }
    let all = s.doc_list(PAIRINGS);
    if all.len() >= PAIRINGS_RETAINED
        || all.iter().filter(|d| d["envelope"]["inviteId"] == e.invite_id.as_str()).count() >= PAIRINGS_PER_INVITE
    {
        return conflict("phone_pairing_full", "the pairing relay is full for this invitation");
    }
    let doc = json!({ "envelope": serde_json::to_value(&e).unwrap_or_default(), "state": "pending", "createdAt": now });
    s.doc_put(PAIRINGS, &e.id, doc.clone());
    Json(pairing_view(&doc, None)).into_response()
}

/// `GET /v1/devices/{inviterDeviceId}/pairing-requests` — the relay for one inviting device:
/// pending requests first, then the oldest, at most 20.
async fn list_pairings(State(app): State<App>, Path(inviter): Path<String>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_device_id(&inviter) {
        return bad("invalid_request", "malformed inviter device id");
    }
    let now = now_ms();
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    if device(&s, &inviter).is_none() {
        return missing("device_not_found", "no such device");
    }
    let mut views: Vec<(bool, i64, Value)> = s
        .doc_list(PAIRINGS)
        .into_iter()
        .filter(|d| d["envelope"]["inviterDeviceId"] == inviter.as_str())
        .map(|d| {
            let decision = d["envelope"]["inviteId"].as_str().and_then(|i| s.doc_get(DECISIONS, i));
            let v = pairing_view(&d, decision);
            (v["state"] != "pending", int(&d["createdAt"]), v)
        })
        .collect();
    views.sort_by_key(|(done, at, _)| (*done, *at));
    let requests: Vec<Value> = views.into_iter().take(20).map(|(_, _, v)| v).collect();
    Json(json!({ "requests": requests })).into_response()
}

/// `POST /v1/devices/{inviterDeviceId}/pairing-requests/{id}/finish` — the inviting device
/// publishes its signed decision for invitation `id` (approve one request and sender, or cancel
/// the invitation). Decisions are immutable. An empty body is the legacy form: `id` is then a
/// relay request, marked delivered. Neither grants trust: approval is `/v1/devices/{id}/approve`.
async fn finish_pairing(
    State(app): State<App>,
    Path((inviter, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !is_device_id(&inviter) || !is_uuid(&id) {
        return bad("invalid_request", "malformed device or request id");
    }
    let decision = if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        match parse::<FinishBody>(&body) {
            Ok(f) => f.decision,
            Err(r) => return r,
        }
    };
    let now = now_ms();
    let Some(d) = decision else {
        let mut s = acct.lock().unwrap();
        prune(&mut s, now);
        let found = s.doc_get(PAIRINGS, &id).filter(|d| d["envelope"]["inviterDeviceId"] == inviter.as_str()).cloned();
        let Some(mut doc) = found else {
            return missing("phone_pairing_not_found", "no such pairing request");
        };
        if doc["state"] != "finished" {
            doc["state"] = json!("finished");
            s.doc_put(PAIRINGS, &id, doc);
        }
        return Json(json!({ "finished": true })).into_response();
    };
    let shape_ok = match d.state.as_str() {
        "approved" => d.request_id.as_deref().is_some_and(is_uuid) && d.sender_device_id.as_deref().is_some_and(is_device_id),
        "cancelled" => d.request_id.is_none() && d.sender_device_id.is_none(),
        _ => false,
    };
    if !shape_ok
        || d.invite_id != id
        || d.inviter_device_id != inviter
        || !is_uuid(&d.computer_id)
        || d.expires_at < 0
        || !signature_ok(&d.signature)
    {
        return bad("invalid_request", "malformed pairing decision");
    }
    if let Err(r) = check_scope(&app, &headers, &d.scope) {
        return r;
    }
    let mut s = acct.lock().unwrap();
    prune(&mut s, now);
    let Some(signer) = device(&s, &inviter) else {
        return missing("device_not_found", "no such inviting device");
    };
    if is_revoked(signer) {
        return forbidden("device_revoked", "the inviting device is revoked");
    }
    if !signed_by(signer, &d.message(), &d.signature) {
        return forbidden("invalid_signature", "the decision's signature does not verify");
    }
    let stored = serde_json::to_value(&d).unwrap_or_default();
    if let Some(old) = s.doc_get(DECISIONS, &id) {
        if old["decision"] == stored {
            return Json(json!({ "finished": true })).into_response();
        }
        return conflict("phone_pairing_decided", "this invitation already has another decision");
    }
    if d.expires_at + PAIRING_GRACE_MS < now {
        return conflict("phone_invitation_expired", "the invitation expired");
    }
    if s.doc_list(DECISIONS).len() >= PAIRINGS_RETAINED {
        return conflict("phone_pairing_full", "the pairing relay is full");
    }
    if let Some(rid) = &d.request_id {
        let Some(req) = s.doc_get(PAIRINGS, rid) else {
            return missing("phone_pairing_not_found", "no such pairing request");
        };
        let env = &req["envelope"];
        if env["inviteId"] != id.as_str()
            || env["inviterDeviceId"] != inviter.as_str()
            || env["senderDeviceId"].as_str() != d.sender_device_id.as_deref()
            || int(&env["expiresAt"]) != d.expires_at
        {
            return conflict("phone_pairing_conflict", "the decision does not match that pairing request");
        }
    }
    s.doc_put(DECISIONS, &id, json!({ "decision": stored, "expiresAt": d.expires_at }));
    Json(json!({ "finished": true })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Public cross-runtime test vectors from the Nexus clients (`computer-v1.json`, MIT): our
    /// frames must be byte-identical to what their runners and phones sign.
    fn scope() -> Scope {
        Scope {
            gateway: "https://api.nexus.example".into(),
            tenant_id: "ten_computer_vector".into(),
            person_id: "usr_computer_vector".into(),
        }
    }

    #[test]
    fn presence_frame_and_signature_match_the_clients() {
        let p = Presence {
            version: 1,
            scope: scope(),
            computer_id: "0192f3a4-0000-7000-8000-000000000001".into(),
            runner_device_id: "dev_runner".into(),
            name: "Ada’s laptop 台".into(),
            generation: 7,
            issued_at: 1_800_000_000_000,
            expires_at: 1_800_000_045_000,
            enabled: true,
            capabilities: vec!["projects".into(), "start".into()],
            signature: "KH9BHdPdZ7ScFtGKL5IWdqo8l6ys-tkXUj03ySwUUiIDrnWTXuSKB7adTA2MGitU74i-wa0Uymlg45t6FuOLCQ".into(),
        };
        assert_eq!(
            p.message(),
            "nexus-computer-presence-v1\n25:https://api.nexus.example19:ten_computer_vector19:usr_computer_vector36:0192f3a4-0000-7000-8000-00000000000110:dev_runner18:Ada’s laptop 台1:713:180000000000013:18000000450004:true14:projects,start"
        );
        let runner = json!({ "signingKey": "F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U" });
        assert!(signed_by(&runner, &p.message(), &p.signature));
        assert!(!signed_by(&runner, &p.message().replace("true", "false"), &p.signature));
    }

    #[test]
    fn claim_frame_matches_the_clients() {
        assert_eq!(
            claim_message(
                &scope(),
                "0192f3a4-0000-7000-8000-000000000001",
                "0192f3a4-0000-7000-8000-000000000002",
                "GyWm4ZVzz7zbCj2ncd_SRT-Gzkw3fjWLPufQ6cGXUrc",
                "dev_runner"
            ),
            "nexus-computer-claim-v1\n25:https://api.nexus.example19:ten_computer_vector19:usr_computer_vector36:0192f3a4-0000-7000-8000-00000000000136:0192f3a4-0000-7000-8000-00000000000243:GyWm4ZVzz7zbCj2ncd_SRT-Gzkw3fjWLPufQ6cGXUrc10:dev_runner"
        );
    }

    #[test]
    fn ids() {
        assert!(is_uuid("0192f3a4-0000-7000-8000-000000000001"));
        assert!(!is_uuid("0192F3A4-0000-7000-8000-000000000001"));
        assert!(!is_uuid("0192f3a4-0000-7000-8000-00000000000"));
        assert!(is_device_id("dev_abc123"));
        assert!(!is_device_id("dev_"));
        assert!(!is_device_id("dev_a/b"));
        assert!(b64("AA").is_some());
        assert!(b64("AB").is_none(), "non-canonical base64url is refused");
    }

    #[test]
    fn request_reply_and_pairing_frames_match_the_clients() {
        let e: RequestEnvelope = serde_json::from_str(r#"{"version": 1, "scope": {"gateway": "https://api.nexus.example", "tenantId": "ten_computer_vector", "personId": "usr_computer_vector"}, "computerId": "0192f3a4-0000-7000-8000-000000000001", "id": "0192f3a4-0000-7000-8000-000000000002", "senderDeviceId": "dev_phone", "runnerDeviceId": "dev_runner", "generation": 7, "issuedAt": 1800000000000, "expiresAt": 1800000015000, "lockedKey": "vfNl1nHlVhiB8yKI3vwqWmQJ56X35zDeeF5qpZ6HXXeTHojM-9toqU3_QYDqqLshXPezsbHtJC7nMi0jkIpUqRab_xxiiLiPja8UpHKlyhE", "sealed": "4JZtlaEJX9DWlnX7FjjRWl55Dlr7LjPr-jcbQrvwkE1bzLb873POe8p5jPKyDFbrdEXj5o1j6ZZCiHnsDcOjfxIh0SKzBcZHgLmPpnDX6nWmbT_lvfO4eDeGZ2OQkJX86uDbDqVDhleEwu2x5QzQLQ6-AVL6NF1NH9N8jzgocA1J6bHeeESdMkoUOCuc6JSHURQkmnFViVlyCTyJENYTV3bImouCrzGUJcwOPOuU79RCtR6fj1sCGff2xUhdOTuJAFEhl_gvdARv9htf6lpX_CE8Dlbny_-42i4UDJiYISrIjoTW-E2nmVzzj_otRQEjlDqYg4mYHGNcZ5BZHvQUrZjvBLvZ204mmAiLIYV5FOXLL1s2BCyQvLty3PzgXjpqPLnMD5abr4I_pmQI2qyN3bHHkAcz7_Ox3ZytLranfmIjvJRT9VbBkXiccdhoKXtukNG9XbN76SCCTN8VqR7em1RX5OiKhsZx49wYoa7r3ui4l9a63fdzK7YC31l0zul4_KHUi7bEopn_oR4p9nUuB1jKlPDx1Aw6zJHhfMh4wWd2xsekVeK5nKa6IO5tTYD8n9oQSRSmpRMjA_ouVCo4pB0nlp914Hqs2gXVRBwujTAgyDu0viRGHMayZKSmzFHcTyxAIlH2Xq6N3g_daGciTFs2Y8C7vV9S2rlmrFpgzmYrXYxpjNPSu0BFHcxaF-kfT-SWddm3lEUmdk91PmntZO_ocUAKXaQlfVM", "signature": "YBkV92bLFBakp3bfs1b94_KMSoq9iZpwr2GT2YDg2iZzWlthDjY5QMmrf2Hhf10tcg_aMJmwwQVoaRBOjEbkDQ"}"#).unwrap();
        assert_eq!(e.hash(), "GyWm4ZVzz7zbCj2ncd_SRT-Gzkw3fjWLPufQ6cGXUrc");
        let phone = json!({ "signingKey": "Kay64UG8yvCyLhqU000LxzYeUm0L_hLIl5S8kyKWbdc" });
        let runner = json!({ "signingKey": "F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U" });
        assert!(signed_by(&phone, &e.message(), &e.signature));
        let r: ReplyEnvelope = serde_json::from_str(r#"{"version": 1, "scope": {"gateway": "https://api.nexus.example", "tenantId": "ten_computer_vector", "personId": "usr_computer_vector"}, "computerId": "0192f3a4-0000-7000-8000-000000000001", "requestId": "0192f3a4-0000-7000-8000-000000000002", "requestHash": "GyWm4ZVzz7zbCj2ncd_SRT-Gzkw3fjWLPufQ6cGXUrc", "runnerDeviceId": "dev_runner", "recipientDeviceId": "dev_phone", "lockedKey": "4XLlTJIzBE5e2mo41E7u8JtoACcUiIQ-nocTTttq9k4Mw0o1gsmZqohxYyGgZOMhwlg7gcOxPhQIQ6Jyd5W3f4_6sEBAUTBb2ncGMcvGjpQ", "sealed": "vinTG3fgedoI55c9Yy7ESrYJcneS0ELWw1CMRajtSjTngrUWvcyh17sbSDn8S6NkWh14g300vAql71Tpt0Y6M9dVyKCb3ikI5IIjFVDLrsQ7nCrnfUmLqSGmGUYkhLD7dYt-NMfqTUeyydrVrAryDUvB3GX4jYS7Se1c2pGlVKlEre5_aLpNa9X96lMZe1SvrjJFcbntYPDI1NBRSrxVxpXMc08cPaCtJnSnjisVdnpXPjTSpV_bCz3KrkA3qrlNlqj7gYo0NY7TewrM9sfF--dC-2CF5VX3_LIHWlfRxexJRzFPCwiKyLa88RbYEKEBGsqyQbiQwVjQST80XG4SKlvKZa3wO0jHCr1qYsEheLja8itA6WlwhZm3PU3N6E0Fi-Schc66XeaZra9VXuxQb-VGvMvXMh-eY0F39nEMDy_p1aTG_WJ1rVBA0hhwAvajNFJypiAtYrs6ClElknZ9MeIDIrWnBG5vN_5-xZRNTpUdEVH_es5iu5zTmClEZt0F1zEpme10qRqoFh4iG020PaU3z6rNSleyS6ImZ1e2dExNO9U7pwj8ZYy-8SzuIDAq7tLzdUZmwZcPDM1SCWxY8wIQHhyOUgX6Z52jio9ai0yn0d678m7LAonrcFJymaO4Rsp5-eoQbrorgbNmXWOiMlyzVFpBdC9V43EfSxGaI8xpPc0UPuG2dQGTvhzGtUeJOl5S3SOuZ9jaF9fa2Zfxj351AGwXM8jpwUSM0sx8EcmLtZPG-hn_X1-wmTY2U5d1FnNHDRddMojPfWvvXHl7BfaQYpSAsn8pZ4w1_yOJQ0-N", "signature": "ZMBK495nNk6ps6ubmdC80CByInqZ1ZL4sEtzqnvEYama5d1PkAvCwP_X47MNcprFGJS-b0ZhNeR5_VV6RG8xCw"}"#).unwrap();
        assert!(signed_by(&runner, &r.message(), &r.signature));
        let p: PairEnvelope = serde_json::from_str(r#"{"version": 1, "scope": {"gateway": "https://api.nexus.example", "tenantId": "ten_computer_vector", "personId": "usr_computer_vector"}, "id": "0192f3a4-0000-7000-8000-000000000005", "inviteId": "0192f3a4-0000-7000-8000-000000000004", "inviterDeviceId": "dev_runner", "senderDeviceId": "dev_phone", "expiresAt": 1800000300000, "lockedKey": "V-69mhVpZj5fzDyLUAn_cgS4IdR4S8ZnQSOf55WcVTzp6i3YG7V0NiRWMFd1MaoDFUWV11wnRqHEWrRr5hw2cjELuR4OwLg1mF99L4yNmQE", "sealed": "TP1CQKQ-ahs_wGlgoh-V9A-5W_5avdy4Q_4pjzOjGXOxoeMD6CsgOoTVjv2AJmkPd9EbrrMDVG8sycuXTavYL45naSysHrt3WhoDlrxbYccm7VPPKldIBRKxAQJWvNKS2LTdJv1E4rTlF4Ean0XlAd3wM8XcXWzQUxh6vVMu4u9rAko7s-UHKqawgSoAFRqopFTOgBwYziPgTCpq4ajxhJy68vKT-DxXe7TXaWBAjhdaWibaQalk9mJv4wpPCWchaSaEvbot67Aw8V8VQl8sixw-56irqtZTNLgck0u18cHOZA0yqUIYvAtfrkbuTKeuJvOMOxxBnWaOgyjPSPViLJShN00h-gX4RsFgxd045fzfIEcplMDlWEYEYAadyVuI_SggBgaFj_YaFb3t0e3oSyQTbvT2BPKqJ-bQXZ4ym35TpacJlOv_C1L0o9B4f93BytSbwrkjJ46p00Qt_Y_mL0j2DlbtSIItlcFOX29jWF9KTK8Y5STyqfpQSQPRfzXzGCik_b_RG1Wq8QJHhFMe2SjUEzDWwlMAdUCl7B2Zu7to4jk84BclP4aEoXpXnL9YS9thm9T_6mtMeVryyJu3GS7CFlfqBOHHxB-_h0jMjlm24lOw2dRy9BUS9IuuISuYd5MBkk_v1leZRdnt33J6vw3q4HQ7qJb-tb7qa9szRSZ9GMf6cOGcqs9gKn7I9DnGVQH57fjtiHiMg_NhHp_uw_GrPO4Mmr3MJbI5BhVwbscIXak2e8WDYcHqBim8yLJd5VLJoyaEpmdJ", "signature": "L75HMVjRJ3k-UviC0OM6Mz6ytszC610E_sC9S5ksErAI7KhC6fASexaqkaWDr9xcMpYehJjhp72ZExeGGWu8BA"}"#).unwrap();
        assert!(signed_by(&phone, &p.message(), &p.signature));
        assert!(!signed_by(&runner, &p.message(), &p.signature));
    }
}
