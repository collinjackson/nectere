//! Remote control of a running Code session: the runner lease and encrypted, signed commands.
//!
//! Contract area "Nexus Gateway › Synced sessions". The flow: the computer running a session (the
//! runner) publishes a short, signed lease saying whether it accepts phone control. A trusted phone
//! seals a command for the runner alone, signs it, and queues it here. The runner reads its queue,
//! claims each command once, runs it, and reports `completed` or `rejected`. The phone may cancel a
//! command no computer has claimed.
//!
//! The server never sees a command's plaintext: it stores the sealed body and locked key as given.
//! It checks every signature the contract has it check, against the signing key of a device the
//! person trusts (`state == "trusted"`), before it changes anything:
//!
//! - lease: `nexus-code-control-v1\n{thread}\n{runner}\n{enabled}\n{expiresAt}` by the runner
//! - command: `nexus-code-command-v1\n{thread}\n{id}\n{sender}\n{runner}\n{expiresAt}\n{lockedKey}\n{sealed}`
//!   by the sender, or `nexus-code-command-v2` with `true` after the expiry for a command that waits
//! - claim: `nexus-code-command-claim-v1\n{thread}\n{id}\n{runner}` by the runner
//! - result: `nexus-code-command-result-v1\n{thread}\n{id}\n{runner}\n{state}` by the runner
//! - cancel: `nexus-code-command-cancel-v1\n{thread}\n{id}\n{sender}` by the sender
//!
//! All state changes happen under the store's one lock, so a claim is atomic: a command is claimed
//! at most once, and a claimed command cannot be cancelled.
//!
//! Operations:
//!
//! - `GET /v1/threads/{threadId}/control`
//! - `PUT /v1/threads/{threadId}/control`
//! - `POST /v1/threads/{threadId}/commands`
//! - `GET /v1/threads/{threadId}/commands`
//! - `GET /v1/threads/{threadId}/commands/{commandId}`
//! - `POST /v1/threads/{threadId}/commands/{commandId}/claim`
//! - `POST /v1/threads/{threadId}/commands/{commandId}/result`
//! - `POST /v1/threads/{threadId}/commands/{commandId}/cancel`
//! - `GET /v1/devices/{runnerDeviceId}/code-commands`

use crate::{account, api_error, key32, unauthenticated, App, Store};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use nectere_crypto::e2e;
use serde::Deserialize;
use serde_json::{json, Map, Value};

/// Leases by thread id: the stored `CodeControlLease` (with its signature).
const LEASES: &str = "control.leases";
/// Commands by command id: the stored envelope plus `threadId`, `state` and `seq`.
const COMMANDS: &str = "control.commands";

/// The longest life a lease or an ordinary command may have.
const LIFE_MS: i64 = 60_000;
/// How far a device's clock may run ahead of ours.
const SKEW_MS: i64 = 30_000;
/// The longest life of a command that waits for a sleeping computer.
const WAIT_MS: i64 = 24 * 60 * 60 * 1000;
/// A claimed command with no result reads as expired this long after its expiry.
const CLAIM_GRACE_MS: i64 = 2 * 60_000;
/// A finished, expired or cancelled command is kept this long after it expires, then pruned.
const KEEP_MS: i64 = 24 * 60 * 60 * 1000;
/// The bounded mailbox: at most this many live queued commands for one thread.
const MAILBOX: usize = 100;
/// A list answer holds at most this many commands.
const PAGE: usize = 20;
/// `sealed` decodes to at most this many bytes.
const MAX_SEALED: usize = 65_581;

/// This area's routes, merged into the server's router. Path parameter names match the core
/// router's (`:id`), which the router requires at the same position.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/threads/:id/control", get(get_control).put(put_control))
        .route("/v1/threads/:id/commands", get(list_thread_commands).post(send_command))
        .route("/v1/threads/:id/commands/:command", get(get_command))
        .route("/v1/threads/:id/commands/:command/claim", post(claim_command))
        .route("/v1/threads/:id/commands/:command/result", post(finish_command))
        .route("/v1/threads/:id/commands/:command/cancel", post(cancel_command))
        .route("/v1/devices/:id/code-commands", get(list_runner_commands))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn bad(code: &str, message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, code, message)
}

fn conflict(code: &str, message: &str) -> Response {
    api_error(StatusCode::CONFLICT, code, message)
}

fn bad_signature() -> Response {
    api_error(StatusCode::FORBIDDEN, "invalid_signature", "the signature does not verify")
}

/// The contract's thread id pattern: `^[A-Za-z0-9_-]{1,128}$`.
fn valid_thread_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Command ids are lowercase hyphenated UUIDs (the contract's `^[0-9a-f-]{36}$`, format uuid).
fn valid_command_id(id: &str) -> bool {
    matches!(uuid::Uuid::try_parse(id), Ok(u) if u.hyphenated().to_string() == id)
}

/// The checks every thread operation shares: a well-formed id of a synced thread. There is one
/// built-in person, so a signed-in caller owns every thread.
fn thread_guard(s: &Store, thread: &str) -> Result<(), Response> {
    if !valid_thread_id(thread) {
        return Err(bad("invalid_request", "threadId must match ^[A-Za-z0-9_-]{1,128}$"));
    }
    if !crate::sync::has_thread(s, thread) {
        return Err(api_error(StatusCode::NOT_FOUND, "thread_not_found", "no such session"));
    }
    Ok(())
}

/// The signing key of `id` when it is one of the person's trusted signing devices. An unknown id is
/// a 404; a known device that is not trusted (pending, revoked) or cannot sign is a 409.
fn trusted_signer(s: &Store, id: &str) -> Result<[u8; 32], Response> {
    let Some(d) = s.devices.iter().find(|d| d["id"] == id) else {
        return Err(api_error(StatusCode::NOT_FOUND, "device_not_found", "no such device"));
    };
    let kind = d["kind"].as_str().unwrap_or("device");
    match key32(d["signingKey"].as_str()) {
        Some(key) if d["state"] == "trusted" && kind == "device" => Ok(key),
        _ => Err(conflict("device_not_trusted", &format!("device {id} is not a trusted signing device"))),
    }
}

/// Decodes canonical unpadded base64url (re-encoding must give back the same text).
fn b64u(text: &str) -> Option<Vec<u8>> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()?;
    (e2e::b64u(&bytes) == text).then_some(bytes)
}

fn verify(key: &[u8; 32], message: &str, signature: &str) -> bool {
    match b64u(signature) {
        Some(sig) if sig.len() == e2e::SIGNATURE_LEN => e2e::verify(key, message, &sig),
        _ => false,
    }
}

/// Parses a JSON object body with exactly the contract's fields: every `required` one present,
/// nothing outside `required` and `optional` (the schemas are `additionalProperties: false`).
fn object_body(body: &Bytes, required: &[&str], optional: &[&str]) -> Result<Map<String, Value>, Response> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return Err(bad("invalid_request", "the body must be a JSON object"));
    };
    if let Some(k) = map.keys().find(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str())) {
        return Err(bad("invalid_request", &format!("unknown field {k}")));
    }
    if let Some(k) = required.iter().find(|k| !map.contains_key(**k)) {
        return Err(bad("invalid_request", &format!("{k} is required")));
    }
    Ok(map)
}

/// A device id or signature field: a non-empty string of bounded length.
fn text<'a>(map: &'a Map<String, Value>, k: &str) -> Result<&'a str, Response> {
    map[k]
        .as_str()
        .filter(|t| !t.is_empty() && t.len() <= 512)
        .ok_or_else(|| bad("invalid_request", &format!("{k} must be a non-empty string")))
}

/// Two text fields of a body, or the first error.
fn texts<'a>(map: &'a Map<String, Value>, a: &str, b: &str) -> Result<(&'a str, &'a str), Response> {
    Ok((text(map, a)?, text(map, b)?))
}

fn org_forbids_sync(s: &Store) -> bool {
    s.org_settings.get("sessionContent").and_then(Value::as_str) == Some("never")
}

// ---------------------------------------------------------------- the lease

/// `CodeControl`: the thread's lease as the phone reads it, with our clock.
fn control_json(s: &Store, thread: &str) -> Value {
    let lease = s.doc_get(LEASES, thread);
    let runner = lease.and_then(|l| l["runnerDeviceId"].as_str());
    // A runner that is no longer trusted accepts nothing.
    let runner_trusted = runner.is_some_and(|r| trusted_signer(s, r).is_ok());
    json!({
        "runnerDeviceId": runner,
        "enabled": runner_trusted && lease.is_some_and(|l| l["enabled"] == true),
        "expiresAt": lease.and_then(|l| l["expiresAt"].as_i64()),
        "serverTime": now_ms(),
    })
}

/// `GET /v1/threads/{threadId}/control`.
async fn get_control(State(app): State<App>, headers: HeaderMap, Path(thread): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    if let Err(r) = thread_guard(&s, &thread) {
        return r;
    }
    Json(control_json(&s, &thread)).into_response()
}

/// `PUT /v1/threads/{threadId}/control` — the runner's signed lease. The latest valid lease wins:
/// it names the computer that holds the session now.
async fn put_control(State(app): State<App>, headers: HeaderMap, Path(thread): Path<String>, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let map = match object_body(&body, &["runnerDeviceId", "enabled", "expiresAt", "signature"], &[]) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (runner, signature) = match texts(&map, "runnerDeviceId", "signature") {
        Ok(t) => t,
        Err(r) => return r,
    };
    let (Some(enabled), Some(expires_at)) = (map["enabled"].as_bool(), map["expiresAt"].as_i64()) else {
        return bad("invalid_request", "enabled must be a boolean and expiresAt an integer");
    };
    let mut s = acct.lock().unwrap();
    if let Err(r) = thread_guard(&s, &thread) {
        return r;
    }
    let key = match trusted_signer(&s, runner) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let message = format!("nexus-code-control-v1\n{thread}\n{runner}\n{enabled}\n{expires_at}");
    if !verify(&key, &message, signature) {
        return bad_signature();
    }
    let now = now_ms();
    if expires_at <= now || expires_at > now + LIFE_MS + SKEW_MS {
        return bad("invalid_expiry", "a lease must expire in the future, within 90 seconds");
    }
    if enabled && org_forbids_sync(&s) {
        return conflict("sync_disabled", "the organization keeps session content on the computer");
    }
    let lease = json!({ "runnerDeviceId": runner, "enabled": enabled, "expiresAt": expires_at, "signature": signature });
    s.doc_put(LEASES, &thread, lease);
    Json(control_json(&s, &thread)).into_response()
}

// ---------------------------------------------------------------- commands

/// A stored command's state as of `now`: a queued command past its expiry, or a claimed one two
/// minutes past it, reads as expired.
fn effective_state(c: &Value, now: i64) -> &str {
    let state = c["state"].as_str().unwrap_or("expired");
    let expires = c["expiresAt"].as_i64().unwrap_or(0);
    match state {
        "queued" if now >= expires => "expired",
        "claimed" if now >= expires + CLAIM_GRACE_MS => "expired",
        other => other,
    }
}

/// The wire `CodeCommand`: the envelope, its thread and its state, without our bookkeeping.
fn command_json(c: &Value, now: i64) -> Value {
    let mut out = json!({
        "id": c["id"], "senderDeviceId": c["senderDeviceId"], "runnerDeviceId": c["runnerDeviceId"],
        "expiresAt": c["expiresAt"], "lockedKey": c["lockedKey"], "sealed": c["sealed"],
        "signature": c["signature"], "threadId": c["threadId"], "state": effective_state(c, now),
    });
    if c["waits"] == true {
        out["waits"] = json!(true);
    }
    out
}

/// The envelope fields that make two sends of one id the same command.
const ENVELOPE: [&str; 8] = ["id", "senderDeviceId", "runnerDeviceId", "expiresAt", "lockedKey", "sealed", "signature", "waits"];

fn same_envelope(stored: &Value, thread: &str, sent: &Map<String, Value>) -> bool {
    stored["threadId"] == thread
        && ENVELOPE.iter().all(|k| match *k {
            "waits" => (stored["waits"] == true) == (sent.get("waits") == Some(&Value::Bool(true))),
            k => sent.get(k) == Some(&stored[k]),
        })
}

/// Drops commands kept past their retention, and those of threads that are gone.
fn prune(s: &mut Store, now: i64) {
    let stale: Vec<String> = s
        .doc_list(COMMANDS)
        .iter()
        .filter(|c| {
            let thread = c["threadId"].as_str().unwrap_or_default();
            now > c["expiresAt"].as_i64().unwrap_or(0) + CLAIM_GRACE_MS + KEEP_MS || !crate::sync::has_thread(s, thread)
        })
        .filter_map(|c| c["id"].as_str().map(str::to_string))
        .collect();
    for id in stale {
        s.doc_delete(COMMANDS, &id);
    }
}

/// `POST /v1/threads/{threadId}/commands` — queue a sealed, signed command for the runner.
async fn send_command(State(app): State<App>, headers: HeaderMap, Path(thread): Path<String>, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let map = match object_body(
        &body,
        &["id", "senderDeviceId", "runnerDeviceId", "expiresAt", "lockedKey", "sealed", "signature"],
        &["waits"],
    ) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let fields = ["id", "senderDeviceId", "runnerDeviceId", "signature"].map(|k| text(&map, k));
    let [Ok(id), Ok(sender), Ok(runner), Ok(signature)] = fields else {
        return bad("invalid_request", "id, senderDeviceId, runnerDeviceId and signature must be strings");
    };
    if !valid_command_id(id) {
        return bad("invalid_request", "id must be a lowercase hyphenated UUID");
    }
    let Some(expires_at) = map["expiresAt"].as_i64() else {
        return bad("invalid_request", "expiresAt must be an integer");
    };
    let waits = match map.get("waits") {
        None => false,
        Some(Value::Bool(w)) => *w,
        Some(_) => return bad("invalid_request", "waits must be a boolean"),
    };
    let (Some(locked), Some(sealed)) = (map["lockedKey"].as_str(), map["sealed"].as_str()) else {
        return bad("invalid_ciphertext", "lockedKey and sealed must be strings");
    };
    if b64u(locked).is_none_or(|b| b.len() != e2e::LOCKED_LEN) {
        return bad("invalid_ciphertext", "lockedKey must be 80 bytes, base64url without padding");
    }
    if sealed.len() > MAX_SEALED.div_ceil(3) * 4 || b64u(sealed).is_none_or(|b| b.is_empty() || b.len() > MAX_SEALED) {
        return bad("invalid_ciphertext", "sealed must be at most 65581 bytes, base64url without padding");
    }

    let now = now_ms();
    let mut s = acct.lock().unwrap();
    if let Err(r) = thread_guard(&s, &thread) {
        return r;
    }
    prune(&mut s, now);
    // A repeated id answers with its delivery state (also `cancelled`); a changed body is a conflict.
    if let Some(stored) = s.doc_get(COMMANDS, id) {
        if same_envelope(stored, &thread, &map) {
            return Json(command_json(stored, now)).into_response();
        }
        return conflict("code_command_conflict", "a different command already has this id");
    }
    let sender_key = match trusted_signer(&s, sender) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if let Err(r) = trusted_signer(&s, runner) {
        return r;
    }
    let routing = format!("{thread}\n{id}\n{sender}\n{runner}\n{expires_at}");
    let message = if waits {
        format!("nexus-code-command-v2\n{routing}\ntrue\n{locked}\n{sealed}")
    } else {
        format!("nexus-code-command-v1\n{routing}\n{locked}\n{sealed}")
    };
    if !verify(&sender_key, &message, signature) {
        return bad_signature();
    }
    let life = if waits { WAIT_MS } else { LIFE_MS };
    if expires_at <= now || expires_at > now + life + SKEW_MS {
        return bad("invalid_expiry", "the command's expiry is past or too far ahead");
    }
    if org_forbids_sync(&s) {
        return conflict("sync_disabled", "the organization keeps session content on the computer");
    }
    // The runner's lease: phone control on, held by this runner, and live unless the command waits.
    let control = control_json(&s, &thread);
    if control["runnerDeviceId"].is_null() || control["enabled"] != true {
        return conflict("code_control_disabled", "phone control is off for this session");
    }
    if control["runnerDeviceId"] != runner {
        return conflict("code_runner_changed", "another computer holds this session");
    }
    if !waits && control["expiresAt"].as_i64().is_none_or(|e| e <= now) {
        return conflict("code_control_offline", "the computer running this session is offline");
    }
    let all = s.doc_list(COMMANDS);
    let live = all.iter().filter(|c| c["threadId"] == thread && effective_state(c, now) == "queued").count();
    if live >= MAILBOX {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "code_mailbox_full", "too many commands are waiting for this session");
    }
    let seq = all.iter().filter_map(|c| c["seq"].as_i64()).max().unwrap_or(0) + 1;
    let mut command = json!({
        "id": id, "senderDeviceId": sender, "runnerDeviceId": runner, "expiresAt": expires_at,
        "lockedKey": locked, "sealed": sealed, "signature": signature,
        "threadId": thread, "state": "queued", "seq": seq, "queuedAt": now,
    });
    if waits {
        command["waits"] = json!(true);
    }
    s.doc_put(COMMANDS, id, command.clone());
    Json(command_json(&command, now)).into_response()
}

/// Up to [`PAGE`] commands still queued for `runner`, in the order they were queued, optionally
/// kept to one thread. Commands of a thread that is gone are left out.
fn queued_for(s: &Store, runner: &str, thread: Option<&str>, now: i64) -> Vec<Value> {
    let mut list: Vec<Value> = s
        .doc_list(COMMANDS)
        .into_iter()
        .filter(|c| c["runnerDeviceId"] == runner && effective_state(c, now) == "queued")
        .filter(|c| thread.is_none_or(|t| c["threadId"] == t))
        .filter(|c| crate::sync::has_thread(s, c["threadId"].as_str().unwrap_or_default()))
        .collect();
    list.sort_by_key(|c| c["seq"].as_i64().unwrap_or(0));
    list.iter().take(PAGE).map(|c| command_json(c, now)).collect()
}

#[derive(Deserialize)]
struct RunnerQuery {
    #[serde(rename = "runnerDeviceId")]
    runner_device_id: Option<String>,
}

/// `GET /v1/threads/{threadId}/commands?runnerDeviceId=…` — one thread's queue for its runner.
async fn list_thread_commands(
    State(app): State<App>,
    headers: HeaderMap,
    Path(thread): Path<String>,
    Query(q): Query<RunnerQuery>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Some(runner) = q.runner_device_id.filter(|r| !r.is_empty()) else {
        return bad("invalid_request", "runnerDeviceId is required");
    };
    let s = acct.lock().unwrap();
    if let Err(r) = thread_guard(&s, &thread) {
        return r;
    }
    if let Err(r) = trusted_signer(&s, &runner) {
        return r;
    }
    Json(json!({ "commands": queued_for(&s, &runner, Some(&thread), now_ms()) })).into_response()
}

/// `GET /v1/devices/{runnerDeviceId}/code-commands` — the runner's queue across its sessions.
async fn list_runner_commands(State(app): State<App>, headers: HeaderMap, Path(runner): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if runner.is_empty() || !runner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return bad("invalid_request", "runnerDeviceId must match ^[A-Za-z0-9_-]+$");
    }
    let s = acct.lock().unwrap();
    if let Err(r) = trusted_signer(&s, &runner) {
        return r;
    }
    Json(json!({ "commands": queued_for(&s, &runner, None, now_ms()) })).into_response()
}

/// The checks the operations on one command share: a synced thread, and a command of it.
fn find_command(s: &Store, thread: &str, id: &str) -> Result<Value, Response> {
    thread_guard(s, thread)?;
    if !valid_command_id(id) {
        return Err(bad("invalid_request", "commandId must be a lowercase hyphenated UUID"));
    }
    match s.doc_get(COMMANDS, id) {
        Some(c) if c["threadId"] == thread => Ok(c.clone()),
        _ => Err(api_error(StatusCode::NOT_FOUND, "code_command_not_found", "no such command")),
    }
}

/// `GET /v1/threads/{threadId}/commands/{commandId}` — delivery state.
async fn get_command(State(app): State<App>, headers: HeaderMap, Path((thread, id)): Path<(String, String)>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    match find_command(&s, &thread, &id) {
        Ok(c) => Json(command_json(&c, now_ms())).into_response(),
        Err(r) => r,
    }
}

/// `POST /v1/threads/{threadId}/commands/{commandId}/claim` — the runner takes a queued command,
/// once. Any other state answers `claimed: false` with the command, so the runner never runs it
/// again (it recognises its own earlier claim by `state` and `runnerDeviceId`).
async fn claim_command(
    State(app): State<App>,
    headers: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let map = match object_body(&body, &["runnerDeviceId", "signature"], &[]) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (runner, signature) = match texts(&map, "runnerDeviceId", "signature") {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut s = acct.lock().unwrap();
    let mut command = match find_command(&s, &thread, &id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let key = match trusted_signer(&s, runner) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if !verify(&key, &format!("nexus-code-command-claim-v1\n{thread}\n{id}\n{runner}"), signature) {
        return bad_signature();
    }
    if command["runnerDeviceId"] != runner {
        return api_error(StatusCode::FORBIDDEN, "code_command_not_runner", "the command is for another computer");
    }
    let now = now_ms();
    if effective_state(&command, now) != "queued" {
        return Json(json!({ "claimed": false, "command": command_json(&command, now) })).into_response();
    }
    command["state"] = json!("claimed");
    command["claimedAt"] = json!(now);
    s.doc_put(COMMANDS, &id, command.clone());
    Json(json!({ "claimed": true, "command": command_json(&command, now) })).into_response()
}

/// `POST /v1/threads/{threadId}/commands/{commandId}/result` — the runner reports a claimed
/// command `completed` or `rejected`. A late result still finishes a claim that reads expired; the
/// same result again answers the finished command.
async fn finish_command(
    State(app): State<App>,
    headers: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let map = match object_body(&body, &["runnerDeviceId", "state", "signature"], &[]) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (runner, signature) = match texts(&map, "runnerDeviceId", "signature") {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Some(state) = map["state"].as_str().filter(|st| matches!(*st, "completed" | "rejected")) else {
        return bad("invalid_request", "state must be completed or rejected");
    };
    let mut s = acct.lock().unwrap();
    let mut command = match find_command(&s, &thread, &id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let key = match trusted_signer(&s, runner) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if !verify(&key, &format!("nexus-code-command-result-v1\n{thread}\n{id}\n{runner}\n{state}"), signature) {
        return bad_signature();
    }
    if command["runnerDeviceId"] != runner {
        return conflict("code_runner_changed", "the command is for another computer");
    }
    let now = now_ms();
    match command["state"].as_str() {
        Some("claimed") => {
            command["state"] = json!(state);
            command["finishedAt"] = json!(now);
            s.doc_put(COMMANDS, &id, command.clone());
            Json(command_json(&command, now)).into_response()
        }
        Some(done) if done == state => Json(command_json(&command, now)).into_response(),
        _ => conflict("code_command_not_claimed", "the command is not claimed"),
    }
}

/// `POST /v1/threads/{threadId}/commands/{commandId}/cancel` — the sending device takes back a
/// command no computer has claimed.
async fn cancel_command(
    State(app): State<App>,
    headers: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let map = match object_body(&body, &["senderDeviceId", "signature"], &[]) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (sender, signature) = match texts(&map, "senderDeviceId", "signature") {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut s = acct.lock().unwrap();
    let mut command = match find_command(&s, &thread, &id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let key = match trusted_signer(&s, sender) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if !verify(&key, &format!("nexus-code-command-cancel-v1\n{thread}\n{id}\n{sender}"), signature) {
        return bad_signature();
    }
    if command["senderDeviceId"] != sender {
        return api_error(StatusCode::FORBIDDEN, "code_command_not_sender", "only the device that sent the command may cancel it");
    }
    let now = now_ms();
    match command["state"].as_str() {
        Some("cancelled") => Json(command_json(&command, now)).into_response(),
        Some("queued") => {
            command["state"] = json!("cancelled");
            command["cancelledAt"] = json!(now);
            s.doc_put(COMMANDS, &id, command.clone());
            Json(command_json(&command, now)).into_response()
        }
        _ => conflict("code_command_not_queued", "a computer already claimed the command"),
    }
}
