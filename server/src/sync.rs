//! Agent sessions and end-to-end encrypted session sync.
//!
//! - `/v1/agents/*`: the CLI asks which agents may run, opens a session, and closes it. nectere
//!   allows every agent on the person's own subscription; it never proxies model calls.
//! - `/v1/threads/*`: a client uploads a session's events sealed with a per-thread content key, and
//!   copies of that key locked to each trusted device. The server stores ciphertext only. It checks
//!   that each key copy is signed by a trusted device of the uploader, so it cannot slip in a key of
//!   its own.

use crate::{account, api_error, authed, key32, unauthenticated, App};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine;
use nectere_crypto::e2e;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) const AGENTS: [(&str, &str, &str); 6] = [
    ("claude", "Claude Code", "npm i -g @anthropic-ai/claude-code"),
    ("codex", "Codex", "npm i -g @openai/codex"),
    ("antigravity", "Antigravity", "See https://antigravity.google"),
    ("cursor", "Cursor", "See https://cursor.com/cli"),
    ("opencode", "opencode", "npm i -g opencode-ai"),
    ("grok", "Grok", "See https://x.ai"),
];

#[derive(Default)]
pub struct SyncState {
    sessions: Vec<Value>,
    threads: BTreeMap<String, Thread>,
}

/// How much one account's synced threads may hold, in bytes: the contract's 1 GiB unless
/// `NECTERE_SESSION_STORE_MB` sets another size (a small server keeps sessions in memory).
fn store_quota() -> usize {
    static QUOTA: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *QUOTA.get_or_init(|| {
        std::env::var("NECTERE_SESSION_STORE_MB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map_or(1 << 30, |mb| mb.saturating_mul(1 << 20))
    })
}

/// What an event counts against the quota: its sealed text (or its plaintext, for an unsealed
/// one) and a little for the rest.
fn event_size(e: &Value) -> usize {
    128 + e["sealed"].as_str().map_or_else(|| e.to_string().len(), str::len)
}

impl SyncState {
    /// The bytes this account's synced threads hold, as the quota counts them.
    fn stored_bytes(&self) -> usize {
        self.threads.values().flat_map(|t| &t.events).map(event_size).sum()
    }

    /// Rebuilds the state the database holds (`store::Db::load`).
    pub fn restore(sessions: Vec<Value>, threads: Vec<(String, Value, Vec<Value>, Vec<Value>)>) -> SyncState {
        let threads = threads
            .into_iter()
            .map(|(id, meta, events, keys)| {
                let text = |k: &str| meta[k].as_str().map(str::to_string);
                let totals = |i: usize| meta["totals"][i].as_i64().unwrap_or(0);
                let thread = Thread {
                    agent: text("agent"),
                    events,
                    keys: keys
                        .into_iter()
                        .map(|k| ((k["keyVersion"].as_i64().unwrap_or(0), k["deviceId"].as_str().unwrap_or("").to_string()), k))
                        .collect(),
                    status: text("status"),
                    totals: [totals(0), totals(1), totals(2), totals(3)],
                    created_at: text("createdAt").unwrap_or_default(),
                    updated_at: text("updatedAt").unwrap_or_default(),
                    last_event_at: text("lastEventAt"),
                };
                (id, thread)
            })
            .collect();
        SyncState { sessions, threads }
    }

    /// Every agent session, oldest first (`areas::agents` exports them).
    pub(crate) fn sessions(&self) -> &[Value] {
        &self.sessions
    }
}

impl Thread {
    /// What the database keeps for a thread besides its events and key copies.
    fn meta(&self) -> Value {
        json!({
            "agent": self.agent, "status": self.status, "totals": self.totals,
            "createdAt": self.created_at, "updatedAt": self.updated_at, "lastEventAt": self.last_event_at,
        })
    }
}

struct Thread {
    agent: Option<String>,
    events: Vec<Value>,
    /// (keyVersion, deviceId) -> stored ThreadKey
    keys: BTreeMap<(i64, String), Value>,
    status: Option<String>,
    totals: [i64; 4],
    created_at: String,
    updated_at: String,
    last_event_at: Option<String>,
}

fn now() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

/// Thread ids are lowercase hyphenated UUIDs: the crypto binds them in that form.
fn bad_thread(id: &str) -> Option<Response> {
    match uuid::Uuid::try_parse(id) {
        Ok(u) if u.hyphenated().to_string() == id => None,
        _ => Some(api_error(StatusCode::BAD_REQUEST, "invalid_request", "threadId must be a lowercase hyphenated UUID")),
    }
}

fn is_agent(id: &str) -> bool {
    AGENTS.iter().any(|(a, _, _)| *a == id)
}

/// `GET /v1/agents/access` — every agent runs on the person's own subscription. The answer, with the
/// saved route preferences and their `ETag`, is built in `areas::agents`, which also serves `PUT`.
pub async fn agent_access(State(app): State<App>, headers: HeaderMap) -> Response {
    crate::areas::agents::get_access(&app, &headers)
}

/// `POST /v1/agents/check` — may this agent (and model) run? Always yes.
pub async fn agent_check(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let agent = body["agent"].as_str().unwrap_or_default();
    if !is_agent(agent) {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "unknown agent");
    }
    let model = body.get("model").cloned().unwrap_or(Value::Null);
    // Every agent runs on the person's own subscription here; an organization that turned
    // subscriptions off leaves no route at all.
    if acct.lock().unwrap().org_settings.get("agentSubscriptions") == Some(&json!(false)) {
        return Json(json!({
            "allowed": false, "agent": agent, "model": model,
            "reason": "This organization turned off subscription routes, and nectere has no other route.",
        }))
        .into_response();
    }
    Json(json!({ "allowed": true, "agent": agent, "model": model })).into_response()
}

/// `POST /v1/agents/sessions` — open a session record (metadata only).
pub async fn open_session(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let agent = body["agent"].as_str().unwrap_or_default();
    if !is_agent(agent) {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "unknown agent");
    }
    let mut session = json!({
        "id": format!("sess_{}", uuid::Uuid::new_v4().simple()),
        "agent": agent,
        "via": body["via"].as_str().unwrap_or("subscription"),
        "access": "subscription",
        "startedAt": now(),
    });
    if let Some(m) = body["model"].as_str() {
        session["model"] = json!(m);
    }
    if let Some(p) = body["person"].as_str() {
        session["person"] = json!(p);
    }
    if let Some(cwd) = body["cwd"].as_str() {
        let base = std::path::Path::new(cwd).file_name().and_then(|s| s.to_str()).unwrap_or(cwd);
        session["cwd"] = json!(base);
    }
    let mut s = acct.lock().unwrap();
    s.sync.sessions.push(session.clone());
    s.persist("an agent session", |db| db.put_session(&session));
    drop(s);
    (StatusCode::CREATED, Json(session)).into_response()
}

/// `GET /v1/agents/sessions`.
pub async fn list_sessions(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let sessions: Vec<Value> = s.sync.sessions.iter().rev().cloned().collect();
    Json(json!({ "sessions": sessions })).into_response()
}

fn with_session(acct: &std::sync::Arc<std::sync::Mutex<crate::Store>>, id: &str, f: impl FnOnce(&mut Value)) -> Response {
    let mut s = acct.lock().unwrap();
    match s.sync.sessions.iter_mut().find(|x| x["id"] == id) {
        Some(sess) => {
            f(sess);
            let sess = sess.clone();
            s.persist("an agent session", |db| db.put_session(&sess));
            Json(sess).into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "not_found", "no such session"),
    }
}

/// `GET /v1/agents/sessions/{id}`. (`export.csv` and `export.jsonl` are static routes in
/// `areas::agents`, which the router matches first.)
pub async fn get_session(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    // `AgentSessionWithSpend`: nectere meters no calls (they go straight to the vendor), so zero.
    let resp = with_session(&acct, &id, |_| {});
    if !resp.status().is_success() {
        return resp;
    }
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap_or_default();
    let mut session: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    session["spend"] = json!({ "usd": 0, "calls": 0 });
    Json(session).into_response()
}

/// `POST /v1/agents/sessions/{id}/heartbeat`.
pub async fn heartbeat(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    with_session(&acct, &id, |_| {})
}

/// `POST /v1/agents/sessions/{id}/end`.
pub async fn end_session(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    with_session(&acct, &id, |sess| {
        sess["endedAt"] = json!(now());
        for k in ["exitCode", "durationMs", "signal", "agentSessionId"] {
            if let Some(v) = body.get(k).filter(|v| !v.is_null()) {
                sess[k] = v.clone();
            }
        }
    })
}

/// `POST /v1/agents/sessions/{id}/pull-requests` — `{"url"}`, a GitHub pull request the agent
/// opened in this session. The first report of a pull request wins; a repeat answers `recorded: false`.
pub async fn session_pull_request(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let url = body.as_ref().and_then(|Json(b)| b["url"].as_str()).unwrap_or_default().to_string();
    let Some((repo, number)) = pull_request_url(&url) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "url is https://github.com/<owner>/<name>/pull/<number>");
    };
    let mut s = acct.lock().unwrap();
    if !s.sync.sessions.iter().any(|x| x["id"] == id.as_str()) {
        return api_error(StatusCode::NOT_FOUND, "not_found", "no such session");
    }
    // Kept apart from the session record: `agents.pull_requests`, `{session}/{owner/name}#{number}`.
    let key = format!("{id}/{repo}#{number}");
    let (day, recorded) = match s.doc_get("agents.pull_requests", &key) {
        Some(kept) => (kept["day"].clone(), false),
        None => {
            let day = json!(humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()[..10].to_string());
            s.doc_put("agents.pull_requests", &key, json!({ "day": day }));
            (day, true)
        }
    };
    Json(json!({ "repo": repo, "number": number, "day": day, "recorded": recorded })).into_response()
}

/// `owner/name` (lower case) and the number of `https://github.com/<owner>/<name>/pull/<number>`.
fn pull_request_url(url: &str) -> Option<(String, u64)> {
    if url.len() > 512 {
        return None;
    }
    let rest = url.strip_prefix("https://github.com/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    let [owner, name, "pull", number] = parts.as_slice() else {
        return None;
    };
    let ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    let number: u64 = number.parse().ok().filter(|n| *n >= 1)?;
    (ok(owner) && ok(name)).then(|| (format!("{owner}/{name}").to_lowercase(), number))
}

/// `POST /v1/agents/sessions/{id}/usage` — accepted and dropped: nectere does not bill.
pub async fn session_usage(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authed(&app, &headers) {
        return unauthenticated();
    }
    if body.get("resourceLogs").is_none() {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "an OTLP logs export needs resourceLogs");
    }
    Json(json!({})).into_response()
}

fn thread_json(id: &str, t: &Thread, person: &str) -> Value {
    let key_version = t.keys.keys().map(|(v, _)| *v).max();
    json!({
        "threadId": id,
        "personId": person,
        "agent": t.agent,
        "model": null,
        "status": t.status,
        "totals": {
            "inputTokens": t.totals[0], "outputTokens": t.totals[1],
            "cacheReadTokens": t.totals[2], "cacheWriteTokens": t.totals[3], "costUsd": "0",
        },
        "lastSeq": t.events.last().map(|e| e["seq"].clone()).unwrap_or(Value::Null),
        "keyVersion": key_version,
        "private": false,
        "archived": false,
        "followers": [],
        "lastEventAt": t.last_event_at,
        "createdAt": t.created_at,
        "updatedAt": t.updated_at,
    })
}

/// `GET /v1/threads` — newest activity first. `archived` is `exclude` (the default), `include` or `only`.
pub async fn list_threads(
    State(app): State<App>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let keep = match q.get("archived").map(String::as_str) {
        None | Some("exclude") => |a: bool| !a,
        Some("include") => |_: bool| true,
        Some("only") => |a: bool| a,
        Some(_) => return api_error(StatusCode::BAD_REQUEST, "invalid_request", "archived is exclude, include or only"),
    };
    let s = acct.lock().unwrap();
    let mut threads: Vec<Value> = s
        .sync
        .threads
        .keys()
        .filter_map(|id| thread_view(&s, id))
        .filter(|t| keep(t["archived"] == true))
        .collect();
    threads.sort_by(|a, b| b["updatedAt"].as_str().cmp(&a["updatedAt"].as_str()));
    Json(json!({ "threads": threads, "nextBefore": null })).into_response()
}

/// `GET /v1/threads/{threadId}`.
pub async fn get_thread(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    match thread_view(&s, &id) {
        Some(t) => Json(t).into_response(),
        None => api_error(StatusCode::NOT_FOUND, "thread_not_found", "no such thread"),
    }
}

/// `POST /v1/threads/{threadId}/events` — append consecutive sealed events (all or nothing).
pub async fn append_events(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if let Some(r) = bad_thread(&id) {
        return r;
    }
    let Some(events) = body["events"].as_array().filter(|e| !e.is_empty() && e.len() <= 64) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "events must hold 1 to 64 events");
    };
    let mut s = acct.lock().unwrap();
    if crate::areas::threads::is_deleted(&s, &id) {
        return crate::areas::threads::deleted();
    }
    let stamp = now();
    let thread = s.sync.threads.entry(id.clone()).or_insert_with(|| Thread {
        agent: None,
        events: vec![],
        keys: BTreeMap::new(),
        status: None,
        totals: [0; 4],
        created_at: stamp.clone(),
        updated_at: stamp.clone(),
        last_event_at: None,
    });
    let latest_key = thread.keys.keys().map(|(v, _)| *v).max();
    let stored = thread.events.len() as i64;
    let Some(first) = events[0]["seq"].as_i64() else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "each event needs a seq");
    };
    if first > stored {
        return api_error(StatusCode::CONFLICT, "seq_gap", &format!("the next event is {stored}, not {first}"));
    }
    // Validate everything before changing anything.
    for (i, e) in events.iter().enumerate() {
        let seq = first + i as i64;
        if e["seq"].as_i64() != Some(seq) || e["at"].as_i64().is_none() || e["agent"].as_str().is_none() {
            return api_error(StatusCode::BAD_REQUEST, "invalid_request", "events must be consecutive, with seq, at and agent");
        }
        if seq < stored {
            if thread.events[seq as usize] != *e {
                return api_error(StatusCode::CONFLICT, "event_changed", &format!("event {seq} is already stored differently"));
            }
            continue;
        }
        if e["sealed"].is_string() {
            match (e["keyVersion"].as_i64(), latest_key) {
                (Some(v), Some(latest)) if v == latest => {}
                _ => return api_error(StatusCode::CONFLICT, "key_version", "a sealed event must name the thread's latest key version, which needs locked copies"),
            }
        }
    }
    let adding: usize =
        events.iter().enumerate().filter(|(i, _)| first + (*i as i64) >= stored).map(|(_, e)| event_size(e)).sum();
    if adding > 0 && s.sync.stored_bytes() + adding > store_quota() {
        if s.sync.threads.get(&id).is_some_and(|t| t.events.is_empty()) {
            s.sync.threads.remove(&id); // made above for this request only
        }
        let mib = store_quota() >> 20;
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "session_store_full",
            &format!("your synced threads would pass {mib} MiB: delete some"),
        );
    }
    let thread = s.sync.threads.get_mut(&id).expect("created above");
    let mut appended = 0;
    for (i, e) in events.iter().enumerate() {
        if first + (i as i64) < stored {
            continue;
        }
        if let Some(st) = e["status"].as_str() {
            thread.status = Some(st.to_string());
        }
        if let Some(a) = e["agent"].as_str() {
            thread.agent.get_or_insert_with(|| a.to_string());
        }
        if let Some(u) = e.get("usage").filter(|u| u.is_object()) {
            for (slot, k) in ["inputTokens", "outputTokens", "cacheReadTokens", "cacheWriteTokens"].iter().enumerate() {
                thread.totals[slot] += u[*k].as_i64().unwrap_or(0);
            }
        }
        thread.events.push(e.clone());
        appended += 1;
    }
    thread.updated_at = stamp.clone();
    if appended > 0 {
        thread.last_event_at = Some(stamp);
    }
    let last = thread.events.len() as i64 - 1;
    eprintln!("    sync {id}: got seq {first}..{}, appended {appended}, now {} events", first + events.len() as i64 - 1, last + 1);
    let (meta, new_events) = (thread.meta(), thread.events[thread.events.len() - appended..].to_vec());
    s.persist("synced events", |db| db.put_thread(&id, &meta, &new_events));
    Json(json!({ "threadId": id, "lastSeq": last, "appended": appended })).into_response()
}

#[derive(Deserialize)]
pub struct EventsQuery {
    after: Option<i64>,
    before: Option<i64>,
    limit: Option<usize>,
}

/// `GET /v1/threads/{threadId}/events` — a page of sealed events, in order.
pub async fn read_events(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let Some(t) = s.sync.threads.get(&id) else {
        return api_error(StatusCode::NOT_FOUND, "thread_not_found", "no such thread");
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let all = &t.events;
    let (start, end) = match (q.after, q.before) {
        (_, Some(before)) => {
            let end = (before.max(0) as usize).min(all.len());
            (end.saturating_sub(limit), end)
        }
        (after, None) => {
            let start = (after.unwrap_or(-1) + 1).max(0) as usize;
            let start = start.min(all.len());
            (start, (start + limit).min(all.len()))
        }
    };
    let more = if q.before.is_some() { start > 0 } else { end < all.len() };
    let last = all.last().map(|e| e["seq"].clone()).unwrap_or(Value::Null);
    Json(json!({ "threadId": id, "lastSeq": last, "events": &all[start..end], "more": more })).into_response()
}

/// `PUT /v1/threads/{threadId}/keys` — store locked copies of the thread's content key, each signed
/// by the sending trusted device over `thread_key_message`.
pub async fn put_keys(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if let Some(r) = bad_thread(&id) {
        return r;
    }
    let (Some(version), Some(sender_id), Some(keys)) =
        (body["keyVersion"].as_i64(), body["senderDeviceId"].as_str(), body["keys"].as_array())
    else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "keyVersion, senderDeviceId and keys are required");
    };
    if version < 1 || keys.is_empty() || keys.len() > 100 {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "keyVersion must be ≥ 1 with 1 to 100 keys");
    }
    let Some(epoch) = e2e::epoch_of(version as i32) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "bad keyVersion");
    };
    let mut s = acct.lock().unwrap();
    if crate::areas::threads::is_deleted(&s, &id) {
        return crate::areas::threads::deleted();
    }
    let trusted = |s: &crate::Store, dev: &str| -> Option<Value> {
        s.devices.iter().find(|d| d["id"] == dev && d["state"] == "trusted").cloned()
    };
    let Some(sender) = trusted(&s, sender_id) else {
        return api_error(StatusCode::FORBIDDEN, "device_not_trusted", "the sending device is not trusted");
    };
    let Some(sender_key) = key32(sender["signingKey"].as_str()) else {
        return api_error(StatusCode::FORBIDDEN, "device_not_trusted", "the sending device has no signing key");
    };
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    // Check every copy before storing any.
    let mut checked = vec![];
    for k in keys {
        let (Some(dev), Some(locked), Some(sig)) = (k["deviceId"].as_str(), k["lockedKey"].as_str(), k["signature"].as_str())
        else {
            return api_error(StatusCode::BAD_REQUEST, "invalid_request", "each key needs deviceId, lockedKey and signature");
        };
        if trusted(&s, dev).is_none() {
            return api_error(StatusCode::FORBIDDEN, "device_not_trusted", &format!("device {dev} is not trusted"));
        }
        let (Ok(locked_bytes), Ok(sig_bytes)) = (b64.decode(locked), b64.decode(sig)) else {
            return api_error(StatusCode::BAD_REQUEST, "invalid_request", "lockedKey and signature are base64url");
        };
        let ok = e2e::thread_key_message(&id, epoch, dev, &locked_bytes)
            .map(|m| e2e::verify(&sender_key, &m, &sig_bytes))
            .unwrap_or(false);
        if !ok {
            return api_error(StatusCode::BAD_REQUEST, "invalid_signature", &format!("the copy for {dev} is not signed by {sender_id}"));
        }
        checked.push((dev.to_string(), locked.to_string(), sig.to_string()));
    }
    let stamp = now();
    let thread = s.sync.threads.entry(id.clone()).or_insert_with(|| Thread {
        agent: None,
        events: vec![],
        keys: BTreeMap::new(),
        status: None,
        totals: [0; 4],
        created_at: stamp.clone(),
        updated_at: stamp.clone(),
        last_event_at: None,
    });
    let latest = thread.keys.keys().map(|(v, _)| *v).max().unwrap_or(0);
    let held = thread.keys.keys().any(|(v, _)| *v == version);
    if version > latest + 1 || (version <= latest && !held) {
        return api_error(StatusCode::CONFLICT, "key_version", &format!("keyVersion must be a held version or {}", latest + 1));
    }
    let (mut stored, mut already) = (vec![], vec![]);
    for (dev, locked, sig) in checked {
        let slot = (version, dev.clone());
        if thread.keys.contains_key(&slot) {
            already.push(dev);
            continue;
        }
        thread.keys.insert(
            slot,
            json!({
                "threadId": id, "keyVersion": version, "deviceId": dev, "lockedKey": locked,
                "senderDeviceId": sender_id, "signature": sig, "createdAt": stamp,
            }),
        );
        stored.push(dev);
    }
    thread.updated_at = stamp;
    let meta = thread.meta();
    let copies: Vec<Value> = stored.iter().filter_map(|dev| thread.keys.get(&(version, dev.clone())).cloned()).collect();
    s.persist("thread key copies", |db| db.put_thread_keys(&id, &meta, &copies));
    Json(json!({ "threadId": id, "keyVersion": version, "stored": stored, "alreadyPresent": already })).into_response()
}

#[derive(Deserialize)]
pub struct KeyQuery {
    device: String,
    version: Option<i64>,
}

/// `GET /v1/threads/{threadId}/keys?device=…&version=…` — one device's locked copy.
pub async fn get_key(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<KeyQuery>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let Some(t) = s.sync.threads.get(&id) else {
        return api_error(StatusCode::NOT_FOUND, "thread_not_found", "no such thread");
    };
    let found = match q.version {
        Some(v) => t.keys.get(&(v, q.device.clone())),
        None => t.keys.iter().filter(|((_, d), _)| *d == q.device).map(|(_, k)| k).next_back(),
    };
    match found {
        Some(k) => Json(k.clone()).into_response(),
        None => api_error(StatusCode::NOT_FOUND, "not_found", "no copy for that device"),
    }
}

/// Whether a synced thread exists (for the API areas in `areas/`).
pub fn has_thread(s: &crate::Store, id: &str) -> bool {
    s.sync.threads.contains_key(id)
}

/// Every synced thread's id, in id order (for `areas/devices.rs`).
pub(crate) fn thread_ids(s: &crate::Store) -> Vec<String> {
    s.sync.threads.keys().cloned().collect()
}

/// Whether any device holds a copy of thread `id`'s content key at `version`.
pub(crate) fn holds_version(s: &crate::Store, id: &str, version: i64) -> bool {
    s.sync.threads.get(id).is_some_and(|t| t.keys.keys().any(|(v, _)| *v == version))
}

/// The copies locked to holder `dev`, in thread and key version order.
pub(crate) fn holder_copies(s: &crate::Store, dev: &str) -> Vec<Value> {
    s.sync
        .threads
        .values()
        .flat_map(|t| t.keys.iter().filter(|((_, d), _)| d == dev).map(|(_, k)| k.clone()))
        .collect()
}

/// Deletes every copy locked to holder `dev` (a revoked device gets no copies again).
pub(crate) fn delete_holder_copies(s: &mut crate::Store, dev: &str) {
    for t in s.sync.threads.values_mut() {
        t.keys.retain(|(_, d), _| d != dev);
    }
    s.persist("a revoked device's key copies", |db| db.delete_holder_thread_keys(dev));
}

/// A synced thread's wire summary, with its privacy from the session-store area (`areas/threads.rs`).
pub(crate) fn thread_view(s: &crate::Store, id: &str) -> Option<Value> {
    let mut v = thread_json(id, s.sync.threads.get(id)?, s.person());
    v["private"] = json!(crate::areas::threads::is_private(s, id));
    v["archived"] = json!(crate::areas::threads::is_archived(s, id));
    Some(v)
}

/// The highest stored event number of a thread (`None` inside: no event yet); `None` if no such thread.
pub(crate) fn last_seq(s: &crate::Store, id: &str) -> Option<Option<i64>> {
    Some(s.sync.threads.get(id)?.events.last().and_then(|e| e["seq"].as_i64()))
}

/// One stored event of a thread, by number.
pub(crate) fn event<'a>(s: &'a crate::Store, id: &str, seq: i64) -> Option<&'a Value> {
    s.sync.threads.get(id)?.events.get(usize::try_from(seq).ok()?)
}

/// Removes a synced thread with its events and key copies, in memory and on disk. Returns how many
/// events and key copies it held, or `None` if there was no such thread.
pub(crate) fn remove_thread(s: &mut crate::Store, id: &str) -> Option<(usize, usize)> {
    let t = s.sync.threads.remove(id)?;
    s.persist("a deleted thread", |db| db.delete_thread(id));
    Some((t.events.len(), t.keys.len()))
}

/// How many synced threads the store holds (for the start-up line).
pub(crate) fn thread_count(s: &crate::Store) -> usize {
    s.sync.threads.len()
}
