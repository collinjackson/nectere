//! The rest of the synced-session store: delete, privacy, follow, ratings, the live stream and presence.
//!
//! Contract area "Nexus Gateway › Session store". nectere has one person (`local-user`), so every
//! thread is the caller's own: following answers `own_thread`, and nobody else reads a thread.
//!
//! - `DELETE /v1/threads/{threadId}`: removes the events and key copies and leaves a tombstone, so
//!   the id takes no event and no key again (`sync.rs` answers 410 `thread_deleted`).
//! - `PUT /v1/threads/{threadId}/private`: stored in `threads.private`, shown on `SyncedThread`.
//! - `PUT /v1/threads/{threadId}/archived`: stored in `threads.archived`, shown on `SyncedThread`;
//!   `GET /v1/threads` leaves archived threads out unless `archived=include` or `only` asks.
//! - `PUT`/`DELETE /v1/threads/{threadId}/follow`: 409 `own_thread` (one person).
//! - answer ratings: stored in `threads.ratings`; the organization (`kind: company`) is the audience,
//!   and its owner (the same person) reads them with `org-answer-ratings`.
//! - `GET /v1/threads/{threadId}/stream`: server-sent `thread`, `presence` and `deleted` events. It
//!   watches the in-memory store on a short interval; presence is relayed in memory, never stored.
//! - `POST /v1/threads/{threadId}/presence`: relayed to the thread's live streams.

use crate::{account, api_error, bearer, sync, unauthenticated, App, Store};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::broadcast;

/// Deleted threads: id -> `{ deletedAt }`. Their ids take no event and no key again.
const DELETED: &str = "threads.deleted";
/// Threads kept from teammates: id -> `{ private: true }`.
const PRIVATE: &str = "threads.private";
/// Archived threads: id -> `{ archived: true }`.
const ARCHIVED: &str = "threads.archived";
/// Answer ratings: `{threadId}/{answerSeq:016}` -> the rating with its audience.
const RATINGS: &str = "threads.ratings";
/// The organization is a company (`GET /v1/tenants/me`), so a rating is shared with its admins.
const AUDIENCE: &str = "organization";
const MAX_SEQ: i64 = 9007199254740991;
const RATINGS_PAGE: usize = 200;
/// Live streams per person, and per thread (the contract's limits).
const STREAMS_PER_PERSON: usize = 16;
const WATCHERS_PER_THREAD: usize = 64;
/// How often a stream looks at the store for new events, deletion and a revoked token.
const POLL: Duration = Duration::from_millis(200);

/// This area's routes, merged into the server's router. The thread paths use `:id`, as `main.rs`
/// does, so the methods merge onto the same routes.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/threads/:id", delete(delete_thread))
        .route("/v1/threads/:id/private", put(set_private))
        .route("/v1/threads/:id/archived", put(set_archived))
        .route("/v1/threads/:id/follow", put(follow).delete(follow))
        .route("/v1/threads/:id/answer-ratings", get(list_ratings))
        .route("/v1/threads/:id/answer-ratings/:seq", put(set_rating))
        .route("/v1/threads/:id/org-answer-ratings", get(list_org_ratings))
        .route("/v1/threads/:id/stream", get(stream))
        .route("/v1/threads/:id/presence", post(presence))
}

/// Whether a thread id was deleted (and so takes no event and no key).
pub(crate) fn is_deleted(s: &Store, id: &str) -> bool {
    s.doc_get(DELETED, id).is_some()
}

/// The answer for a deleted thread.
pub(crate) fn deleted() -> Response {
    api_error(StatusCode::GONE, "thread_deleted", "the thread was deleted")
}

/// Whether the thread's person keeps it from teammates.
pub(crate) fn is_private(s: &Store, id: &str) -> bool {
    s.doc_get(PRIVATE, id).is_some()
}

/// Whether the thread's person archived it.
pub(crate) fn is_archived(s: &Store, id: &str) -> bool {
    s.doc_get(ARCHIVED, id).is_some()
}

fn not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "thread_not_found", "no such thread")
}

fn bad_request(message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, "invalid_request", message)
}

/// The contract's thread id: 1 to 128 of letters, digits, `_` and `-`.
fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Checks a thread is there: 404 for an unknown id, 410 (when `gone`) for a deleted one.
fn live_thread(s: &Store, id: &str, gone: bool) -> Result<(), Response> {
    if !valid_id(id) {
        return Err(not_found());
    }
    if is_deleted(s, id) {
        return Err(if gone { deleted() } else { not_found() });
    }
    if sync::last_seq(s, id).is_none() {
        return Err(not_found());
    }
    Ok(())
}

/// `DELETE /v1/threads/{threadId}` — the thread's events and every locked copy of its key.
async fn delete_thread(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if !valid_id(&id) {
        return not_found();
    }
    let mut s = acct.lock().unwrap();
    let removed = sync::remove_thread(&mut s, &id);
    crate::areas::devices::drop_thread_copies(&mut s, &id);
    if removed.is_none() && !is_deleted(&s, &id) {
        return not_found();
    }
    let (events, keys) = removed.unwrap_or((0, 0));
    if !is_deleted(&s, &id) {
        s.doc_put(DELETED, &id, json!({ "deletedAt": humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string() }));
    }
    if is_private(&s, &id) {
        s.doc_delete(PRIVATE, &id);
    }
    if is_archived(&s, &id) {
        s.doc_delete(ARCHIVED, &id);
    }
    let prefix = format!("{id}/");
    let ratings: Vec<String> = s
        .doc_list(RATINGS)
        .iter()
        .filter_map(|r| r["key"].as_str().filter(|k| k.starts_with(&prefix)).map(str::to_string))
        .collect();
    for k in ratings {
        s.doc_delete(RATINGS, &k);
    }
    Json(json!({ "threadId": id, "deleted": true, "eventsDeleted": events, "keysDeleted": keys })).into_response()
}

/// `PUT /v1/threads/{threadId}/private` — `{"private": true|false}`.
async fn set_private(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let flag = match body.map(|Json(b)| b) {
        Some(Value::Object(o)) if o.len() == 1 => o.get("private").and_then(Value::as_bool),
        _ => None,
    };
    let Some(flag) = flag else {
        return bad_request("the body is {\"private\": true|false}");
    };
    let mut s = acct.lock().unwrap();
    if let Err(r) = live_thread(&s, &id, true) {
        return r;
    }
    if flag && !is_private(&s, &id) {
        s.doc_put(PRIVATE, &id, json!({ "private": true }));
    } else if !flag && is_private(&s, &id) {
        s.doc_delete(PRIVATE, &id);
    }
    match sync::thread_view(&s, &id) {
        Some(t) => Json(t).into_response(),
        None => not_found(),
    }
}

/// `PUT /v1/threads/{threadId}/archived` — `{"archived": true|false}`; a repeat changes nothing.
async fn set_archived(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let flag = match body.map(|Json(b)| b) {
        Some(Value::Object(o)) if o.len() == 1 => o.get("archived").and_then(Value::as_bool),
        _ => None,
    };
    let Some(flag) = flag else {
        return bad_request("the body is {\"archived\": true|false}");
    };
    let mut s = acct.lock().unwrap();
    if let Err(r) = live_thread(&s, &id, true) {
        return r;
    }
    if flag && !is_archived(&s, &id) {
        s.doc_put(ARCHIVED, &id, json!({ "archived": true }));
    } else if !flag && is_archived(&s, &id) {
        s.doc_delete(ARCHIVED, &id);
    }
    match sync::thread_view(&s, &id) {
        Some(t) => Json(t).into_response(),
        None => not_found(),
    }
}

/// `PUT` and `DELETE /v1/threads/{threadId}/follow` — nobody follows their own thread, and on
/// nectere every thread is the caller's own.
async fn follow(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    if let Err(r) = live_thread(&s, &id, false) {
        return r;
    }
    api_error(StatusCode::CONFLICT, "own_thread", "the thread is your own: nobody follows their own")
}

fn rating_key(id: &str, seq: i64) -> String {
    format!("{id}/{seq:016}")
}

/// A stored rating as the wire `ThreadAnswerRating`.
fn rating_json(r: &Value) -> Value {
    json!({
        "answerSeq": r["answerSeq"], "rating": r["rating"], "reason": r["reason"],
        "detail": r["detail"], "version": r["version"],
    })
}

/// A page of a thread's ratings, highest answer first, below `before`.
fn ratings_page(s: &Store, id: &str, before: Option<i64>, audience: Option<&str>) -> Value {
    let prefix = format!("{id}/");
    let mut all: Vec<Value> = s
        .doc_list(RATINGS)
        .into_iter()
        .filter(|r| r["key"].as_str().is_some_and(|k| k.starts_with(&prefix)))
        .filter(|r| audience.is_none_or(|a| r["audience"] == a))
        .filter(|r| before.is_none_or(|b| r["answerSeq"].as_i64().is_some_and(|n| n < b)))
        .collect();
    all.sort_by_key(|r| std::cmp::Reverse(r["answerSeq"].as_i64()));
    let more = all.len() > RATINGS_PAGE;
    all.truncate(RATINGS_PAGE);
    let next = if more { all.last().map(|r| r["answerSeq"].clone()) } else { None };
    json!({
        "audience": AUDIENCE,
        "ratings": all.iter().map(rating_json).collect::<Vec<_>>(),
        "nextBefore": next.unwrap_or(Value::Null),
    })
}

/// The `before` cursor: an integer from 0 to 2^53 - 1.
fn before_cursor(q: &HashMap<String, String>) -> Result<Option<i64>, Response> {
    match q.get("before") {
        None => Ok(None),
        Some(b) => match b.parse::<i64>() {
            Ok(n) if (0..=MAX_SEQ).contains(&n) => Ok(Some(n)),
            _ => Err(api_error(StatusCode::BAD_REQUEST, "invalid_cursor", "before is an answer sequence number")),
        },
    }
}

/// `GET /v1/threads/{threadId}/answer-ratings` — your ratings on your thread, newest answer first.
async fn list_ratings(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let before = match before_cursor(&q) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let s = acct.lock().unwrap();
    if let Err(r) = live_thread(&s, &id, true) {
        return r;
    }
    Json(ratings_page(&s, &id, before, None)).into_response()
}

/// `GET /v1/threads/{threadId}/org-answer-ratings` — the ratings shared with the organization, for
/// its owner (the one person). nectere keeps no audit log to record the read in.
async fn list_org_ratings(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let before = match before_cursor(&q) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let s = acct.lock().unwrap();
    if let Err(r) = live_thread(&s, &id, false) {
        return r;
    }
    Json(ratings_page(&s, &id, before, Some(AUDIENCE))).into_response()
}

/// `PUT /v1/threads/{threadId}/answer-ratings/{answerSeq}` — save or clear (`none`) a rating of a
/// completed answer, against the version the person read.
async fn set_rating(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, seq)): Path<(String, String)>,
    body: Option<Json<Value>>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let seq = match seq.parse::<i64>() {
        Ok(n) if seq.len() <= 16 && seq.bytes().all(|b| b.is_ascii_digit()) && n <= MAX_SEQ => n,
        _ => return bad_request("answerSeq is a decimal event number"),
    };
    let Some(Json(Value::Object(body))) = body else {
        return bad_request("the body is a rating");
    };
    if let Some(k) = body.keys().find(|k| !["audience", "rating", "reason", "detail", "expectedVersion"].contains(&k.as_str())) {
        return bad_request(&format!("unknown field {k}"));
    }
    let (Some(audience), Some(rating)) = (body.get("audience").and_then(Value::as_str), body.get("rating").and_then(Value::as_str)) else {
        return bad_request("audience and rating are required");
    };
    if !["personal", "organization"].contains(&audience) || !["good", "bad", "none"].contains(&rating) {
        return bad_request("audience is personal or organization; rating is good, bad or none");
    }
    let reason = body.get("reason").cloned().unwrap_or(Value::Null);
    if !(reason.is_null() || reason.as_str().is_some_and(|r| ["wrong", "instructions", "slow", "other"].contains(&r))) {
        return bad_request("reason is wrong, instructions, slow, other or null");
    }
    let detail = body.get("detail").cloned().unwrap_or(Value::Null);
    if !(detail.is_null() || detail.as_str().is_some_and(|d| d.chars().count() <= 1000)) {
        return bad_request("detail is at most 1000 characters, or null");
    }
    if rating == "none" && !(reason.is_null() && detail.is_null()) {
        return bad_request("clearing a rating takes no reason or detail");
    }
    let Some(expected) = body.get("expectedVersion").and_then(Value::as_i64).filter(|v| (0..=MAX_SEQ).contains(v)) else {
        return bad_request("expectedVersion is the version read, 0 for none");
    };
    let mut s = acct.lock().unwrap();
    if let Err(r) = live_thread(&s, &id, true) {
        return r;
    }
    // Only an event that completed a turn is an answer (its plaintext status says so).
    if sync::event(&s, &id, seq).is_none_or(|e| e["status"] != "completed") {
        return api_error(StatusCode::NOT_FOUND, "not_found", "no completed answer at that event");
    }
    if audience != AUDIENCE {
        return api_error(StatusCode::CONFLICT, "conflict", "the audience changed: read the ratings again");
    }
    let key = rating_key(&id, seq);
    let stored = s.doc_get(RATINGS, &key).cloned();
    let version = stored.as_ref().and_then(|r| r["version"].as_i64()).unwrap_or(0);
    if let Some(r) = &stored {
        // A repeat of the accepted rating returns it.
        let same = r["rating"] == rating && r["reason"] == reason && r["detail"] == detail;
        if same && expected == version - 1 {
            return Json(rating_json(r)).into_response();
        }
    }
    if expected != version {
        return api_error(StatusCode::CONFLICT, "conflict", "the rating changed: read the ratings again");
    }
    let saved = json!({
        "key": key, "threadId": id, "answerSeq": seq, "rating": rating, "reason": reason, "detail": detail,
        "version": version + 1, "audience": audience,
        "updatedAt": humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string(),
    });
    s.doc_put(RATINGS, &key, saved.clone());
    Json(rating_json(&saved)).into_response()
}

/// Live presence relays, by thread. Presence is never stored.
fn relays() -> &'static Mutex<HashMap<String, broadcast::Sender<Value>>> {
    static RELAYS: OnceLock<Mutex<HashMap<String, broadcast::Sender<Value>>>> = OnceLock::new();
    RELAYS.get_or_init(Default::default)
}

/// Live thread streams on this server (one person, so also the person's count).
static STREAMS: AtomicUsize = AtomicUsize::new(0);

/// Counts a live stream while it lives, and drops the thread's relay when its last watcher goes.
struct Watching {
    id: String,
}

impl Drop for Watching {
    fn drop(&mut self) {
        STREAMS.fetch_sub(1, Ordering::SeqCst);
        let mut relays = relays().lock().unwrap();
        if relays.get(&self.id).is_some_and(|tx| tx.receiver_count() == 0) {
            relays.remove(&self.id);
        }
    }
}

struct Watch {
    /// the store of the account that opened the stream
    acct: std::sync::Arc<std::sync::Mutex<crate::Store>>,
    id: String,
    token: String,
    sent: i64,
    // Declared before `_watching`, so it is dropped first and the relay sees no receiver left.
    rx: broadcast::Receiver<Value>,
    _watching: Watching,
    done: bool,
}

enum Seen {
    Gone,
    Deleted,
    Last(Option<i64>),
}

/// The next event of a stream, or `None` to end it.
async fn next_event(mut w: Watch) -> Option<(Result<Event, std::convert::Infallible>, Watch)> {
    if w.done {
        return None;
    }
    loop {
        let seen = {
            let s = w.acct.lock().unwrap();
            if !s.has_token(&w.token) {
                Seen::Gone
            } else if is_deleted(&s, &w.id) {
                Seen::Deleted
            } else {
                sync::last_seq(&s, &w.id).map_or(Seen::Gone, Seen::Last)
            }
        };
        match seen {
            Seen::Gone => return None,
            Seen::Deleted => {
                w.done = true;
                let e = Event::default().event("deleted").data(json!({ "threadId": w.id }).to_string());
                return Some((Ok(e), w));
            }
            Seen::Last(Some(last)) if last > w.sent => {
                w.sent = last;
                let e = Event::default().event("thread").data(json!({ "threadId": w.id, "lastSeq": last }).to_string());
                return Some((Ok(e), w));
            }
            Seen::Last(_) => {}
        }
        tokio::select! {
            got = w.rx.recv() => match got {
                Ok(p) => return Some((Ok(Event::default().event("presence").data(p.to_string())), w)),
                // Fell behind, or the relay is gone: the client reconnects with `after`.
                Err(_) => return None,
            },
            _ = tokio::time::sleep(POLL) => {}
        }
    }
}

/// `GET /v1/threads/{threadId}/stream?after=N` — server-sent events: `thread` when the thread holds
/// events after `after` (at once on open, if it already does), `presence` from watchers, and
/// `deleted` last. A keep-alive comment goes out every 15 s; the token is checked again on every
/// look at the store, and the stream ends once it is revoked. `commands=true` is accepted, but
/// nectere sends no `commands`/`command` events here (remote control is `areas/control.rs`).
async fn stream(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let after = match q.get("after").map(|a| a.parse::<i64>()) {
        None => -1,
        Some(Ok(a)) if a >= -1 => a,
        Some(_) => return bad_request("after is an event number, -1 or more"),
    };
    if q.get("commands").is_some_and(|c| c != "true" && c != "false") {
        return bad_request("commands is true or false");
    }
    {
        let s = acct.lock().unwrap();
        if let Err(r) = live_thread(&s, &id, true) {
            return r;
        }
    }
    let rx = {
        let mut relays = relays().lock().unwrap();
        let tx = relays.entry(id.clone()).or_insert_with(|| broadcast::channel(64).0);
        if tx.receiver_count() >= WATCHERS_PER_THREAD {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "thread_watchers_full", "64 live streams on this thread: read the events after your last instead");
        }
        if STREAMS.fetch_add(1, Ordering::SeqCst) >= STREAMS_PER_PERSON {
            STREAMS.fetch_sub(1, Ordering::SeqCst);
            return api_error(StatusCode::TOO_MANY_REQUESTS, "thread_events_per_person", "more than 16 live thread streams of yours");
        }
        tx.subscribe()
    };
    let w = Watch {
        acct: acct.clone(),
        token: bearer(&headers).unwrap_or_default().to_string(),
        sent: after,
        rx,
        _watching: Watching { id: id.clone() },
        id,
        done: false,
    };
    let events = futures_util::stream::unfold(w, next_event);
    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("keep-alive"))
        .into_response()
}

/// `POST /v1/threads/{threadId}/presence` — `{client, seq, leave}`, relayed to the thread's streams
/// as a `presence` event naming the caller. Never stored.
async fn presence(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let bad = || bad_request("the body is {\"client\", \"seq\", \"leave\"}: client is 1 to 64 letters, digits, - or _, and seq 0 or more");
    let Some(Json(Value::Object(body))) = body else { return bad() };
    if body.keys().any(|k| !["client", "seq", "leave"].contains(&k.as_str())) {
        return bad();
    }
    let Some(client) = body.get("client").and_then(Value::as_str).filter(|c| {
        (1..=64).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) else {
        return bad();
    };
    let seq = match body.get("seq") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64().filter(|n| *n >= 0) {
            Some(n) => Some(n),
            None => return bad(),
        },
    };
    let leave = match body.get("leave") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return bad(),
    };
    let person = {
        let s = acct.lock().unwrap();
        if let Err(r) = live_thread(&s, &id, false) {
            return r;
        }
        s.person().to_string()
    };
    let event = json!({
        "threadId": id, "from": { "userId": person }, "client": client,
        "seq": if leave { Value::Null } else { json!(seq) }, "leave": leave,
    });
    if let Some(tx) = relays().lock().unwrap().get(&id) {
        let _ = tx.send(event);
    }
    StatusCode::NO_CONTENT.into_response()
}
