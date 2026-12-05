//! The Nexus assistant's conversations: a store of the messages its clients write, as they write
//! them (readable, not sealed). nectere runs no assistant model: it never writes a message itself.

use super::{bad, docs, json_body, json_object, now, only_fields};
use crate::{account, api_error, unauthenticated, App, Store};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Conversations by id.
const CONVERSATIONS: &str = "agents.conversations";
/// Messages by `{conversation}/{seq, 10 digits}`, so a conversation's sort together in order.
const MESSAGES: &str = "agents.conversation_messages";
const MAX_LIVE: usize = 1000;
const MAX_MESSAGES: u64 = 5000;
const MAX_CONTENT: usize = 256 * 1024;
/// An append carries up to 100 messages of up to 256 KiB each.
const MAX_APPEND_BODY: usize = 100 * (MAX_CONTENT + 1024) + 4096;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/agents/conversations", get(list).post(create))
        .route("/v1/agents/conversations/:id", get(read).patch(rename))
        .route(
            "/v1/agents/conversations/:id/messages",
            post(append).layer(DefaultBodyLimit::max(MAX_APPEND_BODY)),
        )
        .route("/v1/agents/conversations/:id/archive", post(archive))
}

fn message_id(conversation: &str, seq: u64) -> String {
    format!("{conversation}/{seq:010}")
}

fn not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "assistant_conversation_not_found", "no such conversation")
}

/// The wire `AssistantConversation` of a stored one.
fn public(c: &Value) -> Value {
    json!({
        "id": c["id"], "title": c["title"], "externalKey": c["externalKey"],
        "messageCount": c["messageCount"], "createdAt": c["createdAt"],
        "updatedAt": c["updatedAt"], "archivedAt": c["archivedAt"],
    })
}

fn find(s: &Store, id: &str) -> Option<Value> {
    s.doc_get(CONVERSATIONS, id).filter(|c| c["person"] == s.person()).cloned()
}

fn live(c: &Value) -> bool {
    c["archivedAt"].is_null()
}

/// `GET /v1/agents/conversations` — newest change first, without messages.
async fn list(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let limit = match q.get("limit").map(|l| l.parse::<usize>()) {
        None => 30,
        Some(Ok(l)) if (1..=100).contains(&l) => l,
        Some(_) => return bad("limit is 1 to 100"),
    };
    let archived = match q.get("archived").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return bad("archived is true or false"),
    };
    let external = q.get("externalKey");
    if external.is_some_and(|k| k.is_empty() || k.len() > 256) {
        return bad("externalKey is 1 to 256 characters");
    }
    // A page ends at (updatedAt, id); the next starts after it.
    let after = match q.get("after") {
        None => None,
        Some(a) => match a.split_once('|') {
            Some((at, id)) => Some((at.to_string(), id.to_string())),
            None => return api_error(StatusCode::BAD_REQUEST, "invalid_cursor", "after is the next of the page before"),
        },
    };
    let s = acct.lock().unwrap();
    let mut all: Vec<&Value> = docs(&s, CONVERSATIONS)
        .map(|(_, c)| c)
        .filter(|c| c["person"] == s.person())
        .filter(|c| match external {
            Some(k) => live(c) && c["externalKey"] == k.as_str(),
            None => archived || live(c),
        })
        .collect();
    let key = |c: &Value| (c["updatedAt"].as_str().unwrap_or("").to_string(), c["id"].as_str().unwrap_or("").to_string());
    all.sort_by_key(|c| std::cmp::Reverse(key(c)));
    let mut page: Vec<&Value> = all
        .into_iter()
        .filter(|c| after.as_ref().is_none_or(|a| key(c) < *a))
        .take(limit + 1)
        .collect();
    let next = if page.len() > limit {
        page.truncate(limit);
        page.last().map(|c| {
            let (at, id) = key(c);
            json!(format!("{at}|{id}"))
        })
    } else {
        None
    };
    let conversations: Vec<Value> = page.into_iter().map(public).collect();
    Json(json!({ "conversations": conversations, "next": next.unwrap_or(Value::Null) })).into_response()
}

/// `POST /v1/agents/conversations` — start one, or answer the live one under the same `externalKey`.
async fn create(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    // An empty body is an empty request.
    let body = if body.is_empty() { Map::new() } else {
        match json_object(&body) {
            Ok(b) => b,
            Err(r) => return r,
        }
    };
    if let Err(r) = only_fields(&body, &["title", "externalKey"]) {
        return r;
    }
    let title = match body.get("title") {
        None => "",
        Some(Value::String(t)) if t.chars().count() <= 200 => t.as_str(),
        Some(_) => return bad("title is a string of at most 200 characters"),
    };
    let external = match body.get("externalKey") {
        None => None,
        Some(Value::String(k)) if !k.is_empty() && k.chars().count() <= 256 => Some(k.clone()),
        Some(_) => return bad("externalKey is 1 to 256 characters"),
    };
    let mut s = acct.lock().unwrap();
    let mine: Vec<&Value> = docs(&s, CONVERSATIONS).map(|(_, c)| c).filter(|c| c["person"] == s.person() && live(c)).collect();
    if let Some(k) = &external {
        if let Some(c) = mine.iter().find(|c| c["externalKey"] == k.as_str()) {
            let mut out = public(c);
            out["created"] = json!(false);
            return Json(out).into_response();
        }
    }
    if mine.len() >= MAX_LIVE {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "assistant_conversations_full",
            "you hold 1000 live conversations; archive some first",
        );
    }
    let stamp = now();
    let id = format!("conv_{}", uuid::Uuid::new_v4().simple());
    let c = json!({
        "id": id, "person": s.person(), "title": title, "externalKey": external, "messageCount": 0,
        "createdAt": stamp, "updatedAt": stamp, "archivedAt": null,
    });
    s.doc_put(CONVERSATIONS, &id, c.clone());
    let mut out = public(&c);
    out["created"] = json!(true);
    (StatusCode::CREATED, Json(out)).into_response()
}

/// `GET /v1/agents/conversations/{id}` — the conversation and a page of its messages.
async fn read(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let after = match q.get("after").map(|a| a.parse::<u64>()) {
        None => None,
        Some(Ok(a)) => Some(a),
        Some(Err(_)) => return bad("after is the number of the last message you read"),
    };
    let limit = match q.get("limit").map(|l| l.parse::<usize>()) {
        None => 100,
        Some(Ok(l)) if (1..=500).contains(&l) => l,
        Some(_) => return bad("limit is 1 to 500"),
    };
    let s = acct.lock().unwrap();
    let Some(c) = find(&s, &id) else { return not_found() };
    let count = c["messageCount"].as_u64().unwrap_or(0);
    let first = after.map_or(0, |a| a.saturating_add(1));
    let messages: Vec<Value> = (first..count.min(first.saturating_add(limit as u64)))
        .filter_map(|seq| s.doc_get(MESSAGES, &message_id(&id, seq)).cloned())
        .collect();
    let last = messages.last().and_then(|m| m["seq"].as_u64());
    let next_after = last.filter(|l| l + 1 < count);
    let mut out = public(&c);
    out["messages"] = json!(messages);
    out["nextAfter"] = json!(next_after);
    Json(out).into_response()
}

/// `PATCH /v1/agents/conversations/{id}` — rename.
async fn rename(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = only_fields(&body, &["title"]) {
        return r;
    }
    let Some(title) = body.get("title").and_then(Value::as_str).filter(|t| t.chars().count() <= 200) else {
        return bad("title is a string of at most 200 characters");
    };
    let mut s = acct.lock().unwrap();
    let Some(mut c) = find(&s, &id) else { return not_found() };
    c["title"] = json!(title);
    c["updatedAt"] = json!(now());
    s.doc_put(CONVERSATIONS, &id, c.clone());
    Json(public(&c)).into_response()
}

/// `POST /v1/agents/conversations/{id}/archive` — out of the default list, no new messages.
async fn archive(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    let Some(mut c) = find(&s, &id) else { return not_found() };
    if live(&c) {
        let stamp = now();
        c["archivedAt"] = json!(stamp);
        c["updatedAt"] = json!(stamp);
        s.doc_put(CONVERSATIONS, &id, c.clone());
    }
    Json(public(&c)).into_response()
}

fn seq_error(status: StatusCode, code: &str, message: &str, next_seq: u64) -> Response {
    let body = json!({ "error": {
        "type": "invalid_request_error", "message": message, "code": code, "nexus": { "nextSeq": next_seq },
    }});
    (status, Json(body)).into_response()
}

/// `POST /v1/agents/conversations/{id}/messages` — append, idempotent by `seq`.
async fn append(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = match json_body(&body) {
        Ok(Value::Object(b)) => b,
        Ok(_) => return bad("the body must be a JSON object"),
        Err(r) => return r,
    };
    if let Err(r) = only_fields(&body, &["messages"]) {
        return r;
    }
    let Some(messages) = body.get("messages").and_then(Value::as_array).filter(|m| (1..=100).contains(&m.len())) else {
        return bad("messages holds 1 to 100 messages");
    };
    // Check every message before writing any.
    let mut batch: Vec<(u64, &str, &Value)> = vec![];
    for (i, m) in messages.iter().enumerate() {
        let Some(m) = m.as_object() else { return bad("each message is an object") };
        if let Err(r) = only_fields(m, &["seq", "role", "content"]) {
            return r;
        }
        let Some(seq) = m.get("seq").and_then(Value::as_u64) else {
            return bad("each message needs a seq: a non-negative integer");
        };
        if let Some((first, ..)) = batch.first() {
            if seq != first + i as u64 {
                return bad("the messages' seq numbers follow one another");
            }
        }
        let role = match m.get("role").and_then(Value::as_str) {
            Some(r @ ("user" | "assistant" | "tool")) => r,
            _ => return bad("role is user, assistant or tool"),
        };
        let content = match m.get("content") {
            None | Some(Value::Null) => return bad("content is any JSON but null"),
            Some(c) => c,
        };
        if content.to_string().len() > MAX_CONTENT {
            return api_error(StatusCode::PAYLOAD_TOO_LARGE, "assistant_message_too_large", "a message is at most 256 KiB");
        }
        batch.push((seq, role, content));
    }
    let mut s = acct.lock().unwrap();
    let Some(mut c) = find(&s, &id) else { return not_found() };
    let held = c["messageCount"].as_u64().unwrap_or(0);
    let mut next = held;
    let mut new = vec![];
    for (seq, role, content) in &batch {
        if *seq < held {
            let same = s
                .doc_get(MESSAGES, &message_id(&id, *seq))
                .is_some_and(|m| m["role"] == *role && m["content"] == **content);
            if !same {
                return seq_error(
                    StatusCode::CONFLICT,
                    "assistant_seq_conflict",
                    &format!("message {seq} is already held with other content"),
                    held,
                );
            }
        } else if *seq == next {
            new.push((*seq, *role, *content));
            next += 1;
        } else {
            return seq_error(
                StatusCode::CONFLICT,
                "assistant_seq_gap",
                &format!("the next message is {next}, not {seq}"),
                next,
            );
        }
    }
    if !new.is_empty() {
        if !live(&c) {
            return api_error(StatusCode::CONFLICT, "assistant_conversation_archived", "an archived conversation takes no new message");
        }
        if next > MAX_MESSAGES {
            return api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "assistant_conversation_full",
                "a conversation holds at most 5000 messages",
            );
        }
        let stamp = now();
        for (seq, role, content) in &new {
            let m = json!({ "seq": seq, "role": role, "content": content, "createdAt": stamp });
            s.doc_put(MESSAGES, &message_id(&id, *seq), m);
        }
        c["messageCount"] = json!(next);
        c["updatedAt"] = json!(stamp);
        s.doc_put(CONVERSATIONS, &id, c);
    }
    Json(json!({ "written": new.len(), "nextSeq": next })).into_response()
}
