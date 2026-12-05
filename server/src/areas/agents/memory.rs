//! Agent memory: rows of sealed text an agent keeps across sessions, by collection and key. The
//! server never opens a value; it stores it, versions it and checks the writer's precondition
//! (`If-Match: <version>` replaces, `If-None-Match: *` creates). Versions come from one counter per
//! person, so they never repeat, also after a delete.

use super::{bad, docs, etag, if_match, json_object, now, only_fields};
use crate::{account, api_error, unauthenticated, App, Store};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::HashMap;

/// Rows, by `{collection}/{key}` (neither may hold a `/`, so a collection's rows sort together,
/// in key byte order).
const ROWS: &str = "agents.memory";
/// The person's version counter.
const COUNTER: (&str, &str) = ("agents.memory_counter", "me");
const MAX_VALUE: usize = 256 * 1024;
const MAX_ROWS: usize = 1000;
const MAX_TOTAL: usize = 8 * 1024 * 1024;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/agents/memory", delete(clear))
        .route("/v1/agents/memory/:collection", get(list))
        .route("/v1/agents/memory/:collection/:key", get(read).put(write).delete(remove))
}

fn check_collection(c: &str) -> Result<(), Response> {
    let b = c.as_bytes();
    let ok = (1..=64).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'_' || *x == b'-');
    if ok {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::BAD_REQUEST,
            "agent_memory_collection_invalid",
            "a collection is 1 to 64 characters: a lowercase letter, then lowercase letters, digits, _ or -",
        ))
    }
}

fn check_key(k: &str) -> Result<(), Response> {
    let ok = (1..=256).contains(&k.len())
        && k != "."
        && k != ".."
        && k.bytes().all(|x| x.is_ascii_alphanumeric() || matches!(x, b'.' | b'_' | b'~' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::BAD_REQUEST,
            "agent_memory_key_invalid",
            "a key is 1 to 256 characters of A-Z, a-z, 0-9, ., _, ~ and -, and not . or ..; encode any other key as base64url",
        ))
    }
}

fn row_id(collection: &str, key: &str) -> String {
    format!("{collection}/{key}")
}

fn not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "agent_memory_not_found", "no such agent memory row")
}

fn conflict() -> Response {
    api_error(
        StatusCode::CONFLICT,
        "agent_memory_version_conflict",
        "the row is not at the version this write read; read it again",
    )
}

/// The rows of a collection after `after`, in key byte order.
fn rows_after<'a>(s: &'a Store, collection: &str, after: Option<&str>) -> impl Iterator<Item = &'a Value> {
    use std::ops::Bound;
    let prefix = format!("{collection}/");
    let start = match after {
        Some(a) => Bound::Excluded(row_id(collection, a)),
        None => Bound::Included(prefix.clone()),
    };
    s.docs
        .get(ROWS)
        .into_iter()
        .flat_map(move |rows| rows.range((start.clone(), Bound::Unbounded)))
        .take_while(move |(id, _)| id.starts_with(&prefix))
        .map(|(_, row)| row)
}

/// `GET /v1/agents/memory/{collection}` — a page of keys and versions, no values.
async fn list(
    State(app): State<App>,
    headers: HeaderMap,
    Path(collection): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if let Err(r) = check_collection(&collection) {
        return r;
    }
    let limit = match q.get("limit").map(|l| l.parse::<usize>()) {
        None => 100,
        Some(Ok(l)) if (1..=1000).contains(&l) => l,
        Some(_) => {
            return api_error(StatusCode::BAD_REQUEST, "agent_memory_limit_invalid", "limit is 1 to 1000")
        }
    };
    let s = acct.lock().unwrap();
    let mut keys: Vec<Value> = rows_after(&s, &collection, q.get("after").map(String::as_str))
        .take(limit + 1)
        .map(|r| json!({ "key": r["key"], "version": r["version"], "updatedAt": r["updatedAt"] }))
        .collect();
    let next = if keys.len() > limit {
        keys.truncate(limit);
        keys.last().map(|k| k["key"].clone()).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Json(json!({ "collection": collection, "keys": keys, "next": next })).into_response()
}

/// `GET /v1/agents/memory/{collection}/{key}` — the sealed value and its version (also the `ETag`).
async fn read(State(app): State<App>, headers: HeaderMap, Path((collection, key)): Path<(String, String)>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if let Err(r) = check_collection(&collection).and_then(|_| check_key(&key)) {
        return r;
    }
    let s = acct.lock().unwrap();
    match s.doc_get(ROWS, &row_id(&collection, &key)) {
        Some(row) => {
            let mut resp = Json(row.clone()).into_response();
            resp.headers_mut().insert(header::ETAG, etag(row["version"].as_u64().unwrap_or(0)));
            resp
        }
        None => not_found(),
    }
}

/// `PUT /v1/agents/memory/{collection}/{key}` — write a row, if it is as the writer read it.
async fn write(
    State(app): State<App>,
    headers: HeaderMap,
    Path((collection, key)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if let Err(r) = check_collection(&collection).and_then(|_| check_key(&key)) {
        return r;
    }
    let create = match headers.get(header::IF_NONE_MATCH).map(|v| v.to_str().map(str::trim)) {
        None => false,
        Some(Ok("*")) => true,
        Some(_) => return bad("If-None-Match takes only *"),
    };
    let expected = if_match(&headers);
    if create && expected.is_some() {
        return bad("send If-Match or If-None-Match, not both");
    }
    let expected = match expected {
        Some(Some(v)) => Some(v),
        Some(None) => return bad("If-Match names the row's version, such as \"12\""),
        None if create => None,
        None => {
            return api_error(
                StatusCode::PRECONDITION_REQUIRED,
                "agent_memory_precondition_required",
                "send If-Match: <version> to replace a row, or If-None-Match: * to create one",
            )
        }
    };
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = only_fields(&body, &["value"]) {
        return r;
    }
    let Some(value) = body.get("value").and_then(Value::as_str) else {
        return bad("value is the agent's sealed text: a string");
    };
    if value.is_empty() {
        return bad("value is 1 byte to 256 KiB");
    }
    if value.len() > MAX_VALUE {
        return api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_memory_value_too_large", "a value is at most 256 KiB");
    }
    let id = row_id(&collection, &key);
    let mut s = acct.lock().unwrap();
    let current = s.doc_get(ROWS, &id);
    match (current, expected) {
        (Some(_), None) => return conflict(),
        (None, Some(_)) => return conflict(),
        (Some(row), Some(v)) if row["version"].as_u64() != Some(v) => return conflict(),
        _ => {}
    }
    // The person's totals, as they would be after this write.
    let (count, total) = docs(&s, ROWS).fold((0usize, 0usize), |(n, t), (rid, row)| {
        if *rid == id {
            (n, t)
        } else {
            (n + 1, t + row["value"].as_str().map_or(0, str::len))
        }
    });
    if count + 1 > MAX_ROWS || total + value.len() > MAX_TOTAL {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "agent_memory_full",
            "your agent memory holds at most 1000 rows and 8 MiB; delete some first",
        );
    }
    let version = s.doc_get(COUNTER.0, COUNTER.1).and_then(|c| c["last"].as_u64()).unwrap_or(0) + 1;
    s.doc_put(COUNTER.0, COUNTER.1, json!({ "last": version }));
    let stamp = now();
    let row = json!({ "collection": collection, "key": key, "value": value, "version": version, "updatedAt": stamp });
    s.doc_put(ROWS, &id, row);
    let written = json!({ "collection": collection, "key": key, "version": version, "created": create, "updatedAt": stamp });
    let mut resp = Json(written).into_response();
    resp.headers_mut().insert(header::ETAG, etag(version));
    resp
}

/// `DELETE /v1/agents/memory/{collection}/{key}` — with `If-Match`, only at that version.
async fn remove(State(app): State<App>, headers: HeaderMap, Path((collection, key)): Path<(String, String)>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if let Err(r) = check_collection(&collection).and_then(|_| check_key(&key)) {
        return r;
    }
    let expected = match if_match(&headers) {
        Some(None) => return bad("If-Match names the row's version, such as \"12\""),
        other => other.flatten(),
    };
    let id = row_id(&collection, &key);
    let mut s = acct.lock().unwrap();
    let version = match (s.doc_get(ROWS, &id).and_then(|r| r["version"].as_u64()), expected) {
        (None, None) => return not_found(),
        (None, Some(_)) => return conflict(),
        (Some(have), Some(want)) if have != want => return conflict(),
        (Some(have), _) => have,
    };
    s.doc_delete(ROWS, &id);
    Json(json!({ "collection": collection, "key": key, "version": version })).into_response()
}

/// `DELETE /v1/agents/memory` — every row of the person. The version counter stays.
async fn clear(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    let ids: Vec<String> = docs(&s, ROWS).map(|(id, _)| id.clone()).collect();
    for id in &ids {
        s.doc_delete(ROWS, id);
    }
    Json(json!({ "deleted": ids.len() })).into_response()
}
