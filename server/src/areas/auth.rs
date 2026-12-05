//! Sign-in tokens, logout, and approving a pending sign-in from a signed-in app.
//!
//! Contract area "Nexus Gateway › Auth". nectere has one built-in person (`local-user`, the owner of
//! organization `local`), so "your tokens" and "everyone's tokens" are the same list.
//!
//! - `GET/POST /v1/auth/tokens`, `DELETE /v1/auth/tokens/{id}`: personal API keys and sign-ins. The
//!   server keeps only each token's SHA-256 hash (`store::token_hash`); its listing metadata lives in
//!   the `auth.tokens` collection, keyed by a token id derived from that hash, never the token.
//! - `POST /v1/auth/logout`: revokes the calling token.
//! - `POST /v1/auth/scoped-keys/revoke`: records a module scoped key's revocation. nectere mints no
//!   scoped keys and accepts none, so such a key never works here; the contract asks the Gateway to
//!   accept any well-formed id all the same.
//! - `GET /v1/auth/device/{code}`, `POST /v1/auth/device/approve`: a signed-in app sees and approves
//!   or denies a waiting `nexus auth login`, without the owner-token page at `/device`.
//! - `POST /v1/auth/authorize`: not implemented (the Nexus iPhone app's sign-in through Nexus UI).
//! - `GET /v1/desktop/download-access`: not applicable (`conformance/scope.json`); left to the
//!   router's fallback.

use crate::{account, api_error, bearer, not_implemented, store, unauthenticated, App, Store};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Token listing metadata: token id -> `{ id, hash, kind, prefix, label?, createdAt }`.
const TOKENS: &str = "auth.tokens";
/// Revoked scoped keys: mint id (`smk_…`) -> `{ id, keyId?, reason?, revokedAt }`.
const SCOPED_REVOKED: &str = "auth.scoped_revoked";
/// A person holds at most this many live API keys (the contract's `api_key_limit`).
const API_KEY_LIMIT: usize = 100;
const LABEL_MAX: usize = 200;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/auth/tokens", get(list_tokens).post(create_token))
        .route("/v1/auth/tokens/:id", delete(revoke_token))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/scoped-keys/revoke", post(revoke_scoped_key))
        .route("/v1/auth/device/approve", post(approve_device_code))
        .route("/v1/auth/device/:code", get(lookup_device_code))
        .route("/v1/auth/authorize", post(authorize))
}

fn now() -> String {
    humantime::format_rfc3339_millis(std::time::SystemTime::now()).to_string()
}

/// A token's public id, derived from its hash (80 of its 256 bits), so tokens minted before this
/// metadata existed still have a stable id.
fn token_id(hash: &str) -> String {
    format!("key_{}", &hash[..hash.len().min(20)])
}

/// Records a newly minted token's listing metadata (`Store::add_token_as`). Keeps the hash and the
/// token's first 7 characters, never the token.
pub(crate) fn record_token(s: &mut Store, hash: &str, token: &str, kind: &str, label: Option<&str>) {
    let id = token_id(hash);
    let mut doc = json!({
        "id": id, "hash": hash, "kind": kind,
        "prefix": token.chars().take(7).collect::<String>(), "createdAt": now(),
    });
    if let Some(l) = label {
        doc["label"] = json!(l);
    }
    s.doc_put(TOKENS, &id, doc);
}

/// Drops a revoked token's listing metadata (`Store::remove_token_hash`).
pub(crate) fn forget_token(s: &mut Store, hash: &str) {
    let id = token_id(hash);
    if s.doc_get(TOKENS, &id).is_some() {
        s.doc_delete(TOKENS, &id);
    }
}

/// Every live token as the wire `Token`, newest first. `current` marks the caller's.
fn live_tokens(app: &App, s: &Store, caller_hash: &str) -> Vec<Value> {
    let mut out: Vec<Value> = s
        .token_hashes()
        .iter()
        .map(|hash| {
            let meta = s.doc_get(TOKENS, &token_id(hash)).cloned().unwrap_or_else(|| {
                // Minted before token metadata was kept: its kind and time are not known.
                json!({ "kind": "cli", "prefix": "", "createdAt": app.started })
            });
            let mut t = json!({
                "id": token_id(hash),
                "userId": s.person(),
                "kind": meta["kind"],
                "prefix": meta["prefix"],
                "createdAt": meta["createdAt"],
                "current": hash == caller_hash,
            });
            if let Some(l) = meta["label"].as_str() {
                t["label"] = json!(l);
            }
            t
        })
        .collect();
    let key = |t: &Value| (t["createdAt"].as_str().unwrap_or("").to_string(), t["id"].as_str().unwrap_or("").to_string());
    out.sort_by_key(|t| std::cmp::Reverse(key(t)));
    out
}

fn bad_request(code: &str, message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, code, message)
}

/// `GET /v1/auth/tokens` — the live tokens, newest first; `limit` and `cursor` page it.
async fn list_tokens(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if q.get("all").is_some_and(|a| a != "1") {
        return bad_request("invalid_request", "all must be 1");
    }
    let limit = match q.get("limit").map(|l| l.parse::<usize>()) {
        None => None,
        Some(Ok(l)) if (1..=500).contains(&l) => Some(l),
        Some(_) => return bad_request("invalid_request", "limit must be 1 to 500"),
    };
    let caller = store::token_hash(bearer(&headers).unwrap_or_default());
    let s = acct.lock().unwrap();
    // One person: your tokens and everyone's (`all=1`, owners) are the same.
    let all = live_tokens(&app, &s, &caller);
    if limit.is_none() && !q.contains_key("cursor") {
        return Json(json!({ "tokens": all })).into_response();
    }
    let start = match q.get("cursor") {
        None => 0,
        Some(c) => match all.iter().position(|t| t["id"] == c.as_str()) {
            Some(i) => i + 1,
            None => return bad_request("invalid_cursor", "the cursor's token is no longer listed"),
        },
    };
    let end = (start + limit.unwrap_or(100)).min(all.len());
    let mut body = json!({ "tokens": &all[start..end] });
    if end < all.len() {
        body["nextCursor"] = all[end - 1]["id"].clone();
    }
    Json(body).into_response()
}

/// `POST /v1/auth/tokens` — a new personal API key; the key itself is in this answer only.
async fn create_token(State(app): State<App>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let label = body.as_ref().and_then(|b| b["label"].as_str()).map(str::trim).unwrap_or_default();
    if label.is_empty() || label.chars().count() > LABEL_MAX {
        return bad_request("invalid_request", "label must be 1 to 200 characters");
    }
    let mut s = acct.lock().unwrap();
    let api_keys = s
        .token_hashes()
        .iter()
        .filter(|h| s.doc_get(TOKENS, &token_id(h)).is_some_and(|d| d["kind"] == "api"))
        .count();
    if api_keys >= API_KEY_LIMIT {
        return api_error(StatusCode::CONFLICT, "api_key_limit", "at most 100 live API keys: revoke one first");
    }
    let token = format!("nx_{}", uuid::Uuid::new_v4().simple());
    s.add_token_as(&token, "api", Some(label));
    let meta = s.doc_get(TOKENS, &token_id(&store::token_hash(&token))).cloned().unwrap_or_default();
    let created = json!({
        "id": meta["id"], "userId": s.person(), "kind": "api", "prefix": meta["prefix"],
        "label": label, "createdAt": meta["createdAt"], "current": false, "token": token,
    });
    (StatusCode::CREATED, Json(created)).into_response()
}

/// `DELETE /v1/auth/tokens/{id}` — revoke a token at once.
async fn revoke_token(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return bad_request("invalid_request", "a token id is letters, digits, _ and -");
    }
    let mut s = acct.lock().unwrap();
    let Some(hash) = s.token_hashes().into_iter().find(|h| token_id(h) == id) else {
        return api_error(StatusCode::NOT_FOUND, "not_found", &format!("no token {id}"));
    };
    s.remove_token_hash(&hash);
    Json(json!({ "revoked": true })).into_response()
}

/// `POST /v1/auth/logout` — revoke the calling token.
async fn logout(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Some(token) = bearer(&headers) else { return unauthenticated() };
    acct.lock().unwrap().remove_token(token);
    Json(json!({ "revoked": true })).into_response()
}

/// A scoped key's mint id from its key id (`scoped:<product>/<capability>/smk_…`) or the mint id.
fn scoped_mint_id(id: &str) -> Option<&str> {
    let part = |p: &str| !p.is_empty() && p.len() <= 64 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    let mint = match id.strip_prefix("scoped:") {
        Some(rest) => {
            let mut it = rest.split('/');
            let (Some(product), Some(capability), Some(mint), None) = (it.next(), it.next(), it.next(), it.next()) else {
                return None;
            };
            if !part(product) || !part(capability) {
                return None;
            }
            mint
        }
        None => id,
    };
    let tail = mint.strip_prefix("smk_")?;
    let ok = !tail.is_empty() && tail.len() <= 64 && tail.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    ok.then_some(mint)
}

/// `POST /v1/auth/scoped-keys/revoke` — record a module scoped key's revocation (owners). nectere
/// mints and accepts no scoped keys, so the key cannot work here either way; like Nexus's Gateway,
/// it takes any well-formed id and answers `already` for a repeat.
async fn revoke_scoped_key(State(app): State<App>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = body.map(|Json(b)| b).unwrap_or(Value::Null);
    let invalid = || bad_request("invalid_scoped_key", "id is a scoped key id (scoped:<product>/<capability>/smk_…) or a mint id (smk_…)");
    let Some(id) = body["id"].as_str() else { return invalid() };
    let Some(mint) = scoped_mint_id(id) else { return invalid() };
    let dry_run = match body.get("dryRun") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return bad_request("invalid_request", "dryRun is a boolean"),
    };
    let reason = match body.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) if r.chars().count() <= 1000 => Some(r.clone()),
        Some(_) => return bad_request("invalid_reason", "reason is a string of at most 1000 characters"),
    };
    let mut s = acct.lock().unwrap();
    let before = s.doc_get(SCOPED_REVOKED, mint).cloned();
    let mut out = Map::new();
    out.insert("id".into(), json!(mint));
    if id != mint {
        out.insert("keyId".into(), json!(id));
    }
    out.insert("already".into(), json!(before.is_some()));
    out.insert("dryRun".into(), json!(dry_run));
    let revoked_at = match (&before, dry_run) {
        (Some(prev), _) => prev["revokedAt"].clone(),
        (None, true) => Value::Null,
        (None, false) => {
            let at = now();
            let mut doc = json!({ "id": mint, "revokedAt": at });
            if id != mint {
                doc["keyId"] = json!(id);
            }
            if let Some(r) = reason {
                doc["reason"] = json!(r);
            }
            s.doc_put(SCOPED_REVOKED, mint, doc);
            json!(at)
        }
    };
    out.insert("revokedAt".into(), revoked_at);
    Json(Value::Object(out)).into_response()
}

/// A user code as a client sends it (`WDJB-MJHT`, any case), in nectere's code alphabet; `None` for
/// anything else.
fn user_code(text: &str) -> Option<String> {
    let given: String = text.trim().chars().filter(|c| *c != '-').collect();
    let code = crate::clean_code(&given);
    (code.len() == 8 && given.len() == 8).then_some(code)
}

fn unknown_code() -> Response {
    api_error(StatusCode::NOT_FOUND, "not_found", "unknown, expired or already used code")
}

/// `GET /v1/auth/device/{code}` — a `nexus auth login` code still waiting for approval.
async fn lookup_device_code(State(app): State<App>, headers: HeaderMap, Path(code): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let Some(code) = user_code(&code) else { return unknown_code() };
    let s = acct.lock().unwrap();
    let Some(created) = s.pending_login(&code) else { return unknown_code() };
    let at = |t: std::time::SystemTime| humantime::format_rfc3339_seconds(t).to_string();
    Json(json!({ "userCode": code, "createdAt": at(created), "expiresAt": at(created + crate::LOGIN_TTL) })).into_response()
}

/// `POST /v1/auth/device/approve` — approve (the default) or deny a waiting `nexus auth login` for
/// the signed-in person. A code is decided once.
async fn approve_device_code(State(app): State<App>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = body.map(|Json(b)| b).unwrap_or(Value::Null);
    let Some(code) = body["userCode"].as_str() else {
        return bad_request("invalid_request", "userCode is required");
    };
    let approve = match body.get("approve") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return bad_request("invalid_request", "approve is a boolean"),
    };
    let Some(code) = user_code(code) else { return unknown_code() };
    if !acct.lock().unwrap().decide_login(&code, approve) {
        return unknown_code();
    }
    Json(json!({ "approved": approve })).into_response()
}

/// `POST /v1/auth/authorize` — the Nexus iPhone app's sign-in, whose codes go only to the app's
/// fixed redirect URIs through Nexus UI's server. nectere has neither; its apps sign in with the
/// device flow.
async fn authorize() -> Response {
    not_implemented("/v1/auth/authorize")
}
