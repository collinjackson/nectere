//! Agent profiles: how the person's agent presents itself (name, avatar, tone, instructions, ...).
//! With no teams there are no company agents, so the one profile there can be is the person's own.
//! nectere has no connectors, so a profile's `tools` can only be null (every tool the agent's link
//! holds) or empty.

use super::{bad, docs, json_object, now, unknown_team};
use crate::{account, api_error, unauthenticated, App};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::{json, Map, Value};

const PROFILES: &str = "agents.profiles";
const FIELDS: [&str; 9] = ["name", "avatar", "tone", "greeting", "language", "labels", "instructions", "tools", "proactivity"];
const PERSONALITY: [&str; 5] = ["length", "formality", "humour", "emoji", "shortTexts"];

pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/agents/profiles", get(list).post(create))
        .route("/v1/agents/profiles/:id", get(read).put(replace).delete(remove))
}

fn not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "agent_profile_not_found", "no such agent profile")
}

fn invalid(code: &str, message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, code, message)
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// An emoji (no ASCII letters, digits or spaces, a few characters), a `:shortcode:`, or an https
/// image URL with no credentials.
fn avatar_ok(a: &str) -> bool {
    if a.is_empty() || a.len() > 512 || has_control(a) || a.contains(char::is_whitespace) {
        return false;
    }
    if let Some(rest) = a.strip_prefix("https://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        return !host.is_empty() && !host.contains('@') && !a.contains(['<', '>', '"', '\'', '\\']);
    }
    if let Some(code) = a.strip_prefix(':').and_then(|c| c.strip_suffix(':')) {
        return !code.is_empty() && code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'));
    }
    a.chars().count() <= 16 && a.chars().all(|c| !c.is_ascii())
}

fn language_ok(l: &str) -> bool {
    let mut parts = l.split('-');
    let first = parts.next().unwrap_or("");
    l.len() <= 35
        && (2..=3).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn label_ok(l: &str) -> bool {
    let b = l.as_bytes();
    (1..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'-')
}

fn tool_ok(t: &str) -> bool {
    let seg = |s: &str| {
        let b = s.as_bytes();
        (1..=64).contains(&b.len())
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'_' || *x == b'-')
    };
    match t.split_once('.') {
        Some((c, op)) => seg(c) && seg(op),
        None => seg(t),
    }
}

/// Checks the given fields and writes each into `p`. Absent fields are left alone.
fn apply(p: &mut Map<String, Value>, body: &Map<String, Value>) -> Result<(), Response> {
    for (k, v) in body {
        let out = match k.as_str() {
            "name" => {
                let Some(name) = v.as_str().map(str::trim) else {
                    return Err(invalid("agent_profile_name_invalid", "name is a string"));
                };
                if name.is_empty() || name.chars().count() > 40 || has_control(name) || name.contains(['<', '>', '@']) {
                    return Err(invalid(
                        "agent_profile_name_invalid",
                        "name is 1 to 40 characters of plain text without <, > or @",
                    ));
                }
                // A personal agent may keep its own name, Nexus; nothing may pass for an admin.
                let lower = name.to_lowercase();
                if matches!(lower.as_str(), "admin" | "administrator" | "owner" | "system" | "you@localhost" | "local-user") {
                    return Err(invalid("agent_profile_name_reserved", "that name passes for an admin"));
                }
                json!(name)
            }
            "avatar" => match v {
                Value::Null => Value::Null,
                Value::String(a) if avatar_ok(a) => v.clone(),
                _ => {
                    return Err(invalid(
                        "agent_profile_avatar_invalid",
                        "avatar is an emoji, a :shortcode: or an https image URL with no credentials",
                    ))
                }
            },
            "tone" => match v {
                Value::Null => Value::Null,
                Value::String(t) if matches!(t.as_str(), "calm" | "warm" | "direct" | "lively" | "custom") => v.clone(),
                _ => return Err(bad("tone is calm, warm, direct, lively, custom or null")),
            },
            "greeting" => match v {
                Value::Null => Value::Null,
                Value::String(g) => {
                    let g: String = g.chars().filter(|c| !c.is_control()).collect();
                    if g.chars().count() > 200 {
                        return Err(invalid("agent_profile_greeting_invalid", "greeting is at most 200 characters"));
                    }
                    json!(g)
                }
                _ => return Err(invalid("agent_profile_greeting_invalid", "greeting is a string or null")),
            },
            "language" => match v {
                Value::Null => Value::Null,
                Value::String(l) if language_ok(l) => v.clone(),
                _ => return Err(invalid("agent_profile_language_invalid", "language is a BCP-47 tag, such as es or pt-BR")),
            },
            "labels" => {
                let Some(list) = v.as_array() else {
                    return Err(invalid("agent_profile_label_invalid", "labels is an array"));
                };
                let mut labels: Vec<&str> = vec![];
                for l in list {
                    match l.as_str() {
                        Some(l) if label_ok(l) => {
                            if !labels.contains(&l) {
                                labels.push(l);
                            }
                        }
                        _ => {
                            return Err(invalid(
                                "agent_profile_label_invalid",
                                "a label is 1 to 32 lowercase letters, digits or -, starting with a letter or digit",
                            ))
                        }
                    }
                }
                if labels.len() > 8 {
                    return Err(invalid("agent_profile_label_invalid", "at most 8 labels"));
                }
                json!(labels)
            }
            "instructions" => match v.as_str() {
                Some(i) if i.chars().count() <= 4000 => v.clone(),
                _ => return Err(invalid("agent_profile_instructions_invalid", "instructions are at most 4000 characters")),
            },
            "tools" => match v {
                Value::Null => Value::Null,
                Value::Array(list) => {
                    if list.len() > 64 || !list.iter().all(|t| t.as_str().is_some_and(tool_ok)) {
                        return Err(invalid(
                            "agent_profile_tool_invalid",
                            "tools is at most 64 connector or connector.operation ids",
                        ));
                    }
                    if let Some(t) = list.first().and_then(Value::as_str) {
                        return Err(invalid(
                            "agent_profile_tool_unknown",
                            &format!("no connector {t}: this nectere server has no connectors"),
                        ));
                    }
                    json!([])
                }
                _ => return Err(invalid("agent_profile_tool_invalid", "tools is an array or null")),
            },
            "proactivity" => match v.as_str() {
                Some("always" | "ask_first" | "never") => v.clone(),
                _ => return Err(bad("proactivity is always, ask_first or never")),
            },
            "length" | "formality" | "humour" => match v {
                Value::Null => Value::Null,
                _ if v.as_u64().is_some_and(|n| n <= 100) => v.clone(),
                _ => {
                    return Err(invalid(
                        "agent_profile_personality_invalid",
                        &format!("{k} is 0 to 100, or null"),
                    ))
                }
            },
            "emoji" | "shortTexts" => match v {
                Value::Null | Value::Bool(_) => v.clone(),
                _ => return Err(invalid("agent_profile_personality_invalid", &format!("{k} is true, false or null"))),
            },
            "team" => continue,
            other => return Err(bad(&format!("unknown field {other}"))),
        };
        p.insert(k.clone(), out);
    }
    Ok(())
}

fn find(acct: &std::sync::Arc<std::sync::Mutex<crate::Store>>, id: &str) -> Option<Value> {
    let s = acct.lock().unwrap();
    s.doc_get(PROFILES, id).filter(|p| p["ownerId"] == s.person()).cloned()
}

/// `GET /v1/agents/profiles` — by name.
async fn list(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let mut data: Vec<Value> = docs(&s, PROFILES).map(|(_, p)| p.clone()).filter(|p| p["ownerId"] == s.person()).collect();
    data.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Json(json!({ "data": data })).into_response()
}

/// `POST /v1/agents/profiles` — the person's own agent (one per owner). A `team` is unknown: there
/// are no teams.
async fn create(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    match body.get("team") {
        None => {}
        Some(Value::String(t)) => return unknown_team(t),
        Some(_) => return bad("team is a team's slug or id"),
    }
    if !body.contains_key("name") {
        return invalid("agent_profile_name_invalid", "name is required");
    }
    let mut p = Map::new();
    for (k, v) in [
        ("avatar", Value::Null),
        ("tone", Value::Null),
        ("greeting", Value::Null),
        ("language", Value::Null),
        ("labels", json!([])),
        ("instructions", json!("")),
        ("tools", Value::Null),
        ("proactivity", json!("ask_first")),
    ]
    .into_iter()
    .chain(PERSONALITY.iter().map(|k| (*k, Value::Null)))
    {
        p.insert(k.into(), v);
    }
    if let Err(r) = apply(&mut p, &body) {
        return r;
    }
    let mut s = acct.lock().unwrap();
    if docs(&s, PROFILES).any(|(_, x)| x["owner"] == "person" && x["ownerId"] == s.person()) {
        return api_error(StatusCode::CONFLICT, "agent_profile_exists", "you have a personal agent already; change it with PUT");
    }
    let id = format!("agp_{}", uuid::Uuid::new_v4().simple());
    let stamp = now();
    for (k, v) in [
        ("id", json!(id)),
        ("owner", json!("person")),
        ("ownerId", json!(s.person())),
        ("createdBy", json!(s.person())),
        ("createdAt", json!(stamp)),
        ("updatedAt", json!(stamp)),
    ] {
        p.insert(k.into(), v);
    }
    let p = Value::Object(p);
    s.doc_put(PROFILES, &id, p.clone());
    (StatusCode::CREATED, Json(p)).into_response()
}

/// `GET /v1/agents/profiles/{id}`.
async fn read(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    match find(&acct, &id) {
        Some(p) => Json(p).into_response(),
        None => not_found(),
    }
}

/// `PUT /v1/agents/profiles/{id}` — replaces every field but the owner; a personality field left
/// out keeps its value.
async fn replace(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.contains_key("team") {
        return bad("a profile's owner never changes: team is not a field of a replace");
    }
    if let Some(missing) = FIELDS.iter().find(|f| !body.contains_key(**f)) {
        return bad(&format!("{missing} is required (it may be null where the field allows)"));
    }
    let Some(Value::Object(mut p)) = find(&acct, &id) else { return not_found() };
    if let Err(r) = apply(&mut p, &body) {
        return r;
    }
    p.insert("updatedAt".into(), json!(now()));
    let p = Value::Object(p);
    let mut s = acct.lock().unwrap();
    // Gone while we checked: do not bring it back.
    if s.doc_get(PROFILES, &id).is_none() {
        return not_found();
    }
    s.doc_put(PROFILES, &id, p.clone());
    Json(p).into_response()
}

/// `DELETE /v1/agents/profiles/{id}`.
async fn remove(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    if find(&acct, &id).is_none() {
        return not_found();
    }
    acct.lock().unwrap().doc_delete(PROFILES, &id);
    StatusCode::NO_CONTENT.into_response()
}
