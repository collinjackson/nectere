//! Agent routes and policy, session exports, the assistant's conversations, agent memory and profiles.
//!
//! Contract area "Nexus Gateway › Agents". nectere never proxies model calls, so every coding agent
//! has exactly one route, `subscription` (the person's own plan); the `gateway` route is listed as
//! unavailable and saving it is refused (`route_unsupported`). There is one person, `local-user`,
//! in one organization, `local`, and no teams: a request that names a team is refused
//! (`unknown_team`).
//!
//! - `PUT /v1/agents/access` (and `GET`, served from `sync.rs` through [`get_access`]): saved route
//!   preferences, versioned with an `ETag` that `If-Match` names.
//! - `POST /v1/agents/route`: Auto's dry run. nectere has no router of its own: it answers a pinned
//!   model on a plan with room, and otherwise `stop` (`no_classifier`, or `no_offer` when no plan
//!   model has room), so the client starts the agent as it would without Auto.
//! - `GET`/`POST /v1/agents/policy`: the deprecated alias of the coding agents' model policy, which
//!   governs the Gateway route only. With no Gateway route, every agent allows no model; writing one
//!   is `route_unsupported`.
//! - `GET /v1/agents/sessions/export.{csv,jsonl}`: the agent sessions as files.
//! - `conversations`, `memory`, `profiles`: stores (see the submodules).

use crate::{account, api_error, authed, unauthenticated, App, Store};
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

mod conversations;
mod memory;
mod profiles;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/agents/access", put(put_access))
        .route("/v1/agents/route", post(route_agent))
        .route("/v1/agents/policy", get(get_policy).post(set_policy))
        .route("/v1/agents/sessions/export.csv", get(export_csv))
        .route("/v1/agents/sessions/export.jsonl", get(export_jsonl))
        .merge(conversations::routes())
        .merge(memory::routes())
        .merge(profiles::routes())
}

/// The built-in person every store here belongs to.
/// The document holding the saved route preferences and their version.
const ACCESS: (&str, &str) = ("agents.access", "me");

// ---------------------------------------------------------------------------------------------
// Shared helpers

fn now() -> String {
    humantime::format_rfc3339_millis(std::time::SystemTime::now()).to_string()
}

/// Parses a JSON request body. Errors answer in the contract's shape (axum's own `Json` rejection
/// does not).
fn json_body(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice(body)
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, "invalid_request", &format!("the body is not valid JSON: {e}")))
}

/// Like [`json_body`], for a body that must be an object.
fn json_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    match json_body(body)? {
        Value::Object(m) => Ok(m),
        _ => Err(bad("the body must be a JSON object")),
    }
}

/// A collection's documents, in id order, without copying them (`Store::doc_list` clones each).
fn docs<'a>(s: &'a Store, collection: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    s.docs.get(collection).into_iter().flatten()
}

fn bad(message: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, "invalid_request", message)
}

/// Refuses fields an `additionalProperties: false` body does not have.
fn only_fields(body: &Map<String, Value>, allowed: &[&str]) -> Result<(), Response> {
    match body.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(bad(&format!("unknown field {k}"))),
        None => Ok(()),
    }
}

/// nectere has no teams: any team named is unknown.
fn unknown_team(team: &str) -> Response {
    let shown: String = team.chars().take(64).collect();
    api_error(
        StatusCode::NOT_FOUND,
        "unknown_team",
        &format!("no team {shown} in this organization: this nectere server has no teams"),
    )
}

/// A version named in `If-Match`: `"12"`, `12` or `W/"12"`. `None` without the header;
/// `Some(None)` when it names no version.
fn if_match(headers: &HeaderMap) -> Option<Option<u64>> {
    let raw = headers.get(header::IF_MATCH)?;
    let text = raw.to_str().ok().map(str::trim).unwrap_or("");
    let text = text.strip_prefix("W/").unwrap_or(text);
    let text = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).unwrap_or(text);
    Some(text.parse().ok())
}

fn etag(version: u64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{version}\"")).expect("a number is a valid header")
}

fn is_agent(id: &str) -> bool {
    crate::sync::AGENTS.iter().any(|(a, _, _)| *a == id)
}

fn agent_list() -> String {
    crate::sync::AGENTS.iter().map(|(a, _, _)| *a).collect::<Vec<_>>().join(", ")
}

/// Whether the organization allows sessions on a person's own plan (`agentSubscriptions` in
/// `PUT /v1/orgs/settings`; on unless turned off).
fn subscriptions_on(s: &Store) -> bool {
    s.org_settings.get("agentSubscriptions").and_then(Value::as_bool).unwrap_or(true)
}

// ---------------------------------------------------------------------------------------------
// Access: each agent's route

/// The executable each agent runs as, as `x-nexus-agent-launchers` names it.
fn launcher(agent: &str) -> &str {
    match agent {
        "antigravity" => "agy",
        "cursor" => "cursor-agent",
        other => other,
    }
}

/// The saved preferences (agent -> route) and their version.
fn access_state(s: &Store) -> (Map<String, Value>, u64) {
    let doc = s.doc_get(ACCESS.0, ACCESS.1);
    let routes = doc.and_then(|d| d["routes"].as_object().cloned()).unwrap_or_default();
    let version = doc.and_then(|d| d["version"].as_u64()).unwrap_or(0);
    (routes, version)
}

fn access_body(s: &Store, launchers: Option<&str>) -> Value {
    let (prefs, _) = access_state(s);
    let subs = subscriptions_on(s);
    let wanted: Option<Vec<&str>> = launchers.map(|l| l.split(',').map(str::trim).filter(|x| !x.is_empty()).collect());
    let agents: Vec<Value> = crate::sync::AGENTS
        .iter()
        .filter(|(id, _, _)| match &wanted {
            Some(list) => list.contains(&launcher(id)),
            // Without the header: Claude Code, Codex and Antigravity.
            None => matches!(*id, "claude" | "codex" | "antigravity"),
        })
        .map(|(id, name, install)| {
            let mut subscription = json!({ "route": "subscription", "access": "subscription", "available": subs });
            if !subs {
                subscription["reason"] = json!(
                    "the organization turned subscription sessions off; an owner can turn them on with PUT /v1/orgs/settings {\"agentSubscriptions\": true}"
                );
            }
            let pref = prefs.get(*id).and_then(Value::as_str);
            let mut entry = json!({
                "agent": id, "name": name, "install": install,
                "route": "subscription",
                "from": if pref.is_some() { "preference" } else { "default" },
                "routes": [
                    subscription,
                    { "route": "gateway", "access": null, "available": false,
                      "reason": "nectere does not proxy model calls; the agent uses your own login" },
                ],
            });
            if let Some(p) = pref {
                entry["preference"] = json!(p);
            }
            entry
        })
        .collect();
    json!({ "agentSubscriptions": subs, "agents": agents })
}

fn access_response(s: &Store, headers: &HeaderMap) -> Response {
    let launchers = headers.get("x-nexus-agent-launchers").and_then(|v| v.to_str().ok());
    let (_, version) = access_state(s);
    let mut resp = Json(access_body(s, launchers)).into_response();
    resp.headers_mut().insert(header::ETAG, etag(version));
    resp
}

/// `GET /v1/agents/access` (routed in `main.rs` to `sync::agent_access`, which calls this).
pub(crate) fn get_access(app: &App, headers: &HeaderMap) -> Response {
    let Some(acct) = crate::account(app, headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    access_response(&s, headers)
}

/// `PUT /v1/agents/access` — save (or with null forget) the route each agent takes. Only
/// `subscription` can be saved: nectere has no `gateway` route (`route_unsupported`).
async fn put_access(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.is_empty() {
        return bad("name at least one agent");
    }
    for (agent, route) in &body {
        if !is_agent(agent) {
            return bad(&format!("unknown agent {agent}: one of {}", agent_list()));
        }
        if !(route.is_null() || matches!(route.as_str(), Some("gateway" | "subscription"))) {
            return bad(&format!("{agent}: the route must be gateway, subscription or null"));
        }
    }
    let mut s = acct.lock().unwrap();
    let (mut prefs, version) = access_state(&s);
    match if_match(&headers) {
        Some(Some(v)) if v == version => {}
        Some(_) => {
            return api_error(
                StatusCode::PRECONDITION_FAILED,
                "version_mismatch",
                "the agent routes changed since you read them; read them again",
            )
        }
        None => {}
    }
    for (agent, route) in &body {
        if route == "gateway" {
            return api_error(
                StatusCode::BAD_REQUEST,
                "route_unsupported",
                &format!("{agent} has no gateway route here: nectere does not proxy model calls, so it runs on your own plan"),
            );
        }
        if route == "subscription" && !subscriptions_on(&s) {
            return api_error(
                StatusCode::FORBIDDEN,
                "subscriptions_disabled",
                "the organization turned sessions on a personal subscription off",
            );
        }
    }
    for (agent, route) in body {
        if route.is_null() {
            prefs.remove(&agent);
        } else {
            prefs.insert(agent, route);
        }
    }
    s.doc_put(ACCESS.0, ACCESS.1, json!({ "routes": prefs, "version": version + 1 }));
    access_response(&s, &headers)
}

// ---------------------------------------------------------------------------------------------
// Route: Auto's dry run

const ROUTER_VERSION: &str = "nectere-1";

fn route_answer(result: &str, agent: &str, reason: &str) -> Value {
    json!({ "result": result, "agent": agent, "version": ROUTER_VERSION, "reason": reason })
}

/// One plan model a route request offers: (agent, account, model id, room).
type Offer = (Option<String>, u64, String, String);

/// Validates a route request's `plans`, returning every model it offers.
fn plan_offers(plans: Option<&Value>) -> Result<Vec<Offer>, Response> {
    let Some(plans) = plans else { return Ok(vec![]) };
    let Some(plans) = plans.as_array().filter(|p| p.len() <= 8) else {
        return Err(bad("plans must be an array of at most 8"));
    };
    let mut offers = vec![];
    for plan in plans {
        let Some(plan) = plan.as_object() else { return Err(bad("each plan must be an object")) };
        only_fields(plan, &["agent", "account", "models"])?;
        let agent = match plan.get("agent") {
            None => None,
            Some(Value::String(a)) if is_agent(a) => Some(a.clone()),
            Some(_) => return Err(bad(&format!("a plan's agent must be one of {}", agent_list()))),
        };
        let Some(account) = plan.get("account").and_then(Value::as_u64) else {
            return Err(bad("each plan needs an account: a non-negative integer"));
        };
        let Some(models) = plan.get("models").and_then(Value::as_array).filter(|m| m.len() <= 64) else {
            return Err(bad("each plan needs models: an array of at most 64"));
        };
        for m in models {
            let Some(m) = m.as_object() else { return Err(bad("each model must be an object")) };
            only_fields(m, &["id", "room"])?;
            let (Some(id), Some(room)) = (m.get("id").and_then(Value::as_str), m.get("room").and_then(Value::as_str)) else {
                return Err(bad("each model needs an id and a room"));
            };
            if !matches!(room, "left" | "usedUp" | "unknown") {
                return Err(bad("room must be left, usedUp or unknown"));
            }
            offers.push((agent.clone(), account, id.to_string(), room.to_string()));
        }
    }
    Ok(offers)
}

/// `POST /v1/agents/route` — what Auto would run. nectere has no classifier and no paid fallback:
/// a pinned model runs on a plan that has room for it; anything else is a `stop`, and the client
/// starts the agent as it would without Auto.
async fn route_agent(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = only_fields(&body, &["agent", "agents", "team", "model", "plans", "counts"]) {
        return r;
    }
    let agent = match body.get("agent").and_then(Value::as_str) {
        Some(a) if a == "auto" || is_agent(a) => a.to_string(),
        _ => return bad(&format!("agent must be auto or one of {}", agent_list())),
    };
    let mut choices: Vec<String> = vec![];
    if let Some(list) = body.get("agents") {
        let Some(list) = list.as_array().filter(|l| l.len() <= 8) else {
            return bad("agents must be an array of at most 8 agent ids");
        };
        for a in list {
            match a.as_str() {
                Some(a) if is_agent(a) => choices.push(a.to_string()),
                _ => return bad(&format!("agents holds ids from {}", agent_list())),
            }
        }
    }
    match body.get("team") {
        None => {}
        Some(Value::String(t)) => return unknown_team(t),
        Some(_) => return bad("team must be a string"),
    }
    let pinned = match body.get("model") {
        None => None,
        Some(Value::String(m)) => Some(m.clone()),
        Some(_) => return bad("model must be a string"),
    };
    if let Some(counts) = body.get("counts") {
        let ok = counts.as_object().is_some_and(|c| {
            c.iter().all(|(k, v)| match k.as_str() {
                "inputTokens" | "codeBlocks" => v.as_u64().is_some(),
                "images" => v.is_boolean(),
                _ => false,
            })
        });
        if !ok {
            return bad("counts holds inputTokens, codeBlocks (non-negative integers) and images (a boolean)");
        }
    }
    let offers = match plan_offers(body.get("plans")) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let auto = agent == "auto";
    if auto && offers.iter().any(|(a, ..)| a.is_none()) {
        return bad("with agent auto, each plan names its agent");
    }
    if !subscriptions_on(&acct.lock().unwrap()) {
        return Json(route_answer("stop", &agent, "no_offer")).into_response();
    }
    // The plan models this launch may start, as (agent, account, model, room).
    let usable: Vec<(String, u64, String, String)> = offers
        .into_iter()
        .filter_map(|(a, account, id, room)| {
            let a = match (auto, a) {
                (true, Some(a)) if choices.is_empty() || choices.contains(&a) => a,
                (true, _) => return None,
                (false, Some(a)) if a != agent => return None,
                (false, _) => agent.clone(),
            };
            (room != "usedUp").then_some((a, account, id, room))
        })
        .collect();
    let Some(model) = pinned else {
        // No router: nectere does not choose models. Nothing has room, and there is no paid route.
        let reason = if usable.is_empty() { "no_offer" } else { "no_classifier" };
        return Json(route_answer("stop", &agent, reason)).into_response();
    };
    // A pinned model: Auto picks only who pays, and only a plan can pay here.
    let pick = usable
        .iter()
        .filter(|(_, _, id, _)| *id == model)
        .min_by_key(|(_, _, _, room)| room != "left");
    match pick {
        Some((a, account, id, _)) => {
            let mut answer = route_answer("use_plan", a, "pinned");
            answer["model"] = json!(id);
            answer["providerModel"] = json!(id);
            answer["payer"] = json!("plan");
            answer["account"] = json!(account);
            answer["access"] = Value::Null;
            Json(answer).into_response()
        }
        None => Json(route_answer("stop", &agent, "pinned_unavailable")).into_response(),
    }
}

// ---------------------------------------------------------------------------------------------
// Policy (deprecated alias of the coding agents' model policy)

/// `GET /v1/agents/policy` — each agent's allowed and default models on the Gateway route. nectere
/// has no Gateway route, so, as the contract says of such an agent, each allows none.
async fn get_policy(State(app): State<App>, headers: HeaderMap) -> Response {
    if !authed(&app, &headers) {
        return unauthenticated();
    }
    if let Some(team) = headers.get("x-nexus-team").and_then(|v| v.to_str().ok()) {
        return unknown_team(team);
    }
    let agents: Map<String, Value> = crate::sync::AGENTS
        .iter()
        .map(|(id, _, _)| (id.to_string(), json!({ "allowedModels": [], "defaultModel": "" })))
        .collect();
    Json(json!({ "agents": agents })).into_response()
}

/// `POST /v1/agents/policy` — write an agent's model policy. Every agent here runs only on the
/// person's own plan, which no model policy governs: `route_unsupported`, after the request checks.
async fn set_policy(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if !authed(&app, &headers) {
        return unauthenticated();
    }
    let body = match json_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let agent = body.get("agent").and_then(Value::as_str).unwrap_or_default();
    if !is_agent(agent) {
        return bad(&format!("agent must be one of {}", agent_list()));
    }
    let allowed_ok = body
        .get("allowedModels")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string));
    if !allowed_ok || !body.get("defaultModel").is_some_and(Value::is_string) {
        return bad("allowedModels (a non-empty array of model ids) and defaultModel are required");
    }
    api_error(
        StatusCode::BAD_REQUEST,
        "route_unsupported",
        &format!("{agent} runs only on your own plan here (nectere does not proxy model calls), so it has no model policy"),
    )
}

// ---------------------------------------------------------------------------------------------
// Session exports

/// `AgentSessionRow`'s fields, in the CSV's column order.
const ROW_FIELDS: [&str; 21] = [
    "id", "agent", "model", "via", "access", "userId", "teamId", "status", "startedAt", "endedAt", "durationMs",
    "exitCode", "signal", "calls", "costUsd", "reportedCalls", "reportedInputTokens", "reportedOutputTokens",
    "reportedCacheReadTokens", "reportedCacheCreationTokens", "estimatedCostUsd",
];
/// At most this many rows a file; past it the file is cut and `nextCursor` gives the rest.
const EXPORT_MAX_ROWS: usize = 100_000;
const STATUSES: [&str; 4] = ["running", "succeeded", "failed", "interrupted"];
const DAY: u64 = 86_400;

fn session_status(s: &Value) -> &'static str {
    if s.get("endedAt").is_none_or(Value::is_null) {
        "running"
    } else if s.get("signal").is_some_and(|v| !v.is_null()) {
        "interrupted"
    } else {
        match s.get("exitCode").and_then(Value::as_i64) {
            Some(0) => "succeeded",
            Some(_) => "failed",
            None => "interrupted",
        }
    }
}

/// One stored session as an `AgentSessionRow`. nectere records no model calls (it proxies none) and
/// keeps no usage reports, so those counts are 0 or unknown (null).
fn session_row(s: &Value, person: &str) -> Value {
    let via = s["via"].as_str().filter(|v| matches!(*v, "nexus" | "subscription" | "ori")).unwrap_or("subscription");
    let access = match s["access"].as_str() {
        Some(a @ ("subscription" | "byok" | "nexus")) => json!(a),
        _ => Value::Null,
    };
    json!({
        "id": s["id"],
        "agent": s["agent"],
        // The contract's schema makes `model` a string (its prose says null when unknown).
        "model": s["model"].as_str().unwrap_or(""),
        "via": via,
        "access": access,
        "userId": person,
        "teamId": null,
        "status": session_status(s),
        "startedAt": s["startedAt"],
        "endedAt": s.get("endedAt").cloned().unwrap_or(Value::Null),
        "durationMs": s.get("durationMs").filter(|v| v.is_i64() || v.is_u64()).cloned().unwrap_or(Value::Null),
        "exitCode": s.get("exitCode").filter(|v| v.is_i64()).cloned().unwrap_or(Value::Null),
        "signal": s.get("signal").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
        "calls": 0,
        "costUsd": "0.000000",
        "reportedCalls": null,
        "reportedInputTokens": null,
        "reportedOutputTokens": null,
        "reportedCacheReadTokens": null,
        "reportedCacheCreationTokens": null,
        "estimatedCostUsd": null,
    })
}

/// A UTC day `YYYY-MM-DD` as seconds since the epoch.
fn day_secs(day: &str) -> Option<u64> {
    if day.len() != 10 {
        return None;
    }
    let t = humantime::parse_rfc3339(&format!("{day}T00:00:00Z")).ok()?;
    t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn day_of(secs: u64) -> String {
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    humantime::format_rfc3339_seconds(t).to_string()[..10].to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

struct Export {
    rows: Vec<Value>,
    filters: Map<String, Value>,
    from: String,
    to: String,
    /// sessions held when the file was made: later ones are not in it
    watermark: usize,
    next_cursor: Option<String>,
    /// the account the export is of
    person: String,
}

/// The cursor of a cut file: where the next file starts, bound to the query.
fn cursor(query_hash: &str, offset: usize, watermark: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("agent_sessions:{query_hash}:{offset}:{watermark}"))
}

fn parse_cursor(text: &str, query_hash: &str) -> Option<(usize, usize)> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()?;
    let raw = String::from_utf8(raw).ok()?;
    let mut parts = raw.split(':');
    if parts.next()? != "agent_sessions" || parts.next()? != query_hash {
        return None;
    }
    let offset = parts.next()?.parse().ok()?;
    let watermark = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((offset, watermark))
}

/// Applies an export's filters (every one checked before any row) to the stored sessions.
fn export_rows(s: &Store, q: &HashMap<String, String>) -> Result<Export, Response> {
    for k in q.keys() {
        if !matches!(k.as_str(), "from" | "to" | "team" | "person" | "agent" | "via" | "status" | "cursor") {
            return Err(bad(&format!("unknown filter {k}")));
        }
    }
    let today = day_secs(&now()[..10]).unwrap_or(0);
    let to = match q.get("to") {
        Some(t) => day_secs(t).ok_or_else(|| bad("to must be a date, YYYY-MM-DD"))?,
        None => today,
    };
    let from = match q.get("from") {
        Some(f) => day_secs(f).ok_or_else(|| bad("from must be a date, YYYY-MM-DD"))?,
        None => to.saturating_sub(29 * DAY),
    };
    if from > to {
        return Err(bad("from is after to"));
    }
    if (to - from) / DAY + 1 > 366 {
        return Err(bad("a range covers at most 366 days"));
    }
    if let Some(t) = q.get("team").filter(|t| *t != "unassigned") {
        return Err(unknown_team(t));
    }
    if let Some(a) = q.get("agent").filter(|a| !is_agent(a)) {
        return Err(bad(&format!("agent {a} is not one of {}", agent_list())));
    }
    if let Some(v) = q.get("via").filter(|v| !matches!(v.as_str(), "nexus" | "subscription" | "ori")) {
        return Err(bad(&format!("via {v} is not nexus, subscription or ori")));
    }
    let statuses: Vec<&str> = match q.get("status") {
        Some(list) => {
            let list: Vec<&str> = list.split(',').map(str::trim).collect();
            if let Some(bad_one) = list.iter().find(|x| !STATUSES.contains(x)) {
                return Err(bad(&format!("status {bad_one} is not running, succeeded, failed or interrupted")));
            }
            list
        }
        None => STATUSES.to_vec(),
    };
    let (from_day, to_day) = (day_of(from), day_of(to));
    let mut filters = Map::new();
    filters.insert("from".into(), json!(from_day));
    filters.insert("to".into(), json!(to_day));
    for k in ["team", "person", "agent", "via"] {
        if let Some(v) = q.get(k) {
            filters.insert(k.into(), json!(v));
        }
    }
    filters.insert("status".into(), json!(statuses.join(",")));
    let query_hash = sha256_hex(Value::Object(filters.clone()).to_string().as_bytes())[..16].to_string();
    let sessions = s.sync.sessions();
    let (start, watermark) = match q.get("cursor") {
        Some(c) => parse_cursor(c, &query_hash)
            .filter(|(o, w)| *w <= sessions.len() && o <= w)
            .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "invalid_cursor", "the cursor is not one of this query's"))?,
        None => (0, sessions.len()),
    };
    let mut rows = vec![];
    let mut next_cursor = None;
    for (i, sess) in sessions[..watermark].iter().enumerate().skip(start) {
        let day = sess["startedAt"].as_str().and_then(|d| d.get(..10)).unwrap_or("");
        let row = session_row(sess, s.person());
        let keep = day >= from_day.as_str()
            && day <= to_day.as_str()
            && q.get("person").is_none_or(|p| p == s.person())
            && q.get("agent").is_none_or(|a| row["agent"] == a.as_str())
            && q.get("via").is_none_or(|v| row["via"] == v.as_str())
            && statuses.contains(&row["status"].as_str().unwrap_or(""));
        if !keep {
            continue;
        }
        if rows.len() == EXPORT_MAX_ROWS {
            next_cursor = Some(cursor(&query_hash, i, watermark));
            break;
        }
        rows.push(row);
    }
    Ok(Export { rows, filters, from: from_day, to: to_day, watermark, next_cursor, person: s.person().to_string() })
}

fn manifest(e: &Export, export_id: &str, checksum: String, token: Option<&str>) -> Value {
    json!({
        "exportId": export_id,
        "family": "agent_sessions",
        "format": "jsonl",
        "schemaVersion": 1,
        "scope": {
            "userId": e.person,
            // The credential, named by a prefix of its hash, never the token itself.
            "keyId": format!("key_{}", &crate::store::token_hash(token.unwrap_or(""))[..12]),
            "filters": e.filters,
        },
        "range": { "from": e.from, "to": e.to },
        "rows": e.rows.len(),
        "checksum": format!("sha256:{checksum}"),
        "generatedAt": now(),
        "watermark": e.watermark.to_string(),
        "complete": e.next_cursor.is_none(),
        "nextCursor": e.next_cursor,
        "policyVersion": null,
        "integrity": "not_verifiable",
    })
}

fn csv_field(v: &Value) -> String {
    let text = match v {
        Value::Null => return String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn export_response(content_type: &'static str, export_id: &str, body: String) -> Response {
    let mut resp = body.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert("x-nexus-export-id", HeaderValue::from_str(export_id).expect("an export id is ASCII"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `GET /v1/agents/sessions/export.csv`.
async fn export_csv(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let e = match export_rows(&acct.lock().unwrap(), &q) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let mut out = ROW_FIELDS.join(",");
    out.push_str("\r\n");
    for row in &e.rows {
        let line: Vec<String> = ROW_FIELDS.iter().map(|f| csv_field(&row[*f])).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    // A CSV file carries no manifest (Nexus keeps it on an audit event; nectere has no audit log).
    let export_id = format!("exp_{}", uuid::Uuid::new_v4().simple());
    export_response("text/csv; charset=utf-8", &export_id, out)
}

/// `GET /v1/agents/sessions/export.jsonl` — one row per line, then `{"manifest": …}`.
async fn export_jsonl(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let e = match export_rows(&acct.lock().unwrap(), &q) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let mut out = String::new();
    for row in &e.rows {
        out.push_str(&row.to_string());
        out.push('\n');
    }
    let export_id = format!("exp_{}", uuid::Uuid::new_v4().simple());
    let m = manifest(&e, &export_id, sha256_hex(out.as_bytes()), crate::bearer(&headers));
    out.push_str(&json!({ "manifest": m }).to_string());
    out.push('\n');
    export_response("application/jsonl", &export_id, out)
}
