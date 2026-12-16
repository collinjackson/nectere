//! The Agents area (`areas/agents.rs`): routes and access, Auto's dry run, the deprecated policy
//! alias, session exports, the assistant's conversations, agent memory and agent profiles. Every
//! response is checked against the Nexus contract.

mod common;

use common::{Checker, B64};
use base64::Engine;
use serde_json::{json, Value};

/// One request with extra headers (and any method); returns status, headers and the body text.
fn raw(
    c: &Checker,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, reqwest::header::HeaderMap, String) {
    let method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
    let mut req = c.http.request(method, format!("{}{}", c.base, path));
    if let Some(t) = &c.token {
        req = req.bearer_auth(t);
    }
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().expect("request");
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    (status, headers, resp.text().unwrap_or_default())
}

/// [`raw`], then checks the JSON body against the contract for `method template`.
fn call_with(
    c: &mut Checker,
    method: &str,
    template: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, reqwest::header::HeaderMap, Value) {
    let (status, h, text) = raw(c, method, path, headers, body);
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    c.check(method, template, status, &value);
    (status, h, value)
}

fn etag(h: &reqwest::header::HeaderMap) -> String {
    h.get("etag").expect("an ETag").to_str().unwrap().to_string()
}

/// Validates `value` against one of the contract's component schemas.
fn conforms(c: &Checker, schema: &str, value: &Value) {
    let mut root = c.spec.clone();
    root["$ref"] = json!(format!("#/components/schemas/{schema}"));
    root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    let v = jsonschema::validator_for(&root).expect("compile the schema");
    let errors: Vec<String> = v.iter_errors(value).map(|e| format!("{e} at {}", e.instance_path)).collect();
    assert!(errors.is_empty(), "{schema}: {value} does not conform: {errors:?}");
}

fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

#[test]
fn access_route_and_policy() {
    let (_srv, mut c) = common::start(18860);

    // Without the launchers header: Claude Code, Codex and Antigravity; nothing saved yet.
    let (s, h, v) = call_with(&mut c, "get", "/v1/agents/access", "/v1/agents/access", &[], None);
    assert_eq!(s, 200);
    assert_eq!(etag(&h), "\"0\"");
    let agents: Vec<&str> = v["agents"].as_array().unwrap().iter().map(|a| a["agent"].as_str().unwrap()).collect();
    assert_eq!(agents, ["claude", "codex", "antigravity"]);
    assert!(v["agents"].as_array().unwrap().iter().all(|a| a["route"] == "subscription" && a["from"] == "default"));
    let launchers = [("x-nexus-agent-launchers", "claude,codex,agy,cursor-agent,grok,opencode")];
    let (_, _, v) = call_with(&mut c, "get", "/v1/agents/access", "/v1/agents/access", &launchers, None);
    assert_eq!(v["agents"].as_array().unwrap().len(), 6);

    // Save a preference; the version moves.
    let (s, h, v) = call_with(&mut c, "put", "/v1/agents/access", "/v1/agents/access", &[("if-match", "\"0\"")], Some(json!({ "claude": "subscription" })));
    assert_eq!(s, 200, "{v}");
    assert_eq!(etag(&h), "\"1\"");
    let claude = &v["agents"][0];
    assert_eq!((claude["from"].as_str(), claude["preference"].as_str()), (Some("preference"), Some("subscription")));
    // A stale If-Match is refused.
    let (s, _, v) = call_with(&mut c, "put", "/v1/agents/access", "/v1/agents/access", &[("if-match", "\"0\"")], Some(json!({ "codex": "subscription" })));
    assert_eq!((s, code(&v)), (412, "version_mismatch"));
    // The gateway route does not exist here.
    let (s, v) = c.call("put", "/v1/agents/access", "/v1/agents/access", Some(json!({ "codex": "gateway" })));
    assert_eq!((s, code(&v)), (400, "route_unsupported"));
    let (s, _) = c.call("put", "/v1/agents/access", "/v1/agents/access", Some(json!({})));
    assert_eq!(s, 400);
    let (s, _) = c.call("put", "/v1/agents/access", "/v1/agents/access", Some(json!({ "emacs": "subscription" })));
    assert_eq!(s, 400);
    let (s, _) = c.call("put", "/v1/agents/access", "/v1/agents/access", Some(json!({ "claude": 3 })));
    assert_eq!(s, 400);
    // null forgets it.
    let (s, v) = c.call("put", "/v1/agents/access", "/v1/agents/access", Some(json!({ "claude": null })));
    assert_eq!(s, 200);
    assert_eq!(v["agents"][0]["from"], "default");
    assert!(v["agents"][0].get("preference").is_none());

    // Auto's dry run: no router, so an unpinned launch stops (the client then starts as usual).
    let plan = json!([{ "account": 0, "models": [{ "id": "claude-opus-5-5", "room": "left" }, { "id": "claude-haiku-5-5", "room": "usedUp" }] }]);
    let (s, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "plans": plan })));
    assert_eq!((s, v["result"].as_str(), v["reason"].as_str()), (200, Some("stop"), Some("no_classifier")));
    let used = json!([{ "account": 0, "models": [{ "id": "m", "room": "usedUp" }] }]);
    let (_, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "plans": used })));
    assert_eq!(v["reason"], "no_offer");
    let (_, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "model": "claude-opus-5-5", "plans": plan })));
    assert_eq!((v["result"].as_str(), v["providerModel"].as_str(), v["payer"].as_str()), (Some("use_plan"), Some("claude-opus-5-5"), Some("plan")));
    let (_, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "model": "claude-haiku-5-5", "plans": plan })));
    assert_eq!((v["result"].as_str(), v["reason"].as_str()), (Some("stop"), Some("pinned_unavailable")));
    let auto_plan = json!([{ "agent": "codex", "account": 1, "models": [{ "id": "gpt-5.3-codex", "room": "unknown" }] }]);
    let (_, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "auto", "agents": ["codex"], "model": "gpt-5.3-codex", "plans": auto_plan })));
    assert_eq!((v["agent"].as_str(), v["account"].as_u64()), (Some("codex"), Some(1)));
    let (_, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "auto" })));
    assert_eq!((v["agent"].as_str(), v["result"].as_str()), (Some("auto"), Some("stop")));
    let (s, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "team": "design" })));
    assert_eq!((s, code(&v)), (404, "unknown_team"));
    let (s, _) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "emacs" })));
    assert_eq!(s, 400);
    let (s, _) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "extra": 1 })));
    assert_eq!(s, 400);

    // The organization turns subscriptions off: nothing can run, and saving one is refused.
    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "agentSubscriptions": false })));
    let (_, v) = c.call("get", "/v1/agents/access", "/v1/agents/access", None);
    assert_eq!(v["agentSubscriptions"], false);
    assert_eq!(v["agents"][0]["routes"][0]["available"], false);
    let (s, v) = c.call("put", "/v1/agents/access", "/v1/agents/access", Some(json!({ "claude": "subscription" })));
    assert_eq!((s, code(&v)), (403, "subscriptions_disabled"));
    let (_, v) = c.call("post", "/v1/agents/route", "/v1/agents/route", Some(json!({ "agent": "claude", "model": "claude-opus-5-5", "plans": plan })));
    assert_eq!(v["reason"], "no_offer");
    c.call("put", "/v1/orgs/settings", "/v1/orgs/settings", Some(json!({ "agentSubscriptions": null })));

    // The deprecated policy alias: no Gateway route, so no model is allowed and none can be set.
    let (s, v) = c.call("get", "/v1/agents/policy", "/v1/agents/policy", None);
    assert_eq!(s, 200);
    assert_eq!(v["agents"]["claude"], json!({ "allowedModels": [], "defaultModel": "" }));
    let (s, _, v) = call_with(&mut c, "get", "/v1/agents/policy", "/v1/agents/policy", &[("x-nexus-team", "design")], None);
    assert_eq!((s, code(&v)), (404, "unknown_team"));
    let (s, v) = c.call("post", "/v1/agents/policy", "/v1/agents/policy", Some(json!({ "agent": "claude", "allowedModels": ["anthropic/claude-opus-5.5"], "defaultModel": "anthropic/claude-opus-5.5" })));
    assert_eq!((s, code(&v)), (400, "route_unsupported"));
    let (s, v) = c.call("post", "/v1/agents/policy", "/v1/agents/policy", Some(json!({ "agent": "claude", "allowedModels": [] , "defaultModel": "x" })));
    assert_eq!((s, code(&v)), (400, "invalid_request"));

    // Every operation asks for a token.
    let token = c.token.take();
    for (m, t, p) in [
        ("get", "/v1/agents/access", "/v1/agents/access"),
        ("put", "/v1/agents/access", "/v1/agents/access"),
        ("post", "/v1/agents/route", "/v1/agents/route"),
        ("get", "/v1/agents/policy", "/v1/agents/policy"),
        ("get", "/v1/agents/conversations", "/v1/agents/conversations"),
        ("delete", "/v1/agents/memory", "/v1/agents/memory"),
        ("get", "/v1/agents/profiles", "/v1/agents/profiles"),
        ("get", "/v1/agents/memory/{collection}/{key}", "/v1/agents/memory/notes/a"),
    ] {
        let (s, _) = c.call(m, t, p, Some(json!({ "agent": "claude" })));
        assert_eq!(s, 401, "{m} {p}");
    }
    let (s, _, _) = raw(&c, "get", "/v1/agents/sessions/export.csv", &[], None);
    assert_eq!(s, 401);
    c.token = token;
    common::assert_conforms(&c);
}

#[test]
fn session_exports() {
    let (_srv, mut c) = common::start(18861);
    let (_, a) = c.call("post", "/v1/agents/sessions", "/v1/agents/sessions", Some(json!({ "agent": "claude", "model": "claude-opus-5-5, \"big\"" })));
    let (_, b) = c.call("post", "/v1/agents/sessions", "/v1/agents/sessions", Some(json!({ "agent": "codex" })));
    let a_id = a["id"].as_str().unwrap();
    c.call("post", "/v1/agents/sessions/{id}/end", &format!("/v1/agents/sessions/{a_id}/end"), Some(json!({ "exitCode": 0, "durationMs": 1200 })));

    let (s, h, text) = raw(&c, "get", "/v1/agents/sessions/export.csv", &[], None);
    assert_eq!(s, 200, "{text}");
    assert!(h["content-type"].to_str().unwrap().starts_with("text/csv"));
    assert!(h["x-nexus-export-id"].to_str().unwrap().starts_with("exp_"));
    let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].starts_with("id,agent,model,via,access,userId,teamId,status,startedAt"));
    assert!(lines[1].contains("\"claude-opus-5-5, \"\"big\"\"\""), "the model is quoted: {}", lines[1]);
    assert!(lines[1].contains(",succeeded,"));

    let (s, h, text) = raw(&c, "get", "/v1/agents/sessions/export.jsonl", &[], None);
    assert_eq!(s, 200);
    assert_eq!(h["content-type"], "application/jsonl");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    for line in &lines[..2] {
        conforms(&c, "AgentSessionRow", &serde_json::from_str(line).unwrap());
    }
    let manifest: Value = serde_json::from_str(lines[2]).unwrap();
    let manifest = &manifest["manifest"];
    conforms(&c, "ExportManifest", manifest);
    assert_eq!(manifest["rows"], 2);
    assert_eq!(manifest["exportId"], h["x-nexus-export-id"].to_str().unwrap());
    let body = format!("{}\n{}\n", lines[0], lines[1]);
    let digest = sha256_hex(body.as_bytes());
    assert_eq!(manifest["checksum"], format!("sha256:{digest}"));
    assert_eq!(manifest["complete"], true);
    assert!(!text.contains(c.token.as_deref().unwrap()), "the token never leaves in a file");

    // Filters.
    let rows = |c: &Checker, q: &str| -> Vec<Value> {
        let (s, _, text) = raw(c, "get", &format!("/v1/agents/sessions/export.jsonl?{q}"), &[], None);
        assert_eq!(s, 200, "{q}: {text}");
        text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|v| v.get("manifest").is_none()).collect()
    };
    assert_eq!(rows(&c, "status=running")[0]["id"], b["id"]);
    assert_eq!(rows(&c, "agent=claude").len(), 1);
    assert_eq!(rows(&c, "via=nexus").len(), 0);
    assert_eq!(rows(&c, "person=someone-else").len(), 0);
    assert_eq!(rows(&c, "team=unassigned").len(), 2);
    assert_eq!(rows(&c, "from=2020-01-01&to=2020-01-31").len(), 0);
    for (q, want) in [
        ("from=yesterday", "invalid_request"),
        ("from=2020-01-01&to=2022-01-01", "invalid_request"),
        ("agent=emacs", "invalid_request"),
        ("status=running,odd", "invalid_request"),
        ("team=design", "unknown_team"),
        ("cursor=bm9wZQ", "invalid_cursor"),
    ] {
        let (s, _, text) = raw(&c, "get", &format!("/v1/agents/sessions/export.csv?{q}"), &[], None);
        let v: Value = serde_json::from_str(&text).unwrap();
        c.check("get", "/v1/agents/sessions/export.csv", s, &v);
        assert!(s >= 400 && code(&v) == want, "{q}: {s} {v}");
    }
    // A session by id still answers (its body is sync.rs's business, not checked here).
    let (s, _, _) = raw(&c, "get", &format!("/v1/agents/sessions/{a_id}"), &[], None);
    assert_eq!(s, 200);
    common::assert_conforms(&c);
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn assistant_conversations() {
    let (_srv, mut c) = common::start(18862);
    let list = "/v1/agents/conversations";
    let (s, v) = c.call("post", list, list, Some(json!({ "title": "First" })));
    assert_eq!((s, v["created"].as_bool()), (201, Some(true)));
    let id = v["id"].as_str().unwrap().to_string();
    let (s, v) = c.call("post", list, list, Some(json!({ "externalKey": "slack:T1:C1:1712.34" })));
    assert_eq!(s, 201);
    let keyed = v["id"].as_str().unwrap().to_string();
    let (s, v) = c.call("post", list, list, Some(json!({ "externalKey": "slack:T1:C1:1712.34" })));
    assert_eq!((s, v["created"].as_bool(), v["id"].as_str()), (200, Some(false), Some(keyed.as_str())));
    let (s, _) = c.call("post", list, list, Some(json!({ "title": "x".repeat(201) })));
    assert_eq!(s, 400);
    let (s, _) = c.call("post", list, list, Some(json!({ "owner": "someone" })));
    assert_eq!(s, 400);

    // Messages, numbered from 0; a retry changes nothing.
    let msgs = format!("/v1/agents/conversations/{id}/messages");
    let mt = "/v1/agents/conversations/{id}/messages";
    let batch = json!({ "messages": [
        { "seq": 0, "role": "user", "content": "hello" },
        { "seq": 1, "role": "assistant", "content": { "text": "hi", "sealed": false } },
    ]});
    let (s, v) = c.call("post", mt, &msgs, Some(batch.clone()));
    assert_eq!((s, v["written"].as_u64(), v["nextSeq"].as_u64()), (200, Some(2), Some(2)));
    let (_, v) = c.call("post", mt, &msgs, Some(batch));
    assert_eq!((v["written"].as_u64(), v["nextSeq"].as_u64()), (Some(0), Some(2)));
    let (s, v) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 0, "role": "user", "content": "changed" }] })));
    assert_eq!((s, code(&v)), (409, "assistant_seq_conflict"));
    let (s, v) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 5, "role": "user", "content": "later" }] })));
    assert_eq!((s, code(&v), v["error"]["nexus"]["nextSeq"].as_u64()), (409, "assistant_seq_gap", Some(2)));
    let (s, _) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 2, "role": "user", "content": null }] })));
    assert_eq!(s, 400);
    let (s, _) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 2, "role": "system", "content": "x" }] })));
    assert_eq!(s, 400);
    let (s, v) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 2, "role": "user", "content": "x".repeat(256 * 1024 + 1) }] })));
    assert_eq!((s, code(&v)), (413, "assistant_message_too_large"));
    let (_, v) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 2, "role": "tool", "content": [1, 2] }] })));
    assert_eq!(v["nextSeq"], 3);

    // Pages of messages.
    let one = "/v1/agents/conversations/{id}";
    let (s, v) = c.call("get", one, &format!("/v1/agents/conversations/{id}?limit=2"), None);
    assert_eq!((s, v["messages"].as_array().unwrap().len(), v["nextAfter"].as_u64()), (200, 2, Some(1)));
    assert_eq!(v["messages"][1]["content"], json!({ "text": "hi", "sealed": false }));
    let (_, v) = c.call("get", one, &format!("/v1/agents/conversations/{id}?after=1&limit=2"), None);
    assert_eq!((v["messages"][0]["seq"].as_u64(), v["nextAfter"].clone()), (Some(2), Value::Null));
    assert_eq!(v["messageCount"], 3);
    let (s, v) = c.call("get", one, "/v1/agents/conversations/conv_nope", None);
    assert_eq!((s, code(&v)), (404, "assistant_conversation_not_found"));
    let (s, _) = c.call("get", one, &format!("/v1/agents/conversations/{id}?limit=501"), None);
    assert_eq!(s, 400);

    // Rename.
    let (s, _, v) = call_with(&mut c, "patch", one, &format!("/v1/agents/conversations/{id}"), &[], Some(json!({ "title": "Renamed" })));
    assert_eq!((s, v["title"].as_str()), (200, Some("Renamed")));
    let (s, _, _) = call_with(&mut c, "patch", one, &format!("/v1/agents/conversations/{id}"), &[], Some(json!({ "title": 5 })));
    assert_eq!(s, 400);
    let (s, _, _) = call_with(&mut c, "patch", one, "/v1/agents/conversations/conv_nope", &[], Some(json!({ "title": "x" })));
    assert_eq!(s, 404);

    // The list: newest change first, paged.
    let (_, v) = c.call("get", list, list, None);
    let ids: Vec<&str> = v["conversations"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert_eq!(ids, [id.as_str(), keyed.as_str()]);
    let (_, v) = c.call("get", list, "/v1/agents/conversations?limit=1", None);
    assert_eq!(v["conversations"].as_array().unwrap().len(), 1);
    let next = v["next"].as_str().unwrap().to_string();
    let (_, v) = c.call("get", list, &format!("/v1/agents/conversations?limit=1&after={}", urlencode(&next)), None);
    assert_eq!((v["conversations"][0]["id"].as_str(), v["next"].clone()), (Some(keyed.as_str()), Value::Null));
    let (_, v) = c.call("get", list, "/v1/agents/conversations?externalKey=slack%3AT1%3AC1%3A1712.34", None);
    assert_eq!(v["conversations"].as_array().unwrap().len(), 1);

    // Archive: out of the default list, no new messages, archiving again changes nothing.
    let at = "/v1/agents/conversations/{id}/archive";
    let (s, v) = c.call("post", at, &format!("/v1/agents/conversations/{id}/archive"), None);
    assert_eq!(s, 200);
    let archived_at = v["archivedAt"].clone();
    assert!(archived_at.is_string());
    let (_, v) = c.call("post", at, &format!("/v1/agents/conversations/{id}/archive"), None);
    assert_eq!(v["archivedAt"], archived_at);
    let (s, v) = c.call("post", mt, &msgs, Some(json!({ "messages": [{ "seq": 3, "role": "user", "content": "more" }] })));
    assert_eq!((s, code(&v)), (409, "assistant_conversation_archived"));
    let (_, v) = c.call("get", list, list, None);
    assert_eq!(v["conversations"].as_array().unwrap().len(), 1);
    let (_, v) = c.call("get", list, "/v1/agents/conversations?archived=true", None);
    assert_eq!(v["conversations"].as_array().unwrap().len(), 2);
    let (s, _) = c.call("post", at, "/v1/agents/conversations/conv_nope/archive", None);
    assert_eq!(s, 404);
    common::assert_conforms(&c);
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

#[test]
fn agent_memory() {
    let (_srv, mut c) = common::start(18863);
    let t = "/v1/agents/memory/{collection}/{key}";
    let sealed = B64.encode(b"sealed bytes");

    // A write names its precondition.
    let (s, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/b", &[], Some(json!({ "value": sealed })));
    assert_eq!((s, code(&v)), (428, "agent_memory_precondition_required"));
    let (s, h, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/b", &[("if-none-match", "*")], Some(json!({ "value": sealed })));
    assert_eq!((s, v["created"].as_bool()), (200, Some(true)), "{v}");
    let v1 = v["version"].as_u64().unwrap();
    assert_eq!(etag(&h), format!("\"{v1}\""));
    let (s, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/b", &[("if-none-match", "*")], Some(json!({ "value": sealed })));
    assert_eq!((s, code(&v)), (409, "agent_memory_version_conflict"));
    let (s, h, v) = call_with(&mut c, "get", t, "/v1/agents/memory/notes/b", &[], None);
    assert_eq!((s, v["value"].as_str()), (200, Some(sealed.as_str())));
    assert_eq!(etag(&h), format!("\"{v1}\""));

    // Replace at the version read; a stale one loses.
    let (s, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/b", &[("if-match", &format!("\"{v1}\""))], Some(json!({ "value": "v2" })));
    assert_eq!((s, v["created"].as_bool()), (200, Some(false)));
    let v2 = v["version"].as_u64().unwrap();
    assert!(v2 > v1);
    let (s, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/b", &[("if-match", &v1.to_string())], Some(json!({ "value": "v3" })));
    assert_eq!((s, code(&v)), (409, "agent_memory_version_conflict"));
    let (s, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/none", &[("if-match", "1")], Some(json!({ "value": "x" })));
    assert_eq!((s, code(&v)), (409, "agent_memory_version_conflict"));

    // Checks on names and sizes.
    for (path, want) in [
        ("/v1/agents/memory/Notes/b", "agent_memory_collection_invalid"),
        (&*format!("/v1/agents/memory/notes/{}", "k".repeat(257)), "agent_memory_key_invalid"),
        ("/v1/agents/memory/notes/a%2Fb", "agent_memory_key_invalid"),
        ("/v1/agents/memory/notes/a%20b", "agent_memory_key_invalid"),
    ] {
        let (s, _, v) = call_with(&mut c, "get", t, path, &[], None);
        assert_eq!((s, code(&v)), (400, want), "{path}");
    }
    let (s, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/big", &[("if-none-match", "*")], Some(json!({ "value": "x".repeat(256 * 1024 + 1) })));
    assert_eq!((s, code(&v)), (413, "agent_memory_value_too_large"));
    let (s, _, _) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/empty", &[("if-none-match", "*")], Some(json!({ "value": "" })));
    assert_eq!(s, 400);
    let (s, _, _) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/extra", &[("if-none-match", "*")], Some(json!({ "value": "x", "more": 1 })));
    assert_eq!(s, 400);

    // Keys in byte order, paged; another collection is apart.
    for k in ["a", "B", "c", "a.1"] {
        let (s, _, _) = call_with(&mut c, "put", t, &format!("/v1/agents/memory/notes/{k}"), &[("if-none-match", "*")], Some(json!({ "value": "v" })));
        assert_eq!(s, 200);
    }
    call_with(&mut c, "put", t, "/v1/agents/memory/notes-2/z", &[("if-none-match", "*")], Some(json!({ "value": "v" })));
    let lt = "/v1/agents/memory/{collection}";
    let (_, v) = c.call("get", lt, "/v1/agents/memory/notes", None);
    let keys: Vec<&str> = v["keys"].as_array().unwrap().iter().map(|k| k["key"].as_str().unwrap()).collect();
    assert_eq!(keys, ["B", "a", "a.1", "b", "c"]);
    assert!(v["keys"][0].get("value").is_none());
    let (_, v) = c.call("get", lt, "/v1/agents/memory/notes?limit=2", None);
    assert_eq!(v["next"], "a");
    let (_, v) = c.call("get", lt, "/v1/agents/memory/notes?limit=2&after=a", None);
    let keys: Vec<&str> = v["keys"].as_array().unwrap().iter().map(|k| k["key"].as_str().unwrap()).collect();
    assert_eq!((keys, v["next"].as_str()), (vec!["a.1", "b"], Some("b")));
    let (s, v) = c.call("get", lt, "/v1/agents/memory/notes?limit=0", None);
    assert_eq!((s, code(&v)), (400, "agent_memory_limit_invalid"));

    // Delete: at a version, or any; versions never repeat after it.
    let (s, _, v) = call_with(&mut c, "delete", t, "/v1/agents/memory/notes/b", &[("if-match", &format!("\"{v1}\""))], None);
    assert_eq!((s, code(&v)), (409, "agent_memory_version_conflict"));
    let (s, _, v) = call_with(&mut c, "delete", t, "/v1/agents/memory/notes/b", &[("if-match", &format!("\"{v2}\""))], None);
    assert_eq!((s, v["version"].as_u64()), (200, Some(v2)));
    let (s, v) = c.call("delete", t, "/v1/agents/memory/notes/b", None);
    assert_eq!((s, code(&v)), (404, "agent_memory_not_found"));
    let (s, v) = c.call("get", t, "/v1/agents/memory/notes/b", None);
    assert_eq!((s, code(&v)), (404, "agent_memory_not_found"));
    let (_, _, v) = call_with(&mut c, "put", t, "/v1/agents/memory/notes/b", &[("if-none-match", "*")], Some(json!({ "value": "again" })));
    assert!(v["version"].as_u64().unwrap() > v2 + 4, "a new version: {v}");
    let (s, v) = c.call("delete", t, "/v1/agents/memory/notes/c", None);
    assert_eq!(s, 200, "{v}");

    // Forget everything.
    let (s, v) = c.call("delete", "/v1/agents/memory", "/v1/agents/memory", None);
    assert_eq!((s, v["deleted"].as_u64()), (200, Some(5)));
    let (_, v) = c.call("get", lt, "/v1/agents/memory/notes", None);
    assert_eq!(v["keys"], json!([]));
    let (_, v) = c.call("delete", "/v1/agents/memory", "/v1/agents/memory", None);
    assert_eq!(v["deleted"], 0);
    common::assert_conforms(&c);
}

#[test]
fn agent_profiles() {
    let (_srv, mut c) = common::start(18864);
    let list = "/v1/agents/profiles";
    let one = "/v1/agents/profiles/{id}";
    let (s, v) = c.call("get", list, list, None);
    assert_eq!((s, v["data"].clone()), (200, json!([])));
    let (s, v) = c.call("post", list, list, Some(json!({ "name": "Helper", "team": "design" })));
    assert_eq!((s, code(&v)), (404, "unknown_team"));
    for (body, want) in [
        (json!({}), "agent_profile_name_invalid"),
        (json!({ "name": "<b>" }), "agent_profile_name_invalid"),
        (json!({ "name": "Admin" }), "agent_profile_name_reserved"),
        (json!({ "name": "A", "avatar": "javascript:alert(1)" }), "agent_profile_avatar_invalid"),
        (json!({ "name": "A", "avatar": "https://user:pw@example.com/a.png" }), "agent_profile_avatar_invalid"),
        (json!({ "name": "A", "language": "english!" }), "agent_profile_language_invalid"),
        (json!({ "name": "A", "labels": ["Bad Label"] }), "agent_profile_label_invalid"),
        (json!({ "name": "A", "instructions": "x".repeat(4001) }), "agent_profile_instructions_invalid"),
        (json!({ "name": "A", "tools": ["github"] }), "agent_profile_tool_unknown"),
        (json!({ "name": "A", "tools": ["Not A Tool"] }), "agent_profile_tool_invalid"),
        (json!({ "name": "A", "humour": 101 }), "agent_profile_personality_invalid"),
    ] {
        let (s, v) = c.call("post", list, list, Some(body.clone()));
        assert_eq!((s, code(&v)), (400, want), "{body}");
    }
    let (s, p) = c.call("post", list, list, Some(json!({ "name": "Nexus", "avatar": "🦊", "labels": ["ops", "ops", "2nd"], "humour": 40, "greeting": "Hi\u{7}!" })));
    assert_eq!(s, 201, "{p}");
    assert_eq!((p["owner"].as_str(), p["ownerId"].as_str(), p["proactivity"].as_str()), (Some("person"), Some("local-user"), Some("ask_first")));
    assert_eq!(p["labels"], json!(["ops", "2nd"]));
    assert_eq!(p["greeting"], "Hi!");
    let id = p["id"].as_str().unwrap().to_string();
    let (s, v) = c.call("post", list, list, Some(json!({ "name": "Second" })));
    assert_eq!((s, code(&v)), (409, "agent_profile_exists"));

    let path = format!("/v1/agents/profiles/{id}");
    let (s, v) = c.call("get", one, &path, None);
    assert_eq!((s, v["name"].as_str()), (200, Some("Nexus")));
    // A replace names every field; a personality field left out keeps its value.
    let (s, _) = c.call("put", one, &path, Some(json!({ "name": "Helper" })));
    assert_eq!(s, 400);
    let full = json!({
        "name": "Helper", "avatar": ":robot:", "tone": "direct", "greeting": null, "language": "pt-BR",
        "labels": [], "instructions": "Be brief.", "tools": [], "proactivity": "never",
    });
    let (s, v) = c.call("put", one, &path, Some(full.clone()));
    assert_eq!((s, v["name"].as_str(), v["humour"].as_u64(), v["tools"].clone()), (200, Some("Helper"), Some(40), json!([])));
    let mut rude = full.clone();
    rude["tone"] = json!("rude");
    let (s, _) = c.call("put", one, &path, Some(rude));
    assert_eq!(s, 400);
    let (_, v) = c.call("get", list, list, None);
    assert_eq!(v["data"].as_array().unwrap().len(), 1);
    let (s, _) = c.call("put", one, "/v1/agents/profiles/agp_nope", Some(full));
    assert_eq!(s, 404);

    let (s, _) = c.call("delete", one, &path, None);
    assert_eq!(s, 204);
    let (s, v) = c.call("get", one, &path, None);
    assert_eq!((s, code(&v)), (404, "agent_profile_not_found"));
    let (s, _) = c.call("delete", one, &path, None);
    assert_eq!(s, 404);
    common::assert_conforms(&c);
}

#[test]
fn session_pull_requests() {
    let (_srv, mut c) = common::start(18865);
    let (_, sess) = c.call("post", "/v1/agents/sessions", "/v1/agents/sessions", Some(json!({ "agent": "codex" })));
    let id = sess["id"].as_str().unwrap().to_string();
    let t = "/v1/agents/sessions/{id}/pull-requests";
    let p = format!("/v1/agents/sessions/{id}/pull-requests");
    let (st, first) = c.call("post", t, &p, Some(json!({ "url": "https://github.com/Acme/Web/pull/7" })));
    assert_eq!(st, 200);
    assert_eq!((first["repo"].as_str(), first["number"].as_i64(), first["recorded"].as_bool()), (Some("acme/web"), Some(7), Some(true)));
    let (_, again) = c.call("post", t, &p, Some(json!({ "url": "https://github.com/acme/web/pull/7" })));
    assert_eq!((again["recorded"].as_bool(), again["day"].clone()), (Some(false), first["day"].clone()), "the first report wins");
    for bad in ["https://github.com/acme/web/issues/7", "https://gitlab.com/acme/web/pull/7", "https://github.com/acme/web/pull/0", "nope"] {
        assert_eq!(c.call("post", t, &p, Some(json!({ "url": bad }))).0, 400, "{bad}");
    }
    assert_eq!(c.call("post", t, "/v1/agents/sessions/sess_nope/pull-requests", Some(json!({ "url": "https://github.com/acme/web/pull/7" }))).0, 404);
}
