//! Session store area: delete, privacy, follow, answer ratings, the live stream and presence
//! (`server/src/areas/threads.rs`).

mod common;
use base64::Engine;
use common::{assert_conforms, Checker, B64};
use nectere_crypto::e2e::{self, ContentKey, DeviceKey};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::sync::mpsc;
use std::time::Duration;

/// A synced thread: one trusted device, a key copy, and events sealed with the content key.
struct Thread {
    id: String,
    content: ContentKey,
}

fn thread(c: &mut Checker, device: &(String, DeviceKey)) -> Thread {
    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let content = ContentKey::generate(0);
    let (dev, key) = device;
    let locked = content.lock_for(&id, dev, &key.encryption_key()).unwrap();
    let sig = key.sign(&e2e::thread_key_message(&id, 0, dev, &locked).unwrap());
    let (status, _) = c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("/v1/threads/{id}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": dev, "keys": [{ "deviceId": dev, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] })),
    );
    assert_eq!(status, 200);
    Thread { id, content }
}

fn event(t: &Thread, seq: u64, status: &str) -> Value {
    let sealed = t.content.seal_event(&t.id, seq, br#"{"kind":"turn"}"#).unwrap();
    json!({ "seq": seq, "at": 1000 + seq, "agent": "claude", "keyVersion": 1, "sealed": B64.encode(sealed), "status": status })
}

fn append(c: &mut Checker, t: &Thread, events: Vec<Value>) -> u16 {
    c.call("post", "/v1/threads/{threadId}/events", &format!("/v1/threads/{}/events", t.id), Some(json!({ "events": events }))).0
}

#[test]
fn delete_privacy_follow_and_ratings() {
    let (_srv, mut c) = common::start(18853);
    let device = common::device(&mut c, "laptop");
    let t = thread(&mut c, &device);
    assert_eq!(append(&mut c, &t, vec![event(&t, 0, "running"), event(&t, 1, "completed")]), 200);
    let tp = format!("/v1/threads/{}", t.id);
    let unknown = format!("/v1/threads/{}", uuid::Uuid::new_v4().hyphenated());

    // Privacy: stored, shown on the thread and in the list.
    let (status, th) = c.call("put", "/v1/threads/{threadId}/private", &format!("{tp}/private"), Some(json!({ "private": true })));
    assert_eq!((status, th["private"].as_bool()), (200, Some(true)));
    let (_, got) = c.call("get", "/v1/threads/{threadId}", &tp, None);
    assert_eq!(got["private"], true);
    let (_, list) = c.call("get", "/v1/threads", "/v1/threads", None);
    assert_eq!(list["threads"][0]["private"], true);
    let (_, th) = c.call("put", "/v1/threads/{threadId}/private", &format!("{tp}/private"), Some(json!({ "private": false })));
    assert_eq!(th["private"], false);
    for bad in [json!({}), json!({ "private": "yes" }), json!({ "private": true, "x": 1 })] {
        let (status, _) = c.call("put", "/v1/threads/{threadId}/private", &format!("{tp}/private"), Some(bad));
        assert_eq!(status, 400);
    }
    let (status, _) = c.call("put", "/v1/threads/{threadId}/private", &format!("{unknown}/private"), Some(json!({ "private": true })));
    assert_eq!(status, 404);

    // Archive: one flag; lists leave archived threads out unless asked.
    let (status, th) = c.call("put", "/v1/threads/{threadId}/archived", &format!("{tp}/archived"), Some(json!({ "archived": true })));
    assert_eq!((status, th["archived"].as_bool()), (200, Some(true)));
    let (status, _) = c.call("put", "/v1/threads/{threadId}/archived", &format!("{tp}/archived"), Some(json!({ "archived": true })));
    assert_eq!(status, 200, "a repeat changes nothing");
    let (_, got) = c.call("get", "/v1/threads/{threadId}", &tp, None);
    assert_eq!(got["archived"], true);
    let listed = |c: &mut Checker, q: &str| {
        let (_, list) = c.call("get", "/v1/threads", &format!("/v1/threads{q}"), None);
        list["threads"].as_array().unwrap().iter().any(|x| x["threadId"] == t.id.as_str())
    };
    assert!(!listed(&mut c, ""));
    assert!(!listed(&mut c, "?archived=exclude"));
    assert!(listed(&mut c, "?archived=include"));
    assert!(listed(&mut c, "?archived=only"));
    let (status, _) = c.call("get", "/v1/threads", "/v1/threads?archived=maybe", None);
    assert_eq!(status, 400);
    let (_, th) = c.call("put", "/v1/threads/{threadId}/archived", &format!("{tp}/archived"), Some(json!({ "archived": false })));
    assert_eq!(th["archived"], false);
    assert!(listed(&mut c, ""));
    assert!(!listed(&mut c, "?archived=only"));
    for bad in [json!({}), json!({ "archived": 1 }), json!({ "archived": true, "x": 1 })] {
        let (status, _) = c.call("put", "/v1/threads/{threadId}/archived", &format!("{tp}/archived"), Some(bad));
        assert_eq!(status, 400);
    }
    let (status, _) = c.call("put", "/v1/threads/{threadId}/archived", &format!("{unknown}/archived"), Some(json!({ "archived": true })));
    assert_eq!(status, 404);

    // Following: every thread here is the caller's own.
    for m in ["put", "delete"] {
        let (status, body) = c.call(m, "/v1/threads/{threadId}/follow", &format!("{tp}/follow"), None);
        assert_eq!((status, body["error"]["code"].as_str()), (409, Some("own_thread")));
        let (status, _) = c.call(m, "/v1/threads/{threadId}/follow", &format!("{unknown}/follow"), None);
        assert_eq!(status, 404);
    }

    // Answer ratings.
    let rp = format!("{tp}/answer-ratings");
    let (status, none) = c.call("get", "/v1/threads/{threadId}/answer-ratings", &rp, None);
    assert_eq!(status, 200);
    assert_eq!(none, json!({ "audience": "organization", "ratings": [], "nextBefore": null }));
    let put = |c: &mut Checker, seq: &str, body: Value| {
        c.call("put", "/v1/threads/{threadId}/answer-ratings/{answerSeq}", &format!("{rp}/{seq}"), Some(body))
    };
    let good = json!({ "audience": "organization", "rating": "good", "expectedVersion": 0 });
    assert_eq!(put(&mut c, "0", good.clone()).0, 404, "event 0 did not complete a turn");
    assert_eq!(put(&mut c, "9", good.clone()).0, 404, "no such event");
    assert_eq!(put(&mut c, "x1", good.clone()).0, 400);
    assert_eq!(put(&mut c, "1", json!({ "audience": "organization", "rating": "meh", "expectedVersion": 0 })).0, 400);
    assert_eq!(put(&mut c, "1", json!({ "audience": "organization", "rating": "good", "expectedVersion": 0, "extra": 1 })).0, 400);
    assert_eq!(put(&mut c, "1", json!({ "audience": "organization", "rating": "bad", "detail": "x".repeat(1001), "expectedVersion": 0 })).0, 400);
    assert_eq!(put(&mut c, "1", json!({ "audience": "personal", "rating": "good", "expectedVersion": 0 })).0, 409);
    let (status, saved) = put(&mut c, "1", good.clone());
    assert_eq!(status, 200);
    assert_eq!(saved, json!({ "answerSeq": 1, "rating": "good", "reason": null, "detail": null, "version": 1 }));
    let (status, again) = put(&mut c, "1", good.clone());
    assert_eq!((status, again["version"].as_i64()), (200, Some(1)), "a repeat returns the saved version");
    let (status, stale) = put(&mut c, "1", json!({ "audience": "organization", "rating": "bad", "expectedVersion": 0 }));
    assert_eq!((status, stale["error"]["type"].as_str()), (409, Some("invalid_request_error")));
    let (status, bad) = put(&mut c, "1", json!({ "audience": "organization", "rating": "bad", "reason": "wrong", "detail": "missed a file", "expectedVersion": 1 }));
    assert_eq!((status, bad["version"].as_i64(), bad["reason"].as_str()), (200, Some(2), Some("wrong")));
    assert_eq!(put(&mut c, "1", json!({ "audience": "organization", "rating": "none", "reason": "wrong", "expectedVersion": 2 })).0, 400);
    let (_, list) = c.call("get", "/v1/threads/{threadId}/answer-ratings", &rp, None);
    assert_eq!(list["ratings"].as_array().unwrap().len(), 1);
    assert_eq!(list["ratings"][0]["version"], 2);
    let (_, org) = c.call("get", "/v1/threads/{threadId}/org-answer-ratings", &format!("{tp}/org-answer-ratings"), None);
    assert_eq!(org["ratings"], list["ratings"]);
    let (_, below) = c.call("get", "/v1/threads/{threadId}/answer-ratings", &format!("{rp}?before=1"), None);
    assert_eq!(below["ratings"], json!([]));
    let (status, _) = c.call("get", "/v1/threads/{threadId}/answer-ratings", &format!("{rp}?before=-1"), None);
    assert_eq!(status, 400);
    let (status, _) = c.call("get", "/v1/threads/{threadId}/org-answer-ratings", &format!("{unknown}/org-answer-ratings"), None);
    assert_eq!(status, 404);
    let (status, cleared) = put(&mut c, "1", json!({ "audience": "organization", "rating": "none", "expectedVersion": 2 }));
    assert_eq!((status, cleared["rating"].as_str(), cleared["version"].as_i64()), (200, Some("none"), Some(3)));

    // Delete: events and key copies go; the id then takes no event and no key; a repeat still works.
    let (status, gone) = c.call("delete", "/v1/threads/{threadId}", &tp, None);
    assert_eq!(status, 200);
    assert_eq!(gone, json!({ "threadId": t.id, "deleted": true, "eventsDeleted": 2, "keysDeleted": 1 }));
    let (status, _) = c.call("get", "/v1/threads/{threadId}", &tp, None);
    assert_eq!(status, 404);
    let (_, list) = c.call("get", "/v1/threads", "/v1/threads", None);
    assert_eq!(list["threads"], json!([]));
    let (status, body) = c.call("post", "/v1/threads/{threadId}/events", &format!("{tp}/events"), Some(json!({ "events": [event(&t, 0, "running")] })));
    assert_eq!((status, body["error"]["code"].as_str()), (410, Some("thread_deleted")));
    let locked = t.content.lock_for(&t.id, &device.0, &device.1.encryption_key()).unwrap();
    let sig = device.1.sign(&e2e::thread_key_message(&t.id, 0, &device.0, &locked).unwrap());
    let (status, _) = c.call(
        "put",
        "/v1/threads/{threadId}/keys",
        &format!("{tp}/keys"),
        Some(json!({ "keyVersion": 1, "senderDeviceId": device.0, "keys": [{ "deviceId": device.0, "lockedKey": B64.encode(&locked), "signature": B64.encode(sig) }] })),
    );
    assert_eq!(status, 410);
    let (status, again) = c.call("delete", "/v1/threads/{threadId}", &tp, None);
    assert_eq!((status, again["eventsDeleted"].as_i64(), again["keysDeleted"].as_i64()), (200, Some(0), Some(0)));
    let (status, _) = c.call("put", "/v1/threads/{threadId}/private", &format!("{tp}/private"), Some(json!({ "private": true })));
    assert_eq!(status, 410);
    let (status, _) = c.call("get", "/v1/threads/{threadId}/answer-ratings", &rp, None);
    assert_eq!(status, 410);
    let (status, _) = c.call("delete", "/v1/threads/{threadId}", &unknown, None);
    assert_eq!(status, 404);

    // A thread with key copies and no event yet can be deleted too.
    let keys_only = thread(&mut c, &device);
    let (status, gone) = c.call("delete", "/v1/threads/{threadId}", &format!("/v1/threads/{}", keys_only.id), None);
    assert_eq!((status, gone["eventsDeleted"].as_i64(), gone["keysDeleted"].as_i64()), (200, Some(0), Some(1)));

    // Signed out: refused.
    c.token = None;
    for (m, tpl, p) in [
        ("delete", "/v1/threads/{threadId}", tp.clone()),
        ("put", "/v1/threads/{threadId}/follow", format!("{tp}/follow")),
        ("get", "/v1/threads/{threadId}/answer-ratings", rp.clone()),
        ("get", "/v1/threads/{threadId}/stream", format!("{tp}/stream")),
    ] {
        assert_eq!(c.call(m, tpl, &p, None).0, 401);
    }
    assert_conforms(&c);
}

/// Reads a server-sent event stream on a thread of its own and hands over `(event, data)` pairs.
fn listen(c: &Checker, path: &str, token: &str) -> mpsc::Receiver<(String, Value)> {
    let resp = c.http.get(format!("{}{path}", c.base)).bearer_auth(token).send().expect("open the stream");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut name, mut data) = (None, None);
        for line in BufReader::new(resp).lines() {
            let Ok(line) = line else { break };
            if line.is_empty() {
                if let (Some(n), Some(d)) = (name.take(), data.take()) {
                    if tx.send((n, d)).is_err() {
                        break;
                    }
                }
            } else if let Some(n) = line.strip_prefix("event:") {
                name = Some(n.trim().to_string());
            } else if let Some(d) = line.strip_prefix("data:") {
                data = serde_json::from_str(d.trim()).ok();
            }
        }
    });
    rx
}

fn next(rx: &mpsc::Receiver<(String, Value)>) -> (String, Value) {
    rx.recv_timeout(Duration::from_secs(5)).expect("a stream event")
}

#[test]
fn stream_relays_new_events_presence_and_deletion() {
    let (_srv, mut c) = common::start(18854);
    let token = c.token.clone().unwrap();
    let device = common::device(&mut c, "laptop");
    let t = thread(&mut c, &device);
    let tp = format!("/v1/threads/{}", t.id);

    // Malformed requests, and threads that are not there.
    for q in ["after=-2", "after=x", "commands=maybe"] {
        let (status, _) = c.call("get", "/v1/threads/{threadId}/stream", &format!("{tp}/stream?{q}"), None);
        assert_eq!(status, 400, "{q}");
    }
    let unknown = format!("/v1/threads/{}", uuid::Uuid::new_v4().hyphenated());
    let (status, _) = c.call("get", "/v1/threads/{threadId}/stream", &format!("{unknown}/stream"), None);
    assert_eq!(status, 404);
    let (status, _) = c.call("post", "/v1/threads/{threadId}/presence", &format!("{unknown}/presence"), Some(json!({ "client": "w1" })));
    assert_eq!(status, 404);
    for bad in [json!({}), json!({ "client": "" }), json!({ "client": "a b" }), json!({ "client": "w", "seq": -1 }), json!({ "client": "w", "leave": 1 }), json!({ "client": "w", "x": 1 })] {
        let (status, _) = c.call("post", "/v1/threads/{threadId}/presence", &format!("{tp}/presence"), Some(bad));
        assert_eq!(status, 400);
    }
    // No one listening: presence is still accepted (and dropped).
    let (status, _) = c.call("post", "/v1/threads/{threadId}/presence", &format!("{tp}/presence"), Some(json!({ "client": "w1", "seq": null })));
    assert_eq!(status, 204);

    // Events already held come at once; a reconnect with `after` misses nothing.
    assert_eq!(append(&mut c, &t, vec![event(&t, 0, "running"), event(&t, 1, "running")]), 200);
    c.check("get", "/v1/threads/{threadId}/stream", 200, &Value::Null);
    let rx = listen(&c, &format!("{tp}/stream?after=-1"), &token);
    assert_eq!(next(&rx), ("thread".to_string(), json!({ "threadId": t.id, "lastSeq": 1 })));
    let caught_up = listen(&c, &format!("{tp}/stream?after=1"), &token);

    // Presence is relayed to every watcher, naming the poster.
    let (status, _) = c.call("post", "/v1/threads/{threadId}/presence", &format!("{tp}/presence"), Some(json!({ "client": "phone-1", "seq": 1 })));
    assert_eq!(status, 204);
    let want = json!({ "threadId": t.id, "from": { "userId": "local-user" }, "client": "phone-1", "seq": 1, "leave": false });
    assert_eq!(next(&rx), ("presence".to_string(), want.clone()));
    assert_eq!(next(&caught_up), ("presence".to_string(), want), "a caught-up watcher hears no `thread` first");
    c.call("post", "/v1/threads/{threadId}/presence", &format!("{tp}/presence"), Some(json!({ "client": "phone-1", "seq": 1, "leave": true })));
    let (name, left) = next(&rx);
    assert_eq!((name.as_str(), &left["seq"], &left["leave"]), ("presence", &Value::Null, &json!(true)));

    // A new event.
    assert_eq!(append(&mut c, &t, vec![event(&t, 2, "completed")]), 200);
    assert_eq!(next(&rx), ("thread".to_string(), json!({ "threadId": t.id, "lastSeq": 2 })));

    // Deletion is the last event; then the stream ends, and the thread is gone for new streams.
    c.call("delete", "/v1/threads/{threadId}", &tp, None);
    assert_eq!(next(&rx), ("deleted".to_string(), json!({ "threadId": t.id })));
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)), Err(mpsc::RecvTimeoutError::Disconnected)), "the stream ends");
    let (status, body) = c.call("get", "/v1/threads/{threadId}/stream", &format!("{tp}/stream"), None);
    assert_eq!((status, body["error"]["code"].as_str()), (410, Some("thread_deleted")));
    let (status, _) = c.call("post", "/v1/threads/{threadId}/presence", &format!("{tp}/presence"), Some(json!({ "client": "w1" })));
    assert_eq!(status, 404);
    assert_conforms(&c);
}

#[test]
fn a_revoked_token_ends_its_streams() {
    let (_srv, mut c) = common::start(18855);
    let device = common::device(&mut c, "laptop");
    let t = thread(&mut c, &device);
    assert_eq!(append(&mut c, &t, vec![event(&t, 0, "running")]), 200);
    let (_, key) = c.call("post", "/v1/auth/tokens", "/v1/auth/tokens", Some(json!({ "label": "watcher" })));
    let rx = listen(&c, &format!("/v1/threads/{}/stream", t.id), key["token"].as_str().unwrap());
    assert_eq!(next(&rx).0, "thread");
    let (status, _) = c.call("delete", "/v1/auth/tokens/{id}", &format!("/v1/auth/tokens/{}", key["id"].as_str().unwrap()), None);
    assert_eq!(status, 200);
    assert!(matches!(rx.recv_timeout(Duration::from_secs(5)), Err(mpsc::RecvTimeoutError::Disconnected)), "the stream ends");

    // At most 16 live streams per person.
    let token = c.token.clone().unwrap();
    let open: Vec<_> = (0..16).map(|_| listen(&c, &format!("/v1/threads/{}/stream?after=0", t.id), &token)).collect();
    let (status, body) = c.call("get", "/v1/threads/{threadId}/stream", &format!("/v1/threads/{}/stream", t.id), None);
    assert_eq!((status, body["error"]["code"].as_str()), (429, Some("thread_events_per_person")));
    drop(open);
    assert_conforms(&c);
}
