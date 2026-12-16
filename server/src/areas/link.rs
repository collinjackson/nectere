//! Device link v1: the blind switchboard between a phone and one of its person's computers.
//!
//! Contract area "Nexus Gateway › Computers". This module owns these operations:
//!
//! - `GET /v1/computers/{computerId}/link/host` (WebSocket): the computer's control connection
//! - `GET /v1/computers/{computerId}/link/host/streams/{stream}` (WebSocket): its leg of one stream
//! - `GET /v1/computers/{computerId}/link/connect` (WebSocket): a phone's leg
//! - `GET /v1/computers/connected`: the caller's computers whose link host is connected
//!
//! The bytes on a stream are the phone's and the computer's own end-to-end encrypted link. The
//! server passes each text and binary frame, and the close, on as it came: it never parses, logs or
//! stores a frame. What it checks is who is on each leg. Every dial carries the person's token and
//! the device's Ed25519 proof over `nexus-link-gateway-v1\n<role>\n<gatewayOrigin>\n<computerId>\n
//! <deviceId>\n<issuedAt>`, within 60 seconds of our clock. A host leg's device must be the
//! computer's runner device (its signed presence names it); a phone's must be one of the person's
//! trusted devices. The server pings every leg every 20 seconds and checks the token and the device
//! again each time: when either no longer holds, it closes with 1008. A leg quiet for 45 seconds is
//! closed. A computer has at most 8 streams, open or waiting; a host that does not open its side of
//! a stream within 10 seconds leaves the phone's leg closed with 1013. A new host connection
//! replaces the old one, which closes with 1000 `replaced`.
//!
//! Upstream's design note: nexus-xyz/nexus `crates/nexus-workbench/src/session_sync/LINK.md`.

use crate::{api_error, bearer, key32, store, unauthenticated, App};
use axum::{
    extract::{
        ws::{rejection::WebSocketUpgradeRejection, CloseFrame, Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::Engine;
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};

const PRESENCE: &str = "computers.presence";
/// Streams per computer, open or waiting.
const MAX_STREAMS: usize = 8;
/// The largest frame, and message, either side may send.
const MAX_FRAME: usize = 16 << 20;
/// How far `issuedAt` may be from our clock.
const PROOF_WINDOW_MS: i64 = 60_000;
/// What a phone told `computer_offline` waits before it tries again.
const RETRY_AFTER_S: &str = "5";

/// The timings, from the contract. Tests shorten them with `NECTERE_LINK_PING_MS`,
/// `NECTERE_LINK_QUIET_MS` and `NECTERE_LINK_OPEN_MS`.
struct Timings {
    ping: Duration,
    quiet: Duration,
    open: Duration,
}

fn timings() -> &'static Timings {
    static T: OnceLock<Timings> = OnceLock::new();
    T.get_or_init(|| {
        let ms = |name: &str, default: u64| {
            Duration::from_millis(std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default))
        };
        Timings {
            ping: ms("NECTERE_LINK_PING_MS", 20_000),
            quiet: ms("NECTERE_LINK_QUIET_MS", 45_000),
            open: ms("NECTERE_LINK_OPEN_MS", 10_000),
        }
    })
}

pub fn routes() -> Router<App> {
    Router::new()
        .route("/v1/computers/connected", get(connected))
        .route("/v1/computers/:id/link/host", get(host))
        .route("/v1/computers/:id/link/host/streams/:stream", get(host_stream))
        .route("/v1/computers/:id/link/connect", get(connect))
}

// ---------------------------------------------------------------------------------------------
// The switchboard

/// What the switchboard tells a host's control connection.
enum Control {
    /// A phone waits on `stream`: send the host an `open` frame.
    Open { stream: String, device: String },
    /// Another host connection took over.
    Replaced,
}

struct Host {
    generation: u64,
    since: String,
    tx: mpsc::UnboundedSender<Control>,
}

#[derive(Default)]
struct Computer {
    host: Option<Host>,
    /// Streams open or waiting.
    streams: usize,
    /// A phone's leg waiting for the host's, by stream id.
    waiting: HashMap<String, oneshot::Sender<(WebSocket, Leg)>>,
}

/// (account id, computer id) -> its link state.
fn board() -> &'static Mutex<HashMap<(String, String), Computer>> {
    static B: OnceLock<Mutex<HashMap<(String, String), Computer>>> = OnceLock::new();
    B.get_or_init(Default::default)
}

fn next_generation() -> u64 {
    static G: AtomicU64 = AtomicU64::new(1);
    G.fetch_add(1, Ordering::Relaxed)
}

/// Whether `computer` of `account` has a link host connected now.
#[allow(dead_code)]
pub(crate) fn is_connected(account: &str, computer: &str) -> bool {
    board().lock().unwrap().get(&(account.to_string(), computer.to_string())).is_some_and(|c| c.host.is_some())
}

/// One stream's place in its computer's count; dropping it gives the place back, and forgets the
/// phone's wait if it is still there.
struct Slot {
    key: (String, String),
    stream: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut b = board().lock().unwrap();
        if let Some(c) = b.get_mut(&self.key) {
            c.streams = c.streams.saturating_sub(1);
            c.waiting.remove(&self.stream);
            if c.host.is_none() && c.streams == 0 {
                b.remove(&self.key);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Checks

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Host,
    Connect,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Host => "host",
            Role::Connect => "connect",
        }
    }
}

/// Who is on a leg, kept to check again at each ping.
#[derive(Clone)]
struct Leg {
    account: String,
    token_hash: String,
    computer: String,
    device: String,
    role: Role,
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or_default()
}

fn rfc3339_now() -> String {
    humantime::format_rfc3339_seconds(SystemTime::now()).to_string()
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

fn is_device_header(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_stream_id(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A URL's origin as the clients compute it: lower-case scheme and host, the port only when it is
/// not the scheme's default.
fn origin(base: &str) -> String {
    let base = base.trim();
    let Some((scheme, rest)) = base.split_once("://") else {
        return base.trim_end_matches('/').to_ascii_lowercase();
    };
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = match host_port.strip_prefix('[') {
        Some(inner) => match inner.split_once(']') {
            Some((addr, after)) => (format!("[{addr}]"), after.strip_prefix(':').unwrap_or_default().to_string()),
            None => (host_port.to_string(), String::new()),
        },
        None => match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (host_port.to_string(), String::new()),
        },
    };
    let host = host.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" | "wss" => "443",
        "http" | "ws" => "80",
        _ => "",
    };
    if port.is_empty() || port == default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// The origins a client may have used to reach us: the public URL, or the `Host` it dialled (a
/// proxy or a container may use another name), with the scheme a proxy names or either one.
fn our_origins(app: &App, headers: &HeaderMap) -> Vec<String> {
    let mut out = vec![origin(&app.base)];
    if let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) {
        let proto = headers.get("x-forwarded-proto").and_then(|h| h.to_str().ok());
        let schemes: &[&str] = match proto {
            Some("https") => &["https"],
            Some("http") => &["http"],
            _ => &["http", "https"],
        };
        for s in schemes {
            let o = origin(&format!("{s}://{host}"));
            if !out.contains(&o) {
                out.push(o);
            }
        }
    }
    out
}

fn proof_message(role: Role, gateway: &str, computer: &str, device: &str, issued_at: &str) -> String {
    format!("nexus-link-gateway-v1\n{}\n{gateway}\n{computer}\n{device}\n{issued_at}", role.name())
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// The checks before an upgrade, in the contract's order; the leg's identity, or the refusal.
fn admit(app: &App, headers: &HeaderMap, computer: &str, role: Role) -> Result<Leg, Response> {
    let token = bearer(headers).ok_or_else(unauthenticated)?;
    let token_hash = store::token_hash(token);
    let Some(account) = app.world.registry.lock().unwrap().account_of(&token_hash).map(str::to_string) else {
        return Err(unauthenticated());
    };
    let (Some(device), Some(issued_at), Some(proof)) = (
        header_str(headers, "x-nexus-device-id"),
        header_str(headers, "x-nexus-link-issued-at"),
        header_str(headers, "x-nexus-link-proof"),
    ) else {
        return Err(api_error(StatusCode::BAD_REQUEST, "link_proof_required", "the device id, proof and issuedAt headers are required"));
    };
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid_link_proof", "the link proof headers are malformed");
    if !is_device_header(device) {
        return Err(invalid());
    }
    let signature = base64::engine::general_purpose::STANDARD.decode(proof).map_err(|_| invalid())?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| invalid())?;
    let at = humantime::parse_rfc3339(issued_at).or_else(|_| humantime::parse_rfc3339_weak(issued_at)).map_err(|_| invalid())?;
    let at_ms = at.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).map_err(|_| invalid())?;
    if !is_uuid(computer) {
        return Err(api_error(StatusCode::NOT_FOUND, "computer_not_found", "no such computer"));
    }

    let store = app.world.store(&account).ok_or_else(unauthenticated)?;
    let s = store.lock().unwrap();
    let Some(d) = s.devices.iter().find(|d| d["id"] == device) else {
        return Err(api_error(StatusCode::NOT_FOUND, "device_not_found", "no such device"));
    };
    if d["state"] != "trusted" || !d["revokedAt"].is_null() {
        return Err(api_error(StatusCode::CONFLICT, "device_not_trusted", "the device is pending or revoked"));
    }
    if (at_ms - now_ms()).abs() > PROOF_WINDOW_MS {
        return Err(api_error(StatusCode::CONFLICT, "link_proof_stale", "issuedAt is more than 60 seconds from the server's clock"));
    }
    let Some(key) = key32(d["signingKey"].as_str()) else {
        return Err(api_error(StatusCode::FORBIDDEN, "invalid_signature", "the device has no signing key"));
    };
    let verified = our_origins(app, headers)
        .iter()
        .any(|o| nectere_crypto::e2e::verify(&key, &proof_message(role, o, computer, device, issued_at), &signature));
    if !verified {
        return Err(api_error(StatusCode::FORBIDDEN, "invalid_signature", "the link proof does not verify"));
    }
    let Some(presence) = s.doc_get(PRESENCE, computer) else {
        return Err(api_error(StatusCode::NOT_FOUND, "computer_not_found", "no such computer"));
    };
    if role == Role::Host && presence["runnerDeviceId"] != device {
        return Err(api_error(StatusCode::FORBIDDEN, "not_runner_device", "the device is not the computer's runner device"));
    }
    Ok(Leg { account, token_hash, computer: computer.to_string(), device: device.to_string(), role })
}

/// Whether a leg's token and device still hold (checked at each ping).
fn still_holds(app: &App, leg: &Leg) -> bool {
    if app.world.registry.lock().unwrap().account_of(&leg.token_hash) != Some(leg.account.as_str()) {
        return false;
    }
    let Some(store) = app.world.store(&leg.account) else {
        return false;
    };
    let s = store.lock().unwrap();
    let trusted = s.devices.iter().any(|d| d["id"] == leg.device.as_str() && d["state"] == "trusted" && d["revokedAt"].is_null());
    let runner = leg.role == Role::Connect
        || s.doc_get(PRESENCE, &leg.computer).is_some_and(|p| p["runnerDeviceId"] == leg.device.as_str());
    trusted && runner
}

fn upgrade(ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Result<WebSocketUpgrade, Response> {
    ws.map(|w| w.max_message_size(MAX_FRAME).max_frame_size(MAX_FRAME))
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "websocket_required", "this route takes a WebSocket upgrade"))
}

/// The token first (401), then the upgrade (400 `websocket_required`), then the proof.
fn gate(
    app: &App,
    headers: &HeaderMap,
    computer: &str,
    role: Role,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<(Leg, WebSocketUpgrade), Response> {
    let signed_in = bearer(headers).is_some_and(|t| app.world.registry.lock().unwrap().account_of(&store::token_hash(t)).is_some());
    if !signed_in {
        return Err(unauthenticated());
    }
    let ws = upgrade(ws)?;
    Ok((admit(app, headers, computer, role)?, ws))
}

fn close(code: u16, reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame { code, reason: reason.into() }))
}

// ---------------------------------------------------------------------------------------------
// Routes

/// `GET /v1/computers/connected` — the caller's computers with a link host connected, oldest first.
async fn connected(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(account) = bearer(&headers)
        .and_then(|t| app.world.registry.lock().unwrap().account_of(&store::token_hash(t)).map(str::to_string))
    else {
        return unauthenticated();
    };
    let mut list: Vec<(String, String)> = board()
        .lock()
        .unwrap()
        .iter()
        .filter(|((a, _), c)| *a == account && c.host.is_some())
        .map(|((_, id), c)| (c.host.as_ref().map(|h| h.since.clone()).unwrap_or_default(), id.clone()))
        .collect();
    list.sort();
    let computers: Vec<_> = list.into_iter().map(|(since, id)| json!({ "computerId": id, "since": since })).collect();
    Json(json!({ "computers": computers })).into_response()
}

/// `GET /v1/computers/{computerId}/link/host` — the computer's control connection.
async fn host(
    State(app): State<App>,
    Path(computer): Path<String>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let (leg, ws) = match gate(&app, &headers, &computer, Role::Host, ws) {
        Ok(v) => v,
        Err(r) => return r,
    };
    ws.on_upgrade(move |socket| run_host(app, leg, socket))
}

async fn run_host(app: App, leg: Leg, mut socket: WebSocket) {
    let key = (leg.account.clone(), leg.computer.clone());
    let generation = next_generation();
    let (tx, mut rx) = mpsc::unbounded_channel();
    {
        let mut b = board().lock().unwrap();
        let c = b.entry(key.clone()).or_default();
        if let Some(old) = c.host.replace(Host { generation, since: rfc3339_now(), tx }) {
            let _ = old.tx.send(Control::Replaced);
        }
    }
    let t = timings();
    let mut pings = tokio::time::interval_at(tokio::time::Instant::now() + t.ping, t.ping);
    let quiet = tokio::time::sleep(t.quiet);
    tokio::pin!(quiet);
    loop {
        tokio::select! {
            ctl = rx.recv() => match ctl {
                Some(Control::Open { stream, device }) => {
                    let frame = json!({ "type": "open", "stream": stream, "device": device }).to_string();
                    if socket.send(Message::Text(frame)).await.is_err() {
                        break;
                    }
                }
                Some(Control::Replaced) => {
                    let _ = socket.send(close(1000, "replaced")).await;
                    break;
                }
                None => break,
            },
            _ = pings.tick() => {
                if !still_holds(&app, &leg) {
                    let _ = socket.send(close(1008, "access ended")).await;
                    break;
                }
                if socket.send(Message::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
            () = &mut quiet => {
                let _ = socket.send(close(1001, "quiet")).await;
                break;
            }
            frame = socket.recv() => match frame {
                // The host sends nothing but pings; any frame shows it is there.
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => quiet.as_mut().reset(tokio::time::Instant::now() + t.quiet),
            },
        }
    }
    let mut b = board().lock().unwrap();
    if let Some(c) = b.get_mut(&key) {
        if c.host.as_ref().is_some_and(|h| h.generation == generation) {
            c.host = None;
        }
        if c.host.is_none() && c.streams == 0 {
            b.remove(&key);
        }
    }
}

/// `GET /v1/computers/{computerId}/link/connect` — a phone's leg. The host is asked to open its
/// side; the two are joined when it does.
async fn connect(
    State(app): State<App>,
    Path(computer): Path<String>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let (leg, ws) = match gate(&app, &headers, &computer, Role::Connect, ws) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let key = (leg.account.clone(), leg.computer.clone());
    let stream = format!("st_{}", uuid::Uuid::new_v4().simple());
    let (tx, rx) = oneshot::channel();
    let slot = {
        let mut b = board().lock().unwrap();
        let c = b.entry(key.clone()).or_default();
        let Some(host) = c.host.as_ref() else {
            if c.streams == 0 {
                b.remove(&key);
            }
            let mut r = api_error(StatusCode::CONFLICT, "computer_offline", "the computer's link host is not connected");
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_S));
            return r;
        };
        if c.streams >= MAX_STREAMS {
            return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_streams", "the computer has 8 streams open or waiting");
        }
        if host.tx.send(Control::Open { stream: stream.clone(), device: leg.device.clone() }).is_err() {
            let mut r = api_error(StatusCode::CONFLICT, "computer_offline", "the computer's link host is not connected");
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_S));
            return r;
        }
        c.streams += 1;
        c.waiting.insert(stream.clone(), tx);
        Slot { key, stream }
    };
    ws.on_upgrade(move |mut phone| async move {
        let _slot = slot;
        let (host, host_leg) = match tokio::time::timeout(timings().open, rx).await {
            Ok(Ok(joined)) => joined,
            _ => {
                let _ = phone.send(close(1013, "the computer did not answer")).await;
                return;
            }
        };
        pump(app, phone, leg, host, host_leg).await;
    })
}

/// `GET /v1/computers/{computerId}/link/host/streams/{stream}` — the computer's leg of one stream.
async fn host_stream(
    State(app): State<App>,
    Path((computer, stream)): Path<(String, String)>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let (leg, ws) = match gate(&app, &headers, &computer, Role::Host, ws) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let key = (leg.account.clone(), leg.computer.clone());
    let waiter = if is_stream_id(&stream) {
        board().lock().unwrap().get_mut(&key).and_then(|c| c.waiting.remove(&stream))
    } else {
        None
    };
    let Some(waiter) = waiter else {
        return api_error(StatusCode::NOT_FOUND, "no_such_stream", "no phone waits for this stream");
    };
    ws.on_upgrade(move |socket| async move {
        if let Err((mut socket, _)) = waiter.send((socket, leg)) {
            let _ = socket.send(close(1013, "the phone left")).await;
        }
    })
}

/// Joins two legs: each text and binary frame, and the close, goes on unchanged. Pings and pongs
/// are each leg's own.
async fn pump(app: App, mut a: WebSocket, a_leg: Leg, mut b: WebSocket, b_leg: Leg) {
    let t = timings();
    let mut pings = tokio::time::interval_at(tokio::time::Instant::now() + t.ping, t.ping);
    let a_quiet = tokio::time::sleep(t.quiet);
    let b_quiet = tokio::time::sleep(t.quiet);
    tokio::pin!(a_quiet, b_quiet);
    loop {
        tokio::select! {
            frame = a.recv() => {
                a_quiet.as_mut().reset(tokio::time::Instant::now() + t.quiet);
                match frame {
                    Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => if b.send(m).await.is_err() { let _ = a.send(close(1011, "the other leg is gone")).await; break },
                    Some(Ok(m @ Message::Close(_))) => { let _ = b.send(m).await; break }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => { let _ = b.send(close(1001, "the other leg is gone")).await; break }
                }
            }
            frame = b.recv() => {
                b_quiet.as_mut().reset(tokio::time::Instant::now() + t.quiet);
                match frame {
                    Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => if a.send(m).await.is_err() { let _ = b.send(close(1011, "the other leg is gone")).await; break },
                    Some(Ok(m @ Message::Close(_))) => { let _ = a.send(m).await; break }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => { let _ = a.send(close(1001, "the other leg is gone")).await; break }
                }
            }
            _ = pings.tick() => {
                let (a_ok, b_ok) = (still_holds(&app, &a_leg), still_holds(&app, &b_leg));
                if !a_ok || !b_ok {
                    let _ = a.send(close(1008, "access ended")).await;
                    let _ = b.send(close(1008, "access ended")).await;
                    break;
                }
                if a.send(Message::Ping(Vec::new())).await.is_err() || b.send(Message::Ping(Vec::new())).await.is_err() {
                    let _ = a.send(close(1001, "the other leg is gone")).await;
                    let _ = b.send(close(1001, "the other leg is gone")).await;
                    break;
                }
            }
            () = &mut a_quiet => { let _ = a.send(close(1001, "quiet")).await; let _ = b.send(close(1001, "the other leg is gone")).await; break }
            () = &mut b_quiet => { let _ = b.send(close(1001, "quiet")).await; let _ = a.send(close(1001, "the other leg is gone")).await; break }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_match_the_clients() {
        assert_eq!(origin("https://GW.example/"), "https://gw.example");
        assert_eq!(origin("https://gw.example/v1/x?y"), "https://gw.example");
        assert_eq!(origin("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(origin("https://gw.example:443"), "https://gw.example");
        assert_eq!(origin("http://[::1]:80/"), "http://[::1]");
    }

    #[test]
    fn the_proof_text_is_the_clients() {
        assert_eq!(
            proof_message(Role::Host, "https://gw.example", "c1", "dev_mac", "2025-12-04T10:00:00.000Z"),
            "nexus-link-gateway-v1\nhost\nhttps://gw.example\nc1\ndev_mac\n2025-12-04T10:00:00.000Z"
        );
    }
}
