//! Device link v1: the blind relay between a phone and a computer. The host's control connection,
//! a phone's leg and the host's stream leg are joined, and frames pass both ways unchanged; a host
//! that does not answer leaves the phone's leg closed with 1013; a computer holds at most 8 streams;
//! revoking a device closes its legs with 1008; a new host replaces the old one; bad proofs are
//! refused before the upgrade. Timings are shortened with the server's `NECTERE_LINK_*_MS`.

mod common;
use base64::Engine;
use common::{contract, Checker, Server, B64};
use futures_util::{SinkExt, StreamExt};
use nectere_crypto::e2e::{self, DeviceKey};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    protocol::{frame::coding::CloseCode, CloseFrame},
    Error as WsError, Message,
};

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const COMPUTER: &str = "0192f3a4-0000-7000-8000-00000000000a";
const PORT: u16 = 18900;

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn rfc3339(ms: i64) -> String {
    let t = std::time::UNIX_EPOCH + Duration::from_millis(ms as u64);
    humantime::format_rfc3339_millis(t).to_string()
}

fn part(v: &str) -> String {
    format!("{}:{v}", v.len())
}

fn presence(base: &str, runner: (&str, &DeviceKey)) -> Value {
    let now = now_ms();
    let s = json!({ "gateway": base, "tenantId": "local", "personId": "local-user" });
    let mut m = "nexus-computer-presence-v1\n".to_string();
    for v in [base, "local", "local-user", COMPUTER, runner.0, "Mac", "1", &now.to_string(), &(now + 45_000).to_string(), "true", ""] {
        m.push_str(&part(v));
    }
    json!({
        "version": 1, "scope": s, "computerId": COMPUTER, "runnerDeviceId": runner.0, "name": "Mac",
        "generation": 1, "issuedAt": now, "expiresAt": now + 45_000, "enabled": true,
        "capabilities": [], "signature": B64.encode(runner.1.sign(&m)),
    })
}

struct Dial<'a> {
    base: &'a str,
    token: &'a str,
}

impl Dial<'_> {
    /// The proof headers for `device`, signed by `signer`, as `role`, issued `skew_ms` from now.
    fn request(&self, path: &str, role: &str, device: &str, signer: &DeviceKey, skew_ms: i64) -> tokio_tungstenite::tungstenite::handshake::client::Request {
        let ws = self.base.replacen("http", "ws", 1);
        let mut req = format!("{ws}{path}").into_client_request().unwrap();
        let issued = rfc3339(now_ms() + skew_ms);
        let computer = path.split('/').nth(3).unwrap();
        let msg = format!("nexus-link-gateway-v1\n{role}\n{}\n{computer}\n{device}\n{issued}", self.base);
        let h = req.headers_mut();
        h.insert("authorization", format!("Bearer {}", self.token).parse().unwrap());
        h.insert("x-nexus-device-id", device.parse().unwrap());
        h.insert("x-nexus-link-issued-at", issued.parse().unwrap());
        h.insert("x-nexus-link-proof", base64::engine::general_purpose::STANDARD.encode(signer.sign(&msg)).parse().unwrap());
        req
    }

    async fn open(&self, path: &str, role: &str, device: &str, signer: &DeviceKey) -> Result<Ws, (u16, String)> {
        self.open_req(self.request(path, role, device, signer, 0)).await
    }

    async fn open_req(&self, req: tokio_tungstenite::tungstenite::handshake::client::Request) -> Result<Ws, (u16, String)> {
        match tokio_tungstenite::connect_async(req).await {
            Ok((ws, _)) => Ok(ws),
            Err(WsError::Http(resp)) => {
                let body: Value = serde_json::from_slice(resp.body().as_deref().unwrap_or_default()).unwrap_or(Value::Null);
                Err((resp.status().as_u16(), body["error"]["code"].as_str().unwrap_or_default().to_string()))
            }
            Err(e) => panic!("dial: {e}"),
        }
    }
}

/// The next text or binary frame, or the close (code, reason); pings are skipped.
async fn next(ws: &mut Ws) -> Result<Message, (u16, String)> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("a frame within 5 s") {
            Some(Ok(Message::Close(f))) => return Err(f.map(|f| (u16::from(f.code), f.reason.to_string())).unwrap_or((1005, String::new()))),
            Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => return Ok(m),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return Err((1006, String::new())),
        }
    }
}

/// The host's next `open` frame: (stream, phone device).
async fn open_frame(host: &mut Ws) -> (String, String) {
    let Ok(Message::Text(t)) = next(host).await else { panic!("an open frame") };
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["type"], "open");
    (v["stream"].as_str().unwrap().to_string(), v["device"].as_str().unwrap().to_string())
}

#[test]
fn the_link_relays_a_phone_and_its_computer() {
    let base = format!("http://127.0.0.1:{PORT}");
    let _srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", PORT.to_string())
            .env("BIND", "127.0.0.1")
            .env("PUBLIC_URL", &base)
            .env("NECTERE_AUTO_APPROVE", "1")
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .env("NECTERE_LINK_PING_MS", "300")
            .env("NECTERE_LINK_QUIET_MS", "20000")
            .env("NECTERE_LINK_OPEN_MS", "700")
            .env("NECTERE_RATE_LIMIT", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn nectere-server"),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut c = Checker { spec: contract(), http, base: base.clone(), token: None, failures: vec![], checked: 0 };
    c.token = Some(common::sign_in(&mut c));
    let token = c.token.clone().unwrap();

    // The computer's runner device is trusted first; the phone is approved by it.
    let (mac, kmac) = common::device(&mut c, "mac");
    let (phone, kphone) = common::device(&mut c, "phone");
    common::approve(&mut c, (&mac, &kmac), &phone, &kphone);
    let (st, _) = c.call("put", "/v1/computers/{computerId}/presence", &format!("/v1/computers/{COMPUTER}/presence"), Some(presence(&base, (&mac, &kmac))));
    assert_eq!(st, 200);

    let (st, list) = c.call("get", "/v1/computers/connected", "/v1/computers/connected", None);
    assert_eq!((st, &list), (200, &json!({ "computers": [] })));

    // Not a WebSocket upgrade.
    let plain = c.http.get(format!("{base}/v1/computers/{COMPUTER}/link/connect")).bearer_auth(&token).send().unwrap();
    assert_eq!(plain.status().as_u16(), 400);
    assert_eq!(plain.json::<Value>().unwrap()["error"]["code"], "websocket_required");

    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = Dial { base: &base, token: &token };
    let host_path = format!("/v1/computers/{COMPUTER}/link/host");
    let connect_path = format!("/v1/computers/{COMPUTER}/link/connect");

    let refused = rt.block_on(async {
        let mut out = vec![];
        // No host yet.
        out.push(d.open(&connect_path, "connect", &phone, &kphone).await.err());
        // The phone's device as a host; a proof signed by another key; the role of another route;
        // a stale proof; no proof; another person's (unknown) computer; no token.
        out.push(d.open(&host_path, "host", &phone, &kphone).await.err());
        out.push(d.open(&host_path, "host", &mac, &kphone).await.err());
        out.push(d.open(&host_path, "connect", &mac, &kmac).await.err());
        out.push(d.open_req(d.request(&host_path, "host", &mac, &kmac, -120_000)).await.err());
        let mut bare = format!("{}{host_path}", base.replacen("http", "ws", 1)).into_client_request().unwrap();
        bare.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
        out.push(d.open_req(bare).await.err());
        let other = "/v1/computers/0192f3a4-0000-7000-8000-0000000000ff/link/host";
        out.push(d.open(other, "host", &mac, &kmac).await.err());
        out.push(Dial { base: &base, token: "nope" }.open(&host_path, "host", &mac, &kmac).await.err());
        out
    });
    let want: Vec<Option<(u16, String)>> = [
        (409, "computer_offline"),
        (403, "not_runner_device"),
        (403, "invalid_signature"),
        (403, "invalid_signature"),
        (409, "link_proof_stale"),
        (400, "link_proof_required"),
        (404, "computer_not_found"),
        (401, "unauthenticated"),
    ]
    .iter()
    .map(|(s, c)| Some((*s, c.to_string())))
    .collect();
    assert_eq!(refused, want);

    // The host connects; the computer is listed as connected.
    let mut host = rt.block_on(d.open(&host_path, "host", &mac, &kmac)).expect("host");
    let (st, list) = c.call("get", "/v1/computers/connected", "/v1/computers/connected", None);
    assert_eq!(st, 200);
    assert_eq!(list["computers"][0]["computerId"], COMPUTER);
    assert!(list["computers"][0]["since"].is_string());

    let mut legs = rt.block_on(async {
        // A phone connects; the host is asked to open the stream, naming the phone.
        let mut p = d.open(&connect_path, "connect", &phone, &kphone).await.expect("phone leg");
        let (stream, device) = open_frame(&mut host).await;
        assert_eq!(device, phone);
        let mut h = d.open(&format!("{host_path}/streams/{stream}"), "host", &mac, &kmac).await.expect("host leg");
        // The same stream cannot be joined twice; an unknown one is refused.
        assert_eq!(d.open(&format!("{host_path}/streams/{stream}"), "host", &mac, &kmac).await.err(), Some((404, "no_such_stream".into())));

        // Frames pass both ways unchanged.
        let blob: Vec<u8> = (0..70_000u32).map(|i| (i * 7) as u8).collect();
        p.send(Message::Binary(blob.clone())).await.unwrap();
        assert_eq!(next(&mut h).await, Ok(Message::Binary(blob.clone())));
        h.send(Message::Text("from the computer".into())).await.unwrap();
        assert_eq!(next(&mut p).await, Ok(Message::Text("from the computer".into())));
        h.send(Message::Binary(vec![])).await.unwrap();
        assert_eq!(next(&mut p).await, Ok(Message::Binary(vec![])));
        // A close goes on as it came.
        p.send(Message::Close(Some(CloseFrame { code: CloseCode::Library(4001), reason: "bye".into() }))).await.unwrap();
        assert_eq!(next(&mut h).await, Err((4001, "bye".into())));

        // A host that never opens its side: the phone's leg closes with 1013.
        let mut p = d.open(&connect_path, "connect", &phone, &kphone).await.expect("phone leg");
        let _ = open_frame(&mut host).await;
        assert_eq!(next(&mut p).await.err().map(|e| e.0), Some(1013));

        // At most 8 streams, open or waiting.
        let mut legs = vec![];
        for _ in 0..8 {
            let p = d.open(&connect_path, "connect", &phone, &kphone).await.expect("phone leg");
            let (stream, _) = open_frame(&mut host).await;
            let h = d.open(&format!("{host_path}/streams/{stream}"), "host", &mac, &kmac).await.expect("host leg");
            legs.push((p, h));
        }
        assert_eq!(d.open(&connect_path, "connect", &phone, &kphone).await.err(), Some((429, "too_many_streams".into())));
        let (mut p0, mut h0) = legs.remove(0);
        p0.close(None).await.unwrap();
        let _ = next(&mut h0).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let extra = d.open(&connect_path, "connect", &phone, &kphone).await.expect("a ninth after one closed");
        let _ = open_frame(&mut host).await;
        drop(extra);
        legs
    });

    // Revoking the phone ends its legs with 1008 at the next ping.
    let msg = e2e::revocation_message(&phone).unwrap();
    let (st, _) = c.call("post", "/v1/devices/{id}/revoke", &format!("/v1/devices/{phone}/revoke"), Some(json!({ "revokerDeviceId": mac, "signature": B64.encode(kmac.sign(&msg)) })));
    assert_eq!(st, 200);
    rt.block_on(async {
        // The cap test's legs are still joined; each pair now closes with 1008.
        for (p, h) in legs.iter_mut() {
            assert_eq!(next(p).await.err().map(|e| e.0), Some(1008));
            assert_eq!(next(h).await.err().map(|e| e.0), Some(1008));
        }
    });

    rt.block_on(async {
        // A second host connection replaces the first, which closes with 1000 `replaced`.
        let _second = d.open(&host_path, "host", &mac, &kmac).await.expect("second host");
        assert_eq!(next(&mut host).await, Err((1000, "replaced".into())));
        // A revoked phone is refused before the upgrade.
        assert_eq!(d.open(&connect_path, "connect", &phone, &kphone).await.err(), Some((409, "device_not_trusted".into())));
    });
    common::assert_conforms(&c);
}

#[test]
fn revoking_a_device_closes_its_legs_with_1008() {
    let port = PORT + 1;
    let base = format!("http://127.0.0.1:{port}");
    let _srv = Server(
        Command::new(env!("CARGO_BIN_EXE_nectere-server"))
            .env("NECTERE_DATA", ":memory:")
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .env("PUBLIC_URL", &base)
            .env("NECTERE_AUTO_APPROVE", "1")
            .env("NECTERE_WEB_DIR", "/nonexistent")
            .env("NECTERE_LINK_PING_MS", "300")
            .env("NECTERE_LINK_QUIET_MS", "20000")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn nectere-server"),
    );
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut c = Checker { spec: contract(), http, base: base.clone(), token: None, failures: vec![], checked: 0 };
    c.token = Some(common::sign_in(&mut c));
    let token = c.token.clone().unwrap();
    let (mac, kmac) = common::device(&mut c, "mac");
    let (phone, kphone) = common::device(&mut c, "phone");
    common::approve(&mut c, (&mac, &kmac), &phone, &kphone);
    c.call("put", "/v1/computers/{computerId}/presence", &format!("/v1/computers/{COMPUTER}/presence"), Some(presence(&base, (&mac, &kmac))));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = Dial { base: &base, token: &token };
    let host_path = format!("/v1/computers/{COMPUTER}/link/host");
    let (mut host, mut p, mut h) = rt.block_on(async {
        let mut host = d.open(&host_path, "host", &mac, &kmac).await.expect("host");
        let p = d.open(&format!("/v1/computers/{COMPUTER}/link/connect"), "connect", &phone, &kphone).await.expect("phone");
        let (stream, _) = open_frame(&mut host).await;
        let h = d.open(&format!("{host_path}/streams/{stream}"), "host", &mac, &kmac).await.expect("host leg");
        (host, p, h)
    });
    let msg = e2e::revocation_message(&phone).unwrap();
    let (st, _) = c.call("post", "/v1/devices/{id}/revoke", &format!("/v1/devices/{phone}/revoke"), Some(json!({ "revokerDeviceId": mac, "signature": B64.encode(kmac.sign(&msg)) })));
    assert_eq!(st, 200);
    rt.block_on(async {
        assert_eq!(next(&mut p).await.err().map(|e| e.0), Some(1008));
        assert_eq!(next(&mut h).await.err().map(|e| e.0), Some(1008));
        // The host's own device is still trusted: its control connection stays up.
        host.send(Message::Ping(vec![])).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(800), next(&mut host)).await.is_err(), "the host stays connected");
    });

    // Signing the token out ends the host's control connection too.
    let (st, _) = c.call("post", "/v1/auth/logout", "/v1/auth/logout", None);
    assert_eq!(st, 200);
    rt.block_on(async {
        assert_eq!(next(&mut host).await.err().map(|e| e.0), Some(1008));
    });
}
