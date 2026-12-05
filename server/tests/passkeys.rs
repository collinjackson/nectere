//! Passkeys, with a software authenticator standing in for a phone or security key: register one,
//! sign in on `/device` with it; and every refusal (origin, challenge, signature, counter, account).

use base64::Engine;
use ciborium::value::Value as Cbor;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const OWNER_TOKEN: &str = "owner-token-for-tests";

fn sha256(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().to_vec()
}

enum Key {
    P256(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

/// A software authenticator holding one passkey.
struct Authenticator {
    key: Key,
    id: Vec<u8>,
    count: u32,
    user: Option<Vec<u8>>,
}

impl Authenticator {
    fn new(ed: bool) -> Authenticator {
        let rng = ring::rand::SystemRandom::new();
        let key = if ed {
            Key::Ed(Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap())
        } else {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            Key::P256(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap())
        };
        Authenticator { key, id: uuid::Uuid::new_v4().as_bytes().to_vec(), count: 0, user: None }
    }

    fn cose(&self) -> Vec<u8> {
        let i = |n: i64| Cbor::Integer(n.into());
        let map = match &self.key {
            Key::P256(k) => {
                let p = k.public_key().as_ref();
                vec![(i(1), i(2)), (i(3), i(-7)), (i(-1), i(1)), (i(-2), Cbor::Bytes(p[1..33].to_vec())), (i(-3), Cbor::Bytes(p[33..65].to_vec()))]
            }
            Key::Ed(k) => vec![(i(1), i(1)), (i(3), i(-8)), (i(-1), i(6)), (i(-2), Cbor::Bytes(k.public_key().as_ref().to_vec()))],
        };
        let mut out = vec![];
        ciborium::ser::into_writer(&Cbor::Map(map), &mut out).unwrap();
        out
    }

    fn client(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false }).to_string().into_bytes()
    }

    /// Answers `navigator.credentials.create`.
    fn create(&mut self, options: &Value, origin: &str) -> Value {
        let pk = &options["publicKey"];
        self.user = Some(B64.decode(pk["user"]["id"].as_str().unwrap()).unwrap());
        let rp = pk["rp"]["id"].as_str().unwrap();
        let mut auth = sha256(rp.as_bytes());
        auth.push(0x45); // UP | UV | AT
        auth.extend_from_slice(&self.count.to_be_bytes());
        auth.extend_from_slice(&[0u8; 16]);
        auth.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&self.id);
        auth.extend_from_slice(&self.cose());
        let att = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
            (Cbor::Text("authData".into()), Cbor::Bytes(auth)),
        ]);
        let mut att_bytes = vec![];
        ciborium::ser::into_writer(&att, &mut att_bytes).unwrap();
        json!({ "id": B64.encode(&self.id), "type": "public-key", "response": {
            "clientDataJSON": B64.encode(Self::client("webauthn.create", pk["challenge"].as_str().unwrap(), origin)),
            "attestationObject": B64.encode(att_bytes) } })
    }

    /// Answers `navigator.credentials.get`.
    fn get(&mut self, options: &Value, origin: &str) -> Value {
        let pk = &options["publicKey"];
        self.count += 1;
        let mut auth = sha256(pk["rpId"].as_str().unwrap().as_bytes());
        auth.push(0x05); // UP | UV
        auth.extend_from_slice(&self.count.to_be_bytes());
        let client = Self::client("webauthn.get", pk["challenge"].as_str().unwrap(), origin);
        let signed = [&auth[..], &sha256(&client)].concat();
        let sig = match &self.key {
            Key::P256(k) => k.sign(&ring::rand::SystemRandom::new(), &signed).unwrap().as_ref().to_vec(),
            Key::Ed(k) => k.sign(&signed).as_ref().to_vec(),
        };
        json!({ "id": B64.encode(&self.id), "type": "public-key", "response": {
            "clientDataJSON": B64.encode(client), "authenticatorData": B64.encode(auth),
            "signature": B64.encode(sig), "userHandle": self.user.as_ref().map(|u| B64.encode(u)) } })
    }
}

struct Server {
    child: Child,
    base: String,
    origin: String,
    http: reqwest::blocking::Client,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(port: u16, public: &str) -> Server {
    let child = Command::new(env!("CARGO_BIN_EXE_nectere-server"))
        .env("NECTERE_DATA", ":memory:")
        .env("PORT", port.to_string())
        .env("BIND", "127.0.0.1")
        .env("PUBLIC_URL", public)
        .env("NECTERE_OWNER_TOKEN", OWNER_TOKEN)
        .env("NECTERE_WEB_DIR", "/nonexistent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    for _ in 0..200 {
        if http.get(format!("{base}/readyz")).send().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Server { child, base, origin: public.to_string(), http }
}

impl Server {
    fn post(&self, path: &str, token: Option<&str>, body: Value) -> (u16, Value) {
        let mut r = self.http.post(format!("{}{path}", self.base)).json(&body);
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.json().unwrap_or(Value::Null))
    }

    fn start_login(&self) -> (String, String) {
        let (_, da) = self.post("/v1/auth/device", None, json!({}));
        (da["user_code"].as_str().unwrap().into(), da["device_code"].as_str().unwrap().into())
    }

    fn collect(&self, device_code: &str) -> Option<String> {
        let (_, t) = self.post("/v1/auth/token", None, json!({ "device_code": device_code, "grant_type": "urn:ietf:params:oauth:grant-type:device_code" }));
        t["access_token"].as_str().map(String::from)
    }

    fn owner(&self) -> String {
        let (code, dc) = self.start_login();
        let r = self.http.post(format!("{}/device/approve", self.base)).form(&[("user_code", code.as_str()), ("owner_token", OWNER_TOKEN)]).send().unwrap();
        assert_eq!(r.status(), 200);
        self.collect(&dc).unwrap()
    }

    fn register(&self, token: &str, a: &mut Authenticator) -> (u16, Value) {
        let (st, begin) = self.post("/nectere/v1/passkeys/register/begin", Some(token), json!({}));
        assert_eq!(st, 200, "{begin}");
        let cred = a.create(&begin, &self.origin);
        self.post("/nectere/v1/passkeys/register/finish", Some(token), json!({ "challengeId": begin["challengeId"], "name": "Test key", "credential": cred }))
    }

    /// Signs in on /device with the passkey; the account's token, or the refusal.
    fn sign_in(&self, a: &mut Authenticator, tweak: impl FnOnce(&mut Value)) -> Result<String, (u16, Value)> {
        let (code, dc) = self.start_login();
        let (st, begin) = self.post("/device/passkey/begin", None, json!({ "userCode": code }));
        assert_eq!(st, 200, "{begin}");
        let mut cred = a.get(&begin, &self.origin);
        tweak(&mut cred);
        let (st, done) = self.post("/device/passkey/finish", None, json!({ "challengeId": begin["challengeId"], "credential": cred }));
        if st != 200 {
            return Err((st, done));
        }
        Ok(self.collect(&dc).expect("approved"))
    }

    fn whoami(&self, token: &str) -> Value {
        self.http.get(format!("{}/v1/auth/whoami", self.base)).bearer_auth(token).send().unwrap().json().unwrap()
    }
}

#[test]
fn a_passkey_signs_its_account_in() {
    let srv = start(18900, "http://localhost:18900");
    let owner = srv.owner();
    let mut key = Authenticator::new(false);
    let (st, reg) = srv.register(&owner, &mut key);
    assert_eq!(st, 201, "{reg}");
    let list: Value = srv.http.get(format!("{}/nectere/v1/passkeys", srv.base)).bearer_auth(&owner).send().unwrap().json().unwrap();
    assert_eq!(list["passkeys"][0]["name"], "Test key");
    assert!(!list.to_string().contains("publicKey"), "keys are not listed");
    // The same passkey cannot be added twice.
    let mut same = Authenticator { key: Authenticator::new(false).key, id: key.id.clone(), count: 0, user: None };
    assert_eq!(srv.register(&owner, &mut same).0, 409);

    let token = srv.sign_in(&mut key, |_| {}).expect("signed in");
    assert_eq!(srv.whoami(&token)["userId"], "local-user");

    // An Ed25519 passkey works too, for a member invited by the owner.
    let (_, inv) = srv.post("/nectere/v1/invites", Some(&owner), json!({}));
    let url = inv["url"].as_str().unwrap().replace("http://localhost:18900", &srv.base);
    let r = srv.http.post(&url).form(&[("login", "ana"), ("password", "long enough pw"), ("password2", "long enough pw")]).send().unwrap();
    assert_eq!(r.status(), 200);
    let (code, dc) = srv.start_login();
    srv.http.post(format!("{}/device/approve", srv.base)).form(&[("user_code", code.as_str()), ("login", "ana"), ("password", "long enough pw")]).send().unwrap();
    let ana = srv.collect(&dc).unwrap();
    let mut ana_key = Authenticator::new(true);
    assert_eq!(srv.register(&ana, &mut ana_key).0, 201);
    let again = srv.sign_in(&mut ana_key, |_| {}).expect("ana signs in");
    assert_ne!(srv.whoami(&again)["userId"], "local-user");

    // Removing Ana's account removes her passkey.
    let id = srv.whoami(&ana)["userId"].as_str().unwrap().to_string();
    let st = srv.http.delete(format!("{}/nectere/v1/accounts/{id}", srv.base)).bearer_auth(&owner).send().unwrap().status();
    assert_eq!(st, 204);
    assert_eq!(srv.sign_in(&mut ana_key, |_| {}).unwrap_err().0, 403);
}

#[test]
fn passkey_refusals() {
    let srv = start(18901, "http://localhost:18901");
    let owner = srv.owner();
    let mut key = Authenticator::new(false);
    assert_eq!(srv.register(&owner, &mut key).0, 201);

    // Registration: another origin, or an answer to someone else's challenge.
    let (_, begin) = srv.post("/nectere/v1/passkeys/register/begin", Some(&owner), json!({}));
    let mut other = Authenticator::new(false);
    let cred = other.create(&begin, "http://evil.localhost:18901");
    let (st, _) = srv.post("/nectere/v1/passkeys/register/finish", Some(&owner), json!({ "challengeId": begin["challengeId"], "credential": cred }));
    assert_eq!(st, 400);
    let (st, _) = srv.post("/nectere/v1/passkeys/register/finish", Some(&owner), json!({ "challengeId": begin["challengeId"], "credential": other.create(&begin, &srv.origin) }));
    assert_eq!(st, 400, "a challenge is used once");

    // Sign-in: a tampered signature, an unknown passkey, the wrong account, a counter going back.
    let tamper = |c: &mut Value| {
        let mut sig = B64.decode(c["response"]["signature"].as_str().unwrap()).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        c["response"]["signature"] = json!(B64.encode(sig));
    };
    assert_eq!(srv.sign_in(&mut key, tamper).unwrap_err().0, 403);
    let mut stranger = Authenticator::new(false);
    stranger.user = Some(b"local-user".to_vec());
    assert_eq!(srv.sign_in(&mut stranger, |_| {}).unwrap_err().0, 403);
    assert_eq!(srv.sign_in(&mut key, |c| c["response"]["userHandle"] = json!(B64.encode("usr_other"))).unwrap_err().0, 403);
    assert!(srv.sign_in(&mut key, |_| {}).is_ok());
    key.count = 0; // a copy of the authenticator, behind the real one
    assert_eq!(srv.sign_in(&mut key, |_| {}).unwrap_err().0, 403);

    // Sign-in with a registration challenge, or for a code that is not waiting.
    let (_, reg_begin) = srv.post("/nectere/v1/passkeys/register/begin", Some(&owner), json!({}));
    let mut fake = reg_begin.clone();
    fake["publicKey"]["rpId"] = json!("localhost");
    let cred = key.get(&fake, &srv.origin);
    let (st, _) = srv.post("/device/passkey/finish", None, json!({ "challengeId": reg_begin["challengeId"], "credential": cred }));
    assert_eq!(st, 400);
    let (st, _) = srv.post("/device/passkey/begin", None, json!({ "userCode": "AAAAAAAA" }));
    assert_eq!(st, 404);

    // Only its owner removes a passkey.
    let (code, dc) = srv.start_login();
    srv.http.post(format!("{}/device/approve", srv.base)).form(&[("user_code", code.as_str()), ("owner_token", OWNER_TOKEN)]).send().unwrap();
    let _second_owner_token = srv.collect(&dc).unwrap();
    let list: Value = srv.http.get(format!("{}/nectere/v1/passkeys", srv.base)).bearer_auth(&owner).send().unwrap().json().unwrap();
    let pk = list["passkeys"][0]["id"].as_str().unwrap().to_string();
    let (_, inv) = srv.post("/nectere/v1/invites", Some(&owner), json!({}));
    let url = inv["url"].as_str().unwrap().replace("http://localhost:18901", &srv.base);
    srv.http.post(&url).form(&[("login", "bo"), ("password", "long enough pw"), ("password2", "long enough pw")]).send().unwrap();
    let (code, dc) = srv.start_login();
    srv.http.post(format!("{}/device/approve", srv.base)).form(&[("user_code", code.as_str()), ("login", "bo"), ("password", "long enough pw")]).send().unwrap();
    let bo = srv.collect(&dc).unwrap();
    assert_eq!(srv.http.delete(format!("{}/nectere/v1/passkeys/{pk}", srv.base)).bearer_auth(&bo).send().unwrap().status(), 404);
    assert_eq!(srv.http.delete(format!("{}/nectere/v1/passkeys/{pk}", srv.base)).bearer_auth(&owner).send().unwrap().status(), 204);
}

#[test]
fn passkeys_need_a_host_name() {
    let srv = start(18902, "http://127.0.0.1:18902");
    let owner = srv.owner();
    let (st, body) = srv.post("/nectere/v1/passkeys/register/begin", Some(&owner), json!({}));
    assert_eq!(st, 409, "{body}");
    assert_eq!(body["error"]["code"], "passkeys_unavailable");
}
