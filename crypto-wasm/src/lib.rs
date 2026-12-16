//! Browser bindings for `nectere-crypto` (the vendored MIT `e2e` module), via wasm-bindgen.
//!
//! The surface is deliberately small and string-based (base64url and JSON) so any web UI can call it
//! without sharing Rust types. Keys and signatures are base64url without padding, as on the wire.

use base64::Engine;
use nectere_crypto::e2e::{self, DeviceKey};
use wasm_bindgen::prelude::*;

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn err(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn key32(text: &str) -> Result<[u8; 32], JsError> {
    B64.decode(text).map_err(err)?.try_into().map_err(|_| JsError::new("a key is not 32 bytes"))
}

fn device_from_secret(secret: &str) -> Result<DeviceKey, JsError> {
    let bytes: [u8; 64] =
        B64.decode(secret).map_err(err)?.try_into().map_err(|_| JsError::new("device secret has the wrong length"))?;
    Ok(DeviceKey::from_secret_bytes(&bytes))
}

/// The pairing code people compare, grouped as `ONVZ T2A4 P7RJ PPDG`.
fn grouped(fingerprint: &[u8; 32]) -> String {
    let c = e2e::short_code(fingerprint);
    c.as_bytes().chunks(4).map(|g| std::str::from_utf8(g).unwrap_or("")).collect::<Vec<_>>().join(" ")
}

fn describe(key: &DeviceKey, include_secret: bool) -> String {
    let mut v = serde_json::json!({
        "encryptionKey": B64.encode(key.encryption_key()),
        "signingKey": B64.encode(key.signing_key()),
        "code": grouped(&key.fingerprint()),
    });
    if include_secret {
        v["secret"] = B64.encode(&key.secret_bytes()[..]).into();
    }
    v.to_string()
}

/// A new device key. Returns JSON `{secret, encryptionKey, signingKey, code}`.
#[wasm_bindgen(js_name = generateDevice)]
pub fn generate_device() -> String {
    describe(&DeviceKey::generate(), true)
}

/// Public half and code of a stored device secret. Returns JSON `{encryptionKey, signingKey, code}`.
#[wasm_bindgen(js_name = deviceInfo)]
pub fn device_info(secret: &str) -> Result<String, JsError> {
    Ok(describe(&device_from_secret(secret)?, false))
}

/// The comparison code for any device's public keys (`signing_key` may be empty).
#[wasm_bindgen(js_name = deviceCode)]
pub fn device_code(encryption_key: &str, signing_key: &str) -> Result<String, JsError> {
    let enc = key32(encryption_key)?;
    let fp = if signing_key.is_empty() {
        e2e::fingerprint(&enc, None)
    } else {
        e2e::fingerprint(&enc, Some(&key32(signing_key)?))
    };
    Ok(grouped(&fp))
}

/// Approve a pending device from this (trusted) one. `holders_json` is the JSON array of trusted
/// devices `[{id, encryptionKey, signingKey}]` to hand over. Returns JSON `{signature, handover}`,
/// ready for `POST /v1/devices/{id}/approve` along with `approverDeviceId`.
#[wasm_bindgen(js_name = approveDevice)]
pub fn approve_device(
    secret: &str,
    approver_id: &str,
    device_id: &str,
    encryption_key: &str,
    signing_key: &str,
    holders_json: &str,
) -> Result<String, JsError> {
    let me = device_from_secret(secret)?;
    let enc = key32(encryption_key)?;
    let sig = key32(signing_key)?;
    let signature = me.sign(&e2e::approval_message(device_id, &enc, &sig).map_err(err)?);
    let holders: serde_json::Value = serde_json::from_str(holders_json).map_err(err)?;
    let payload =
        serde_json::to_vec(&serde_json::json!({ "version": 2, "holders": holders, "revoked": [] })).map_err(err)?;
    let handover = me.seal_handover(device_id, approver_id, &enc, &payload).map_err(err)?;
    Ok(serde_json::json!({ "signature": B64.encode(signature), "handover": B64.encode(handover) }).to_string())
}

/// Open the handover a trusted device sealed to this one and check the approver signed it.
/// `approver_*_key` come from the device list; the person confirms them by comparing the returned
/// `approverCode` with the code the approving device shows. Returns JSON
/// `{signedByApprover, approverCode, payload}`.
#[wasm_bindgen(js_name = openHandover)]
pub fn open_handover(
    secret: &str,
    device_id: &str,
    approver_id: &str,
    sealed: &str,
    approver_encryption_key: &str,
    approver_signing_key: &str,
) -> Result<String, JsError> {
    let me = device_from_secret(secret)?;
    let opened = me.open_handover(device_id, approver_id, &B64.decode(sealed).map_err(err)?).map_err(err)?;
    let sign = key32(approver_signing_key)?;
    let payload: serde_json::Value = serde_json::from_slice(&opened.payload).unwrap_or(serde_json::Value::Null);
    Ok(serde_json::json!({
        "signedByApprover": opened.signed_by(&sign),
        "approverCode": device_code(approver_encryption_key, approver_signing_key)?,
        "payload": payload,
    })
    .to_string())
}

/// Open a page of a synced thread's sealed events as this device.
///
/// `copies_json` maps each key version to this device's locked copy and who sent it:
/// `{"1": {"lockedKey", "signature", "senderSigningKey"}}`. Each copy's signature is checked against
/// the sender's signing key (which the caller takes from the trusted device list) before it is
/// unlocked, so the server cannot substitute a key. `events_json` is the page's events
/// (`[{seq, keyVersion, sealed}]`). Returns JSON `[{seq, plaintext}]` or `[{seq, error}]` per event.
#[wasm_bindgen(js_name = openEvents)]
pub fn open_events(
    secret: &str,
    device_id: &str,
    thread_id: &str,
    copies_json: &str,
    events_json: &str,
) -> Result<String, JsError> {
    let me = device_from_secret(secret)?;
    let copies: serde_json::Map<String, serde_json::Value> = serde_json::from_str(copies_json).map_err(err)?;
    let events: Vec<serde_json::Value> = serde_json::from_str(events_json).map_err(err)?;
    let mut keys = std::collections::HashMap::new();
    for (version, copy) in &copies {
        let unlocked = (|| -> Result<e2e::ContentKey, String> {
            let version: i32 = version.parse().map_err(|_| "bad key version")?;
            let epoch = e2e::epoch_of(version).ok_or("bad key version")?;
            let s = |k: &str| copy[k].as_str().ok_or(format!("copy has no {k}"));
            let locked = B64.decode(s("lockedKey")?).map_err(|e| e.to_string())?;
            let signature = B64.decode(s("signature")?).map_err(|e| e.to_string())?;
            let sender = key32(s("senderSigningKey")?).map_err(|_| "bad sender key")?;
            let message = e2e::thread_key_message(thread_id, epoch, device_id, &locked).map_err(|e| e.to_string())?;
            if !e2e::verify(&sender, &message, &signature) {
                return Err("the key copy is not signed by its sender".into());
            }
            me.unlock_content_key(thread_id, epoch, device_id, &locked).map_err(|e| e.to_string())
        })();
        keys.insert(version.clone(), unlocked);
    }
    let out: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            let seq = e["seq"].as_u64().unwrap_or(0);
            let opened = (|| -> Result<String, String> {
                let version = e["keyVersion"].as_i64().ok_or("not sealed")?.to_string();
                let key = keys.get(&version).ok_or("no key copy for its version")?.as_ref().map_err(|e| e.clone())?;
                let sealed = B64.decode(e["sealed"].as_str().ok_or("not sealed")?).map_err(|e| e.to_string())?;
                let plain = key.open_event(thread_id, seq, &sealed).map_err(|e| e.to_string())?;
                String::from_utf8(plain).map_err(|e| e.to_string())
            })();
            match opened {
                Ok(p) => serde_json::json!({ "seq": seq, "plaintext": p }),
                Err(why) => serde_json::json!({ "seq": seq, "error": why }),
            }
        })
        .collect();
    Ok(serde_json::Value::Array(out).to_string())
}

/// A Code command for the computer running a session (phone control), sealed to that computer and
/// signed by this device, as Nexus's clients build it: a one-off content key locked to the runner
/// under the command's id, the body `{"version":1,"threadId","action"}` sealed with it, and the
/// `nexus-code-command-v1` message signed. A command that `waits` for a sleeping computer (up to 24
/// hours) is signed as `nexus-code-command-v2` instead, with `true` after the expiry, so a runner
/// that verifies only v1 never runs it. Returns the envelope for `POST /v1/threads/{id}/commands`.
#[allow(clippy::too_many_arguments)]
fn seal_command_inner(
    secret: &str,
    sender_id: &str,
    runner_id: &str,
    runner_encryption_key: &str,
    thread_id: &str,
    action: serde_json::Value,
    expires_at: i64,
    waits: bool,
) -> Result<serde_json::Value, String> {
    let me = device_from_secret(secret).map_err(|_| "bad device secret".to_string())?;
    let runner_key: [u8; 32] = B64
        .decode(runner_encryption_key)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "the runner's key is not 32 bytes".to_string())?;
    let id = uuid::Uuid::new_v4().to_string();
    let key = e2e::ContentKey::generate(0);
    let body = serde_json::json!({ "version": 1, "threadId": thread_id, "action": action });
    let plaintext = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let locked = B64.encode(key.lock_for(&id, runner_id, &runner_key).map_err(|e| e.to_string())?);
    let sealed = B64.encode(key.seal_event(&id, 0, &plaintext).map_err(|e| e.to_string())?);
    let routing = format!("{thread_id}\n{id}\n{sender_id}\n{runner_id}\n{expires_at}");
    let message = if waits {
        format!("nexus-code-command-v2\n{routing}\ntrue\n{locked}\n{sealed}")
    } else {
        format!("nexus-code-command-v1\n{routing}\n{locked}\n{sealed}")
    };
    let mut env = serde_json::json!({
        "id": id, "senderDeviceId": sender_id, "runnerDeviceId": runner_id, "expiresAt": expires_at,
        "lockedKey": locked, "sealed": sealed, "signature": B64.encode(me.sign(&message)),
    });
    if waits {
        env["waits"] = serde_json::json!(true);
    }
    Ok(env)
}

/// `sealCommand(secret, senderId, runnerId, runnerEncryptionKey, threadId, actionJson, expiresAt, waits)`:
/// the envelope JSON (see `seal_command_inner`). `actionJson` is `{"kind":"send","text"}`,
/// `{"kind":"stop"}` or `{"kind":"approve","requestId","decision","message","answers"}`.
#[wasm_bindgen(js_name = sealCommand)]
#[allow(clippy::too_many_arguments)]
pub fn seal_command(
    secret: &str,
    sender_id: &str,
    runner_id: &str,
    runner_encryption_key: &str,
    thread_id: &str,
    action_json: &str,
    expires_at: f64,
    waits: bool,
) -> Result<String, JsError> {
    let action: serde_json::Value = serde_json::from_str(action_json).map_err(err)?;
    seal_command_inner(secret, sender_id, runner_id, runner_encryption_key, thread_id, action, expires_at as i64, waits)
        .map(|v| v.to_string())
        .map_err(|e| JsError::new(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runner (the laptop) can open what the phone sealed, and the signature is the phone's.
    #[test]
    fn a_sealed_command_opens_for_its_runner_only() {
        let phone = DeviceKey::generate();
        let runner = DeviceKey::generate();
        let thread = uuid::Uuid::new_v4().to_string();
        let action = serde_json::json!({ "kind": "send", "text": "run the tests" });
        let env = seal_command_inner(
            &B64.encode(&phone.secret_bytes()[..]),
            "dev_phone",
            "dev_runner",
            &B64.encode(runner.encryption_key()),
            &thread,
            action.clone(),
            1_700_000_060_000,
            false,
        )
        .unwrap();
        let s = |k: &str| env[k].as_str().unwrap().to_string();
        let id = s("id");
        let locked = B64.decode(s("lockedKey")).unwrap();
        let key = runner.unlock_content_key(&id, 0, "dev_runner", &locked).unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&key.open_event(&id, 0, &B64.decode(s("sealed")).unwrap()).unwrap()).unwrap();
        assert_eq!(body, serde_json::json!({ "version": 1, "threadId": thread, "action": action }));
        let message = format!(
            "nexus-code-command-v1\n{thread}\n{id}\ndev_phone\ndev_runner\n1700000060000\n{}\n{}",
            s("lockedKey"),
            s("sealed")
        );
        assert!(e2e::verify(&phone.signing_key(), &message, &B64.decode(s("signature")).unwrap()));
        // Another device cannot open it.
        assert!(DeviceKey::generate().unlock_content_key(&id, 0, "dev_runner", &locked).is_err());
    }

    /// A command that waits for a sleeping computer is signed as v2 and says so in its envelope.
    #[test]
    fn a_waiting_command_is_signed_as_v2() {
        let phone = DeviceKey::generate();
        let runner = DeviceKey::generate();
        let env = seal_command_inner(
            &B64.encode(&phone.secret_bytes()[..]),
            "dev_phone",
            "dev_runner",
            &B64.encode(runner.encryption_key()),
            "thread-1",
            serde_json::json!({ "kind": "send", "text": "later" }),
            1_700_086_400_000,
            true,
        )
        .unwrap();
        assert_eq!(env["waits"], true);
        let s = |k: &str| env[k].as_str().unwrap().to_string();
        let message = format!(
            "nexus-code-command-v2\nthread-1\n{}\ndev_phone\ndev_runner\n1700086400000\ntrue\n{}\n{}",
            s("id"),
            s("lockedKey"),
            s("sealed")
        );
        assert!(e2e::verify(&phone.signing_key(), &message, &B64.decode(s("signature")).unwrap()));
    }
}
