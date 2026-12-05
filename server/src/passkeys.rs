//! Passkeys: a signed-in account adds them (from the web app), and `/device` signs a person in with
//! one instead of a password. Verification is in `webauthn.rs`; storage in the registry.

use crate::accounts::Purpose;
use crate::webauthn::{self, Rp, EDDSA, ES256};
use crate::{account, api_error, approve_code, store_b64, unauthenticated, App};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::{json, Value};

pub fn routes() -> Router<App> {
    Router::new()
        .route("/nectere/v1/passkeys", get(list))
        .route("/nectere/v1/passkeys/:id", delete(remove))
        .route("/nectere/v1/passkeys/register/begin", post(register_begin))
        .route("/nectere/v1/passkeys/register/finish", post(register_finish))
        .route("/device/passkey/begin", post(sign_in_begin))
        .route("/device/passkey/finish", post(sign_in_finish))
        .route("/device.js", get(device_js))
}

const TIMEOUT_MS: u64 = 120_000;

fn rp(app: &App) -> Result<Rp, Response> {
    Rp::from_base(&app.base).map_err(|why| api_error(StatusCode::CONFLICT, "passkeys_unavailable", why))
}

fn bad(why: &str) -> Response {
    api_error(StatusCode::BAD_REQUEST, "invalid_passkey", why)
}

/// `GET /nectere/v1/passkeys` — the caller's passkeys (names and dates; never keys).
async fn list(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let id = acct.lock().unwrap().account.id.clone();
    Json(json!({ "passkeys": app.world.registry.lock().unwrap().passkeys_of(&id) })).into_response()
}

/// `DELETE /nectere/v1/passkeys/{id}` — removes one of the caller's passkeys.
async fn remove(State(app): State<App>, headers: HeaderMap, Path(key): Path<String>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let id = acct.lock().unwrap().account.id.clone();
    if app.world.registry.lock().unwrap().remove_passkey(&id, &key) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        api_error(StatusCode::NOT_FOUND, "passkey_not_found", "no such passkey of yours")
    }
}

/// `POST /nectere/v1/passkeys/register/begin` — options for `navigator.credentials.create`.
async fn register_begin(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let rp = match rp(&app) {
        Ok(rp) => rp,
        Err(r) => return r,
    };
    let me = acct.lock().unwrap().account.clone();
    let mut reg = app.world.registry.lock().unwrap();
    let exclude: Vec<Value> =
        reg.passkeys_of(&me.id).iter().map(|p| json!({ "type": "public-key", "id": p["id"] })).collect();
    let (challenge_id, challenge) = reg.new_challenge(Purpose::Register(me.id.clone()));
    Json(json!({
        "challengeId": challenge_id,
        "publicKey": {
            "challenge": challenge,
            "rp": { "id": rp.id, "name": "nectere" },
            "user": { "id": store_b64(me.id.as_bytes()), "name": me.login, "displayName": me.name },
            "pubKeyCredParams": [{ "type": "public-key", "alg": ES256 }, { "type": "public-key", "alg": EDDSA }],
            "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
            "excludeCredentials": exclude,
            "attestation": "none",
            "timeout": TIMEOUT_MS,
        }
    }))
    .into_response()
}

/// `POST /nectere/v1/passkeys/register/finish` — `{ challengeId, name?, credential }`.
async fn register_finish(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let rp = match rp(&app) {
        Ok(rp) => rp,
        Err(r) => return r,
    };
    let me = acct.lock().unwrap().account.id.clone();
    let challenge = app.world.registry.lock().unwrap().take_challenge(body["challengeId"].as_str().unwrap_or(""));
    let Some(challenge) = challenge.filter(|c| c.purpose == Purpose::Register(me.clone())) else {
        return bad("the challenge is unknown, used or expired: start again");
    };
    let cred = match webauthn::verify_registration(&rp, &challenge.challenge, &body["credential"]) {
        Ok(c) => c,
        Err(why) => return bad(why),
    };
    let name: String = body["name"].as_str().unwrap_or("Passkey").trim().chars().take(64).collect();
    let name = if name.is_empty() { "Passkey".to_string() } else { name };
    let mut reg = app.world.registry.lock().unwrap();
    if reg.passkey(&cred.id).is_some() {
        return api_error(StatusCode::CONFLICT, "passkey_exists", "this passkey is already registered");
    }
    reg.add_passkey(&me, &cred, &name);
    (StatusCode::CREATED, Json(json!({ "id": cred.id, "name": name }))).into_response()
}

/// `POST /device/passkey/begin` — `{ userCode }`: options for `navigator.credentials.get`, for a
/// sign-in that is waiting. Any registered passkey may answer (discoverable credentials).
async fn sign_in_begin(State(app): State<App>, Json(body): Json<Value>) -> Response {
    let rp = match rp(&app) {
        Ok(rp) => rp,
        Err(r) => return r,
    };
    let code = crate::clean_code(body["userCode"].as_str().unwrap_or(""));
    let mut reg = app.world.registry.lock().unwrap();
    if reg.pending_login(&code).is_none() {
        return api_error(StatusCode::NOT_FOUND, "code_not_found", "unknown or expired code");
    }
    let (challenge_id, challenge) = reg.new_challenge(Purpose::SignIn(code));
    Json(json!({
        "challengeId": challenge_id,
        "publicKey": { "challenge": challenge, "rpId": rp.id, "userVerification": "required",
                       "allowCredentials": [], "timeout": TIMEOUT_MS }
    }))
    .into_response()
}

/// `POST /device/passkey/finish` — `{ challengeId, credential }`: verifies the passkey and approves
/// the sign-in for its account.
async fn sign_in_finish(State(app): State<App>, Json(body): Json<Value>) -> Response {
    let rp = match rp(&app) {
        Ok(rp) => rp,
        Err(r) => return r,
    };
    let cred_id = body["credential"]["id"].as_str().unwrap_or("").trim_end_matches('=').to_string();
    let (challenge, stored) = {
        let mut reg = app.world.registry.lock().unwrap();
        (reg.take_challenge(body["challengeId"].as_str().unwrap_or("")), reg.passkey(&cred_id))
    };
    let Some(challenge) = challenge else {
        return bad("the challenge is unknown, used or expired: start again");
    };
    let Purpose::SignIn(code) = challenge.purpose else {
        return bad("the challenge is not for signing in");
    };
    let Some((account_id, cred)) = stored else {
        return api_error(StatusCode::FORBIDDEN, "passkey_unknown", "this passkey is not registered on this server");
    };
    // The authenticator names the account it holds the passkey for; it must be the same one.
    if let Some(handle) = body["credential"]["response"]["userHandle"].as_str() {
        if handle.trim_end_matches('=') != store_b64(account_id.as_bytes()) {
            return api_error(StatusCode::FORBIDDEN, "passkey_mismatch", "the passkey belongs to another account");
        }
    }
    let count = match webauthn::verify_assertion(&rp, &challenge.challenge, &cred, &body["credential"]) {
        Ok(n) => n,
        Err(why) => return api_error(StatusCode::FORBIDDEN, "passkey_refused", why),
    };
    app.world.registry.lock().unwrap().set_sign_count(&cred_id, count);
    if !approve_code(&app, &code, &account_id) {
        return api_error(StatusCode::NOT_FOUND, "code_not_found", "unknown or expired code");
    }
    Json(json!({ "approved": true })).into_response()
}

/// The `/device` page's passkey script (the page allows only this server's own scripts).
async fn device_js() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], DEVICE_JS).into_response()
}

const DEVICE_JS: &str = r#"// Passkey sign-in on the /device page.
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const button = document.getElementById('passkey');
const note = document.getElementById('passkey-note');
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const answer = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((answer.error && answer.error.message) || ('HTTP ' + r.status));
  return answer;
}
if (!window.PublicKeyCredential) {
  button.hidden = true;
} else {
  button.addEventListener('click', async () => {
    note.textContent = '';
    try {
      const code = document.querySelector('input[name=user_code]').value;
      const begin = await post('/device/passkey/begin', { userCode: code });
      const options = begin.publicKey;
      options.challenge = bytes(options.challenge);
      const cred = await navigator.credentials.get({ publicKey: options });
      const r = cred.response;
      await post('/device/passkey/finish', {
        challengeId: begin.challengeId,
        credential: {
          id: cred.id,
          type: cred.type,
          response: {
            clientDataJSON: b64u(r.clientDataJSON),
            authenticatorData: b64u(r.authenticatorData),
            signature: b64u(r.signature),
            userHandle: r.userHandle ? b64u(r.userHandle) : null,
          },
        },
      });
      document.querySelector('form').hidden = true;
      button.hidden = true;
      note.textContent = 'Approved. You can close this tab and return to your terminal or the nectere web app.';
    } catch (e) {
      note.textContent = e.message;
    }
  });
}
"#;
