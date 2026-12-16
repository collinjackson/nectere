//! `nectere-server` — an open gateway that speaks the Nexus wire protocol, so Nexus-compatible clients
//! (including `nectere`) can point `--url`/`NEXUS_URL` here and sign in.
//!
//! Implemented: OAuth 2.0 device-flow sign-in with an owner-token approval page, `whoami`, the
//! device directory with Approvals trust (register, signature-verified approve), agent sessions and
//! end-to-end encrypted session sync (`sync.rs`), and the web app at `/`. State is kept in one
//! SQLite file (`store.rs`).
//!
//! Run: `PORT=8799 cargo run -p nectere-server`. Then `NEXUS_URL=http://127.0.0.1:8799 nectere login`.

use axum::{
    extract::{Form, Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower_http::services::{ServeDir, ServeFile};

mod accounts;
mod areas;
mod limits;
mod passkeys;
mod people;
mod store;
mod sync;
mod webauthn;

use accounts::{Account, Pending, World, LOGIN_TTL, OWNER_ID};

const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone)]
struct App {
    base: String,
    /// Dev mode (`NECTERE_AUTO_APPROVE`): approve a login the moment it starts, for unattended tests.
    auto_approve: bool,
    /// when the server started (the built-in organization's `createdAt`)
    started: String,
    /// The owner's secret: approving a sign-in on `/device` requires it.
    owner_token: Arc<String>,
    /// `NECTERE_OPEN_SIGNUP`: let anyone call `POST /v1/tenants` to make an account (testing, playground).
    open_signup: bool,
    /// The accounts and their stores.
    world: Arc<World>,
    /// `NECTERE_WEB_ORIGINS`: origins of web apps hosted elsewhere (e.g. `https://nectere.vercel.app`)
    /// that may call the API from a browser (CORS). Empty: only the web app this server serves.
    web_origins: Arc<Vec<String>>,
}

/// One account's state. Handlers get it from `account(&app, &headers)`, which picks it by the
/// request's sign-in token.
struct Store {
    /// whose store this is
    account: Account,
    /// the registry (sign-in tokens, pending sign-ins); lock it only while holding this store
    registry: Arc<Mutex<accounts::Registry>>,
    /// registered devices (stored as the wire `Device` objects)
    devices: Vec<Value>,
    /// organization settings set with `PUT /v1/orgs/settings`
    org_settings: serde_json::Map<String, Value>,
    /// agent sessions and synced threads
    sync: sync::SyncState,
    /// where every change is also written; `None` keeps nothing
    db: Option<store::Db>,
    /// The API areas' own state (`areas/`): collection name -> id -> JSON document. Use the
    /// `doc_*` methods, which also write to the database.
    docs: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Value>>,
}

impl Store {
    /// The account's person id (`userId`, `personId`).
    fn person(&self) -> &str {
        &self.account.id
    }

    /// The account's organization id (`tenantId`).
    fn tenant(&self) -> &str {
        &self.account.tenant
    }

    /// Writes a change through to the database. A failed write is logged loudly: memory and disk
    /// then disagree until the next successful write of the same item.
    fn persist(&mut self, what: &str, f: impl FnOnce(&mut store::Db) -> rusqlite::Result<()>) {
        if let Some(db) = self.db.as_mut() {
            if let Err(e) = f(db) {
                eprintln!("ERROR: could not save {what}: {e}");
            }
        }
    }

    /// Remembers a minted sign-in token (by hash) for this account.
    fn add_token(&mut self, token: &str) {
        self.add_token_as(token, "cli", None);
    }

    /// Remembers a minted token of a kind (`api`, `cli`), with its listing metadata (`areas::auth`).
    fn add_token_as(&mut self, token: &str, kind: &str, label: Option<&str>) {
        let hash = store::token_hash(token);
        self.registry.lock().unwrap().add_token_hash(&hash, &self.account.id);
        areas::auth::record_token(self, &hash, token, kind, label);
    }

    /// Whether `token` is one of this account's.
    fn has_token(&self, token: &str) -> bool {
        self.registry.lock().unwrap().account_of(&store::token_hash(token)) == Some(self.account.id.as_str())
    }

    /// The hashes of this account's live sign-in tokens.
    fn token_hashes(&self) -> Vec<String> {
        self.registry.lock().unwrap().hashes_of(&self.account.id)
    }

    /// Forgets a token (logout, revoke).
    fn remove_token(&mut self, token: &str) {
        self.remove_token_hash(&store::token_hash(token));
    }

    /// Forgets one of this account's tokens by its hash, with its listing metadata.
    fn remove_token_hash(&mut self, hash: &str) {
        {
            let mut reg = self.registry.lock().unwrap();
            if reg.account_of(hash) == Some(self.account.id.as_str()) {
                reg.remove_token_hash(hash);
            }
        }
        areas::auth::forget_token(self, hash);
    }

    /// A device sign-in still waiting for approval, by user code: when it started.
    pub(crate) fn pending_login(&self, user_code: &str) -> Option<std::time::SystemTime> {
        self.registry.lock().unwrap().pending_login(user_code)
    }

    /// Approves (minting the CLI's token, for this account) or denies a waiting device sign-in. A
    /// code is decided once. Returns false when the code is not waiting.
    pub(crate) fn decide_login(&mut self, user_code: &str, approve: bool) -> bool {
        let device_code = {
            let mut reg = self.registry.lock().unwrap();
            if reg.pending_login(user_code).is_none() {
                return false;
            }
            match reg.by_user.remove(user_code) {
                Some(d) => d,
                None => return false,
            }
        };
        let token = approve.then(|| uuid::Uuid::new_v4().simple().to_string());
        if let Some(t) = &token {
            self.add_token(t);
        }
        let mut reg = self.registry.lock().unwrap();
        if let Some(p) = reg.logins.get_mut(&device_code) {
            p.token = token;
            p.account = approve.then(|| self.account.id.clone());
            p.denied = !approve;
        }
        true
    }

    fn doc_get(&self, collection: &str, id: &str) -> Option<&Value> {
        self.docs.get(collection)?.get(id)
    }

    /// Every document of a collection, in id order.
    fn doc_list(&self, collection: &str) -> Vec<Value> {
        self.docs.get(collection).map(|c| c.values().cloned().collect()).unwrap_or_default()
    }

    fn doc_put(&mut self, collection: &str, id: &str, doc: Value) {
        self.persist(collection, |db| db.put_doc(collection, id, &doc));
        self.docs.entry(collection.to_string()).or_default().insert(id.to_string(), doc);
    }

    fn doc_delete(&mut self, collection: &str, id: &str) -> Option<Value> {
        self.persist(collection, |db| db.delete_doc(collection, id));
        self.docs.get_mut(collection)?.remove(id)
    }
}

#[tokio::main]
async fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8799".into());
    // `HOST` is what Nexus's own test harness sets; `BIND` is ours.
    let bind = std::env::var("BIND").or_else(|_| std::env::var("HOST")).unwrap_or_else(|_| "127.0.0.1".into());
    let addr = format!("{bind}:{port}");
    // What the user opens in a browser (may differ from the API host a container reaches us on).
    // `localhost`, not 127.0.0.1: passkeys need a host name.
    let base = std::env::var("PUBLIC_URL").unwrap_or_else(|_| format!("http://localhost:{port}"));
    let auto_approve = matches!(
        std::env::var("NECTERE_AUTO_APPROVE").as_deref(),
        Ok("1" | "true" | "yes")
    );
    let open_signup = matches!(std::env::var("NECTERE_OPEN_SIGNUP").as_deref(), Ok("1" | "true" | "yes"));
    // Durable state: NECTERE_DATA, else the OS data folder. `:memory:` keeps nothing. Nexus's own
    // acceptance tests start each Gateway with a unique `NEXUS_DB_SCHEMA` (kept across a restart):
    // without NECTERE_DATA, that names a data file of its own in the temp folder.
    let data = std::env::var("NECTERE_DATA").ok().or_else(|| {
        let schema = std::env::var("NEXUS_DB_SCHEMA").ok()?;
        let safe: String = schema.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        Some(std::env::temp_dir().join(format!("nectere-{safe}")).join("server.db").display().to_string())
    });
    let data = data.unwrap_or_else(|| {
        dirs::data_dir()
            .map(|d| d.join("nectere").join("server.db").display().to_string())
            .unwrap_or_else(|| "nectere-server.db".into())
    });
    let world = World::open(&data);
    println!("data: {data} ({})", world.summary());
    let owner_token = {
        let mut reg = world.registry.lock().unwrap();
        match std::env::var("NECTERE_OWNER_TOKEN") {
            Ok(t) if t.len() >= 12 => t,
            Ok(_) => panic!("NECTERE_OWNER_TOKEN must be at least 12 characters"),
            Err(_) => match reg.meta("owner_token") {
                Some(t) => {
                    println!("owner token for approving sign-ins: saved in {data}");
                    println!("  (NECTERE_SHOW_OWNER_TOKEN=1 prints it; NECTERE_OWNER_TOKEN sets your own)");
                    if std::env::var("NECTERE_SHOW_OWNER_TOKEN").is_ok() {
                        println!("  {t}");
                    }
                    t
                }
                None => {
                    let t = user_code() + &user_code() + &user_code();
                    reg.set_meta("owner_token", &t);
                    println!("owner token for approving sign-ins: {t}");
                    println!("  (generated and saved; it stays the same across restarts. Set NECTERE_OWNER_TOKEN to choose your own.)");
                    t
                }
            },
        }
    };
    let app = App {
        base: base.clone(),
        auto_approve,
        started: accounts::now(),
        owner_token: Arc::new(owner_token),
        open_signup,
        world: Arc::new(world),
        web_origins: Arc::new(
            std::env::var("NECTERE_WEB_ORIGINS")
                .unwrap_or_default()
                .split(',')
                .map(|o| o.trim().trim_end_matches('/').to_string())
                .filter(|o| !o.is_empty())
                .collect(),
        ),
    };
    if !app.web_origins.is_empty() {
        println!("web apps allowed to call the API: {}", app.web_origins.join(", "));
    }
    let router = Router::new()
        .route("/v1/auth/device", post(start_device))
        .route("/v1/auth/token", post(poll_token))
        .route("/v1/auth/whoami", get(whoami))
        .route("/v1/modules", get(modules))
        .route("/readyz", get(readyz))
        .route("/v1/tenants", post(create_tenant))
        .route("/v1/orgs/settings", get(get_org_settings).put(put_org_settings))
        .route("/v1/tenants/me", get(tenant_me))
        .route("/v1/agents/access", get(sync::agent_access))
        .route("/v1/agents/check", post(sync::agent_check))
        .route("/v1/agents/sessions", get(sync::list_sessions).post(sync::open_session))
        .route("/v1/agents/sessions/:id", get(sync::get_session))
        .route("/v1/agents/sessions/:id/heartbeat", post(sync::heartbeat))
        .route("/v1/agents/sessions/:id/end", post(sync::end_session))
        .route("/v1/agents/sessions/:id/usage", post(sync::session_usage))
        .route("/v1/agents/sessions/:id/pull-requests", post(sync::session_pull_request))
        .route("/v1/threads", get(sync::list_threads))
        .route("/v1/threads/:id", get(sync::get_thread))
        .route("/v1/threads/:id/events", get(sync::read_events).post(sync::append_events))
        .route("/v1/threads/:id/keys", get(sync::get_key).put(sync::put_keys))
        .route("/v1/devices", get(list_devices).post(register_device))
        .route("/v1/devices/:id/approve", post(approve_device))
        .route("/device", get(device_page))
        .route("/device/approve", post(approve))
        .merge(areas::routes())
        .merge(people::routes())
        .merge(passkeys::routes())
        .route("/v1/*rest", axum::routing::any(not_found));
    // The web app (app/, built with Flutter) is served at `/` when its build is present.
    let router = match web_dir() {
        Some(dir) => {
            println!("serving the web app from {}", dir.display());
            let index = dir.join("index.html");
            router.fallback_service(ServeDir::new(&dir).not_found_service(ServeFile::new(index)))
        }
        None => router.fallback(not_found),
    };
    let limits = limits::Limits::from_env();
    println!("{}", limits.describe());
    let router = router
        .layer(axum::middleware::from_fn(web_headers))
        // Inside CORS, so a 429 still carries the headers a web app needs to read it.
        .layer(axum::middleware::from_fn_with_state(limits, limits::limit))
        .layer(axum::middleware::from_fn_with_state(app.clone(), cors))
        .layer(axum::middleware::from_fn(log_request))
        .with_state(app);
    println!("nectere-server listening on {addr}, public {base}");
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.expect("serve");
}

/// Where the built web app lives: `NECTERE_WEB_DIR`, else `web/` next to the binary (release
/// archives), else `app/build/web` (a source checkout).
fn web_dir() -> Option<std::path::PathBuf> {
    let candidates = std::env::var_os("NECTERE_WEB_DIR").map(Into::into).into_iter().chain(
        std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("web"))),
    );
    let candidates = candidates.chain(std::iter::once(std::path::PathBuf::from("app/build/web")));
    candidates.into_iter().find(|d| d.join("index.html").is_file())
}

fn user_code() -> String {
    let mut rng = rand::thread_rng();
    (0..8)
        .map(|_| USER_CODE_ALPHABET[rng.gen_range(0..USER_CODE_ALPHABET.len())] as char)
        .collect()
}

/// `GET /readyz` — ready to take traffic.
async fn readyz() -> Json<Value> {
    Json(json!({ "status": "ready" }))
}

/// `POST /v1/tenants` — sign up: a new account with its own organization, and an API key for it.
/// Off unless `NECTERE_OPEN_SIGNUP` is set (Nexus's acceptance test signs up this way).
async fn create_tenant(State(app): State<App>, Json(body): Json<Value>) -> Response {
    if !app.open_signup {
        return api_error(
            StatusCode::FORBIDDEN,
            "signup_closed",
            "this server does not take sign-ups; sign in with the device flow (nexus auth login --url ...)",
        );
    }
    let name = body.get("name").and_then(Value::as_str).unwrap_or("Personal");
    let email = body.get("email").and_then(Value::as_str).unwrap_or("");
    let mut account = Account::new_member("", name, email);
    // Signed up through the API (no password): its login is its id until it sets one.
    account.login = account.id.clone();
    app.world.registry.lock().unwrap().add_account(account.clone());
    let api_key = format!("nx_{}", uuid::Uuid::new_v4().simple());
    let store = app.world.store(&account.id).expect("the new account");
    store.lock().unwrap().add_token_as(&api_key, "api", Some("Sign-up key"));
    let resp = json!({
        "tenant": { "id": account.tenant, "name": name, "kind": "company" },
        "user": { "id": account.id, "email": account.email },
        "apiKey": api_key,
    });
    (StatusCode::CREATED, Json(resp)).into_response()
}

/// `GET /v1/tenants/me` — the account's organization.
async fn tenant_me(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    let a = &s.account;
    Json(json!({
        "tenant": { "id": a.tenant, "name": a.name, "createdAt": a.created_at, "slug": a.tenant, "kind": "company" },
        "user": { "id": a.id, "email": a.email },
        "role": "owner",
    }))
    .into_response()
}

fn org_settings(s: &Store) -> Value {
    let mut v = json!({
        "chatRetentionDays": 90,
        // Sync clients fail closed without a content policy. The contract's default is `user`: a
        // person's sessions sync for that person's own devices only.
        "sessionContent": "user",
        "defaults": { "chatRetentionDays": 90, "hiddenMobilePlaces": [], "sessionContent": "user" },
    });
    for (k, val) in &s.org_settings {
        v[k] = val.clone();
    }
    v
}

/// `GET /v1/orgs/settings`.
async fn get_org_settings(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    Json(org_settings(&s)).into_response()
}

/// `PUT /v1/orgs/settings` — stores the fields it is given (for example `sessionContent`).
async fn put_org_settings(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    if let Value::Object(fields) = body {
        for (k, v) in fields {
            if v.is_null() {
                s.org_settings.remove(&k);
            } else {
                s.org_settings.insert(k, v);
            }
        }
    }
    let saved = Value::Object(s.org_settings.clone()).to_string();
    s.persist("organization settings", |db| db.set_meta("org_settings", &saved));
    Json(org_settings(&s)).into_response()
}

/// `POST /v1/auth/device` — start the device flow.
async fn start_device(State(app): State<App>) -> Json<Value> {
    let device_code = uuid::Uuid::new_v4().simple().to_string();
    let uc = user_code();
    // Dev mode: the owner approves at once.
    let token = app.auto_approve.then(|| {
        let t = uuid::Uuid::new_v4().simple().to_string();
        app.world.store(OWNER_ID).expect("owner").lock().unwrap().add_token(&t);
        t
    });
    {
        let mut reg = app.world.registry.lock().unwrap();
        // Codes nobody used are dropped once they expire (they are otherwise only removed on use).
        reg.logins.retain(|_, p| p.created.elapsed().is_ok_and(|age| age < LOGIN_TTL));
        let live: std::collections::HashSet<String> = reg.logins.keys().cloned().collect();
        reg.by_user.retain(|_, code| live.contains(code));
        let account = token.as_ref().map(|_| OWNER_ID.to_string());
        reg.logins.insert(device_code.clone(), Pending { token, account, created: std::time::SystemTime::now(), denied: false });
        reg.by_user.insert(uc.clone(), device_code.clone());
    }
    Json(json!({
        "device_code": device_code,
        "user_code": uc,
        "verification_uri": format!("{}/device", app.base),
        "verification_uri_complete": format!("{}/device?code={}", app.base, uc),
        "expires_in": LOGIN_TTL.as_secs(),
        "interval": 2
    }))
}

#[derive(Deserialize)]
struct TokenReq {
    device_code: String,
    #[allow(dead_code)]
    grant_type: Option<String>,
}

/// `POST /v1/auth/token` — poll; returns the token once approved, with the account it signs in.
async fn poll_token(State(app): State<App>, Json(req): Json<TokenReq>) -> Response {
    let reg = app.world.registry.lock().unwrap();
    match reg.logins.get(&req.device_code) {
        None => api_error(StatusCode::BAD_REQUEST, "expired_token", "unknown or expired device code"),
        Some(p) if p.denied => api_error(StatusCode::BAD_REQUEST, "access_denied", "the sign-in was denied"),
        Some(p) if p.token.is_none() && p.expired() => {
            api_error(StatusCode::BAD_REQUEST, "expired_token", "unknown or expired device code")
        }
        Some(p) => match (&p.token, p.account.as_ref().and_then(|a| reg.accounts.get(a))) {
            (Some(tok), Some(a)) => Json(json!({
                "access_token": tok,
                "token_type": "Bearer",
                "tenant": { "slug": a.tenant, "id": a.tenant },
                "user": { "id": a.id, "email": a.email },
                "role": "owner",
                "ui_url": app.base,
            }))
            .into_response(),
            _ => api_error(StatusCode::BAD_REQUEST, "authorization_pending", "authorization pending"),
        },
    }
}

/// Nexus's error body: `{ "error": { "type", "message", "code" } }`; the client branches on `code`.
pub(crate) fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    let etype = match status.as_u16() {
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found",
        429 => "rate_limit_error",
        s if s >= 500 => "server_error",
        _ => "invalid_request_error",
    };
    (
        status,
        Json(json!({ "error": { "type": etype, "message": message, "code": code } })),
    )
        .into_response()
}

/// `GET /v1/auth/whoami` — the account the token belongs to.
async fn whoami(State(app): State<App>, headers: HeaderMap) -> impl IntoResponse {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    Json(json!({
        "kind": "person",
        "tenantId": s.account.tenant,
        "userId": s.account.id,
        "email": s.account.email,
    }))
    .into_response()
}

/// `GET /v1/modules` — the products this gateway publishes (`nexus status`). None yet.
async fn modules(State(app): State<App>, headers: HeaderMap) -> Response {
    if !authed(&app, &headers) {
        return unauthenticated();
    }
    Json(json!({ "modules": [], "unavailable": [] })).into_response()
}

/// `GET /v1/devices` — the directory. `trust` is always `"approvals"`: a new device is trusted only once an
/// already-trusted device approves it, never on the server's say-so.
async fn list_devices(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let s = acct.lock().unwrap();
    Json(json!({ "devices": s.devices, "trust": "approvals" })).into_response()
}

/// `POST /v1/devices` — register a device (`nexus devices pair`). The first device bootstraps as
/// `trusted`; later devices start `pending` and need an Approvals handover from a trusted device.
async fn register_device(State(app): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let kind = body.get("kind").and_then(Value::as_str).unwrap_or("device");
    if !matches!(kind, "device" | "passkey" | "recovery_code") {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "kind must be device, passkey or recovery_code");
    }
    let now = humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string();
    let id = format!("dev_{}", uuid::Uuid::new_v4().simple());
    let mut s = acct.lock().unwrap();
    // The trust root is the first *device*. A passkey or recovery code never starts trusted: it is
    // approved by a device (it cannot sign, so it could never approve anyone itself).
    let first = kind == "device" && !s.devices.iter().any(|d| d["kind"] == "device");
    let device = json!({
        "id": id,
        "name": body.get("name").and_then(Value::as_str).unwrap_or("device"),
        "kind": kind,
        "encryptionKey": body.get("encryptionKey").cloned().unwrap_or(Value::Null),
        "signingKey": body.get("signingKey").cloned().unwrap_or(Value::Null),
        "state": if first { "trusted" } else { "pending" },
        "approvedBy": Value::Null,
        "approvalSignature": Value::Null,
        "createdAt": now.clone(),
        "approvedAt": if first { json!(now) } else { Value::Null },
        "revokedAt": Value::Null,
        "handover": Value::Null,
    });
    s.devices.push(device.clone());
    s.persist("a device", |db| db.put_device(&device));
    (StatusCode::CREATED, Json(device)).into_response()
}

#[derive(Deserialize)]
struct CodeQuery {
    code: Option<String>,
}

/// A user code as typed or linked: only the code alphabet, at most 8 characters. Never echo
/// anything else into the page.
fn clean_code(text: &str) -> String {
    text.trim()
        .to_uppercase()
        .bytes()
        .filter(|b| USER_CODE_ALPHABET.contains(b))
        .take(8)
        .map(char::from)
        .collect()
}

/// The approval pages' headers: no framing (clickjacking), only this server's own script (the
/// passkey button), requests and forms only to this server.
fn locked_down(html: String) -> Response {
    (
        [
            (
                axum::http::header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
            (axum::http::header::X_FRAME_OPTIONS, "DENY"),
            (axum::http::header::REFERRER_POLICY, "no-referrer"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        Html(html),
    )
        .into_response()
}

fn device_form(code: &str, note: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>Approve sign-in</title>\
         <body style='font-family:system-ui;max-width:28rem;margin:4rem auto;padding:0 1rem'>\
         <h2>Approve this sign-in?</h2>\
         <p>Only approve a code you started yourself, on a device you are holding.</p>{note}\
         <form method=post action='/device/approve'>\
         <p><label>Code<br><input name=user_code value='{code}' autocomplete=off style='font-size:1.2rem'></label></p>\
         <p><label>Login<br><input name=login autocomplete=username autocapitalize=none style='font-size:1.2rem'></label></p>\
         <p><label>Password<br><input name=password type=password autocomplete=current-password style='font-size:1.2rem'></label></p>\
         <details><summary>Or sign in as the server's owner</summary>\
         <p><label>Owner token<br><input name=owner_token type=password autocomplete=off style='font-size:1.2rem'></label></p></details>\
         <p><button style='font-size:1.1rem;padding:.5rem 1rem'>Approve</button></p>\
         </form>\
         <p><button id=passkey type=button style='font-size:1.1rem;padding:.5rem 1rem'>Sign in with a passkey</button></p>\
         <p id=passkey-note role=status></p>\
         <script src='/device.js'></script></body>"
    )
}

/// `GET /device` — the approval page.
async fn device_page(Query(q): Query<CodeQuery>) -> Response {
    locked_down(device_form(&clean_code(&q.code.unwrap_or_default()), ""))
}

#[derive(Deserialize)]
struct ApproveForm {
    user_code: String,
    #[serde(default)]
    login: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    owner_token: String,
}

/// Compares secrets in time that does not depend on where they differ.
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `POST /device/approve` — signs a person in (login and password, or the owner token) and approves
/// the code for their account.
async fn approve(State(app): State<App>, Form(f): Form<ApproveForm>) -> Response {
    let code = clean_code(&f.user_code);
    let refuse = |status: StatusCode, why: &str| {
        let note = format!("<p style='color:#b00'>{}</p>", people::esc(why));
        let mut r = locked_down(device_form(&code, &note));
        *r.status_mut() = status;
        r
    };
    let account = if !f.login.trim().is_empty() {
        let login = f.login.trim().to_lowercase();
        match app.world.registry.lock().unwrap().check_password(&login, &f.password) {
            Ok(id) => id,
            Err(why) => return refuse(StatusCode::FORBIDDEN, why),
        }
    } else if same_secret(&f.owner_token, &app.owner_token) {
        OWNER_ID.to_string()
    } else {
        return refuse(
            StatusCode::FORBIDDEN,
            "Enter your login and password (or the owner token, which the server prints when it starts).",
        );
    };
    if !approve_code(&app, &code, &account) {
        return refuse(StatusCode::NOT_FOUND, "Unknown or expired code.");
    }
    locked_down("<p style='font-family:system-ui'>Approved. You can close this tab and return to your terminal or the nectere web app.</p>".into())
}

/// The web app's Content-Security-Policy: only this server's own scripts and WebAssembly run
/// (nothing inline, nothing from elsewhere), it talks only to this server, and no other site may
/// frame it. The browser keeps the device key and sign-in token here, so this is what keeps a
/// foreign script from using them.
const WEB_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; \
     object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

/// Security headers for the web app's pages and files. API answers and the `/device` page (which
/// sets its own stricter policy) are left alone.
async fn web_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let api = path.starts_with("/v1/") || path.starts_with("/nectere/v1/") || path == "/readyz";
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if !api && !h.contains_key(axum::http::header::CONTENT_SECURITY_POLICY) {
        use axum::http::{header, HeaderValue};
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(WEB_CSP));
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    }
    resp
}

/// CORS for web apps hosted on another origin (`NECTERE_WEB_ORIGINS`), on API paths only: never the
/// `/device` or `/invite` pages. Requests carry bearer tokens, not cookies, so no credentials mode.
/// Answers Chrome's Private Network Access preflight, so a hosted app can reach a server on the
/// person's own machine or network.
async fn cors(State(app): State<App>, req: Request, next: Next) -> Response {
    use axum::http::{header, HeaderValue, Method};
    let path = req.uri().path();
    let api = path.starts_with("/v1/") || path.starts_with("/nectere/v1/") || path == "/readyz";
    let origin = req.headers().get(header::ORIGIN).and_then(|o| o.to_str().ok()).map(str::to_string);
    let allowed = api && origin.as_ref().is_some_and(|o| app.web_origins.iter().any(|w| w == o));
    if !allowed {
        return next.run(req).await;
    }
    let private_network = req.headers().contains_key("access-control-request-private-network");
    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let h = resp.headers_mut();
    if let Some(o) = origin.and_then(|o| HeaderValue::from_str(&o).ok()) {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
    }
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type, if-match, if-none-match, idempotency-key, x-nexus-agent-launchers"),
    );
    h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("etag, x-nexus-export-id"));
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    if private_network {
        h.insert("access-control-allow-private-network", HeaderValue::from_static("true"));
    }
    resp
}

/// Logs every request so we can see what a client calls during login.
async fn log_request(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    eprintln!("--> {method} {uri}");
    let resp = next.run(req).await;
    eprintln!("<-- {} {method} {uri}", resp.status());
    resp
}

/// The bearer token on a request, if any.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}

/// The answer for an operation nectere deliberately does not implement (yet). The coverage probe
/// counts it as missing, like a route that does not exist.
fn not_implemented(path: &str) -> Response {
    api_error(StatusCode::NOT_FOUND, "not_found", &format!("not implemented: {path}"))
}

/// 404 that names the path, so unimplemented endpoints a client needs show up in the log.
async fn not_found(uri: axum::http::Uri) -> Response {
    api_error(StatusCode::NOT_FOUND, "not_found", &format!("not implemented: {}", uri.path()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApproveReq {
    approver_device_id: String,
    signature: String,
    handover: Option<String>,
}

fn key32(text: Option<&str>) -> Option<[u8; 32]> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text?).ok()?;
    bytes.try_into().ok()
}

/// `POST /v1/devices/{id}/approve` — Approvals trust. A *trusted* device vouches for a pending one by
/// signing `nexus-device-approval:v1:{id}:{encryptionKey}:{signingKey}`. The server checks that
/// signature against the approver's key before it trusts anyone; it can't approve on its own.
async fn approve_device(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ApproveReq>,
) -> Response {
    use base64::Engine;
    let Some(acct) = account(&app, &headers) else {
        return unauthenticated();
    };
    let mut s = acct.lock().unwrap();
    let find = |s: &Store, id: &str| s.devices.iter().position(|d| d["id"] == id);
    let Some(ai) = find(&s, &req.approver_device_id) else {
        return api_error(StatusCode::NOT_FOUND, "approver_not_found", "no such approver device");
    };
    let Some(di) = find(&s, &id) else {
        return api_error(StatusCode::NOT_FOUND, "device_not_found", "no such device");
    };
    let approver = &s.devices[ai];
    if approver["state"] != "trusted" {
        return api_error(StatusCode::FORBIDDEN, "approver_not_trusted", "only a trusted device can approve");
    }
    if approver["kind"].as_str().unwrap_or("device") != "device" {
        return api_error(StatusCode::FORBIDDEN, "recovery_key_cannot_sign", "a recovery key never signs");
    }
    let device = &s.devices[di];
    // A recovery key (passkey, recovery code) is approved with the v2 message. One that is trusted but
    // whose approver was revoked (after `recoverDevice`) takes a new approval, which replaces the old.
    let kind = nectere_crypto::e2e::HolderKind::parse(device["kind"].as_str().unwrap_or("device"));
    let recovery_key = matches!(kind, Some(k) if k != nectere_crypto::e2e::HolderKind::Device);
    let reapproval = recovery_key && device["state"] == "trusted" && areas::devices::approver_revoked(&s, device);
    if device["state"] != "pending" && !reapproval {
        return api_error(StatusCode::CONFLICT, "not_pending", "the device is not waiting for approval");
    }
    if recovery_key && req.handover.is_some() {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "a recovery key takes no handover");
    }
    if recovery_key
        && s.devices.iter().any(|d| d["id"] != id.as_str() && d["kind"] == device["kind"] && d["state"] == "trusted")
    {
        return api_error(StatusCode::CONFLICT, "recovery_key_exists", "you already have a trusted recovery key of this kind");
    }
    let (Some(approver_key), Some(enc)) = (key32(approver["signingKey"].as_str()), key32(device["encryptionKey"].as_str())) else {
        return api_error(StatusCode::BAD_REQUEST, "bad_key", "a key is missing or malformed");
    };
    let message = match kind {
        Some(k) if recovery_key => nectere_crypto::e2e::holder_approval_message(&id, k, &enc),
        _ => {
            let Some(sign) = key32(device["signingKey"].as_str()) else {
                return api_error(StatusCode::BAD_REQUEST, "bad_key", "a key is missing or malformed");
            };
            nectere_crypto::e2e::approval_message(&id, &enc, &sign)
        }
    };
    let Ok(message) = message else {
        return api_error(StatusCode::BAD_REQUEST, "bad_device_id", "device id cannot be signed");
    };
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&req.signature)
        .unwrap_or_default();
    if !nectere_crypto::e2e::verify(&approver_key, &message, &signature) {
        return api_error(StatusCode::BAD_REQUEST, "invalid_signature", "the approval signature does not verify");
    }
    let now = humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string();
    let d = &mut s.devices[di];
    d["state"] = json!("trusted");
    d["approvedBy"] = json!(req.approver_device_id);
    d["approvalSignature"] = json!(req.signature);
    d["approvedAt"] = json!(now);
    d["handover"] = req.handover.map(Value::from).unwrap_or(Value::Null);
    let d = d.clone();
    s.persist("a device", |db| db.put_device(&d));
    Json(d).into_response()
}

/// Approves a waiting device sign-in for `account`: mints the CLI's token and decides the code once.
/// False when the code is not waiting.
fn approve_code(app: &App, code: &str, account: &str) -> bool {
    let Some(device_code) = ({
        let reg = app.world.registry.lock().unwrap();
        reg.pending_login(code).and_then(|_| reg.by_user.get(code).cloned())
    }) else {
        return false;
    };
    let Some(store) = app.world.store(account) else { return false };
    let token = uuid::Uuid::new_v4().simple().to_string();
    store.lock().unwrap().add_token(&token);
    let mut reg = app.world.registry.lock().unwrap();
    if let Some(p) = reg.logins.get_mut(&device_code) {
        p.token = Some(token);
        p.account = Some(account.to_string());
    }
    reg.by_user.remove(code);
    true
}

/// base64url without padding, for the store's binary fields.
fn store_b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn store_unb64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()
}

/// The store of the account the request's sign-in token belongs to.
fn account(app: &App, headers: &HeaderMap) -> Option<Arc<Mutex<Store>>> {
    let hash = store::token_hash(bearer(headers)?);
    let id = app.world.registry.lock().unwrap().account_of(&hash)?.to_string();
    app.world.store(&id)
}

/// The account the request's sign-in token belongs to, from the registry alone (never locks a store,
/// so it is safe to call while holding one).
fn account_info(app: &App, headers: &HeaderMap) -> Option<Account> {
    let hash = store::token_hash(bearer(headers)?);
    let reg = app.world.registry.lock().unwrap();
    let id = reg.account_of(&hash)?;
    reg.accounts.get(id).cloned()
}

/// Whether the request carries a live sign-in token of any account.
fn authed(app: &App, headers: &HeaderMap) -> bool {
    bearer(headers).is_some_and(|t| app.world.registry.lock().unwrap().account_of(&store::token_hash(t)).is_some())
}

fn unauthenticated() -> Response {
    api_error(StatusCode::UNAUTHORIZED, "unauthenticated", "missing or invalid token")
}
