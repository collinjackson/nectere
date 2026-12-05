//! Accounts: who a sign-in token belongs to, and each account's own isolated store.
//!
//! The *registry* (the `NECTERE_DATA` file) knows the accounts, which account each sign-in token
//! (by hash) belongs to, and the device sign-ins in progress. Everything else — devices, synced
//! sessions, settings, the API areas' documents — lives in the account's own `Store`, backed by its
//! own SQLite file, so one account's state is never in reach of another's handlers.
//!
//! The owner's store shares the registry's file: a server from before accounts keeps its data as the
//! owner's, with the same ids (`local-user`, organization `local`) that signed data already names.
//! Other accounts live in `accounts/<id>.db` next to it.
//!
//! Lock order: a handler may lock the registry while holding an account's store, never the reverse.

use crate::{store, sync, Store};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const OWNER_ID: &str = "local-user";
pub const OWNER_TENANT: &str = "local";
const ACCOUNTS: &str = "registry.accounts";
const TOKENS: &str = "registry.tokens";
const PASSWORDS: &str = "registry.passwords";
const INVITES: &str = "registry.invites";
const PASSKEYS: &str = "registry.passkeys";
/// How long a passkey challenge can be answered.
const CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// How long an invite link works.
pub const INVITE_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);
/// Wrong passwords before a login is locked for `LOCKOUT`.
const MAX_FAILURES: u32 = 5;
const LOCKOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// How long a device sign-in code lives (`expires_in`).
pub const LOGIN_TTL: std::time::Duration = std::time::Duration::from_secs(900);

#[derive(Clone, Debug)]
pub struct Account {
    /// The person id (`userId`, `personId`).
    pub id: String,
    /// What the person types to sign in: lower-case letters, digits, `.`, `_`, `-`.
    pub login: String,
    /// The account's own organization (`tenantId`).
    pub tenant: String,
    pub name: String,
    pub email: String,
    /// `owner` (the server's owner, who also holds the owner token) or `member`.
    pub role: String,
    pub created_at: String,
}

impl Account {
    fn to_json(&self) -> Value {
        json!({ "id": self.id, "login": self.login, "tenant": self.tenant, "name": self.name, "email": self.email,
                "role": self.role, "createdAt": self.created_at })
    }

    fn from_json(v: &Value) -> Option<Account> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        Some(Account {
            id: s("id")?,
            login: s("login").unwrap_or_else(|| if v["id"] == OWNER_ID { "owner".into() } else { s("id").unwrap_or_default() }),
            tenant: s("tenant")?,
            name: s("name").unwrap_or_default(),
            email: s("email").unwrap_or_default(),
            role: s("role").unwrap_or_else(|| "member".into()),
            created_at: s("createdAt").unwrap_or_default(),
        })
    }

    /// A new member account with fresh ids.
    pub fn new_member(login: &str, name: &str, email: &str) -> Account {
        let short = || uuid::Uuid::new_v4().simple().to_string()[..20].to_string();
        Account {
            id: format!("usr_{}", short()),
            login: login.to_string(),
            tenant: format!("org_{}", short()),
            name: name.to_string(),
            email: email.to_string(),
            role: "member".into(),
            created_at: now(),
        }
    }
}

/// Logins: 2 to 32 of lower-case letters, digits, `.`, `_` and `-`, starting with a letter or digit.
pub fn check_login_rules(login: &str) -> Result<(), &'static str> {
    let ok = (2..=32).contains(&login.len())
        && login.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && login.as_bytes()[0].is_ascii_alphanumeric();
    if ok { Ok(()) } else { Err("a login is 2 to 32 lower-case letters, digits, '.', '_' or '-'") }
}

/// Passwords: 10 to 256 characters.
pub fn check_password_rules(password: &str) -> Result<(), &'static str> {
    let n = password.chars().count();
    if (10..=256).contains(&n) { Ok(()) } else { Err("a password is 10 to 256 characters") }
}

pub fn now() -> String {
    humantime::format_rfc3339_seconds(SystemTime::now()).to_string()
}

/// What a passkey challenge is for.
#[derive(Clone, Debug, PartialEq)]
pub enum Purpose {
    /// adding a passkey to this account
    Register(String),
    /// approving this device sign-in (user code)
    SignIn(String),
}

pub struct Challenge {
    pub challenge: String,
    pub purpose: Purpose,
    created: SystemTime,
}

/// A device sign-in (`POST /v1/auth/device`) until the CLI collects its token.
pub struct Pending {
    pub token: Option<String>,
    /// the account that approved it
    pub account: Option<String>,
    pub created: SystemTime,
    /// denied from a signed-in app (`POST /v1/auth/device/approve` with `approve: false`)
    pub denied: bool,
}

impl Pending {
    pub fn expired(&self) -> bool {
        self.created.elapsed().map_or(true, |age| age > LOGIN_TTL)
    }
}

#[derive(Default)]
pub struct Registry {
    db: Option<store::Db>,
    pub accounts: BTreeMap<String, Account>,
    /// sign-in token hash -> account id
    tokens: HashMap<String, String>,
    /// account id -> argon2id hash (PHC string)
    passwords: HashMap<String, String>,
    /// SHA-256 of an invite code -> the invite
    invites: HashMap<String, Value>,
    /// passkey credential id -> { account, alg, publicKey, signCount, name, createdAt }
    passkeys: HashMap<String, Value>,
    /// challenge id -> outstanding passkey challenge (memory only)
    challenges: HashMap<String, Challenge>,
    /// login -> (wrong passwords in a row, locked until)
    failures: HashMap<String, (u32, Option<SystemTime>)>,
    /// device_code -> pending sign-in
    pub logins: HashMap<String, Pending>,
    /// user_code -> device_code
    pub by_user: HashMap<String, String>,
}

impl Registry {
    fn persist(&mut self, what: &str, f: impl FnOnce(&mut store::Db) -> rusqlite::Result<()>) {
        if let Some(db) = self.db.as_mut() {
            if let Err(e) = f(db) {
                eprintln!("ERROR: could not save {what}: {e}");
            }
        }
    }

    pub fn account_of(&self, token_hash: &str) -> Option<&str> {
        self.tokens.get(token_hash).map(String::as_str)
    }

    /// Every live token hash of `account`.
    pub fn hashes_of(&self, account: &str) -> Vec<String> {
        self.tokens.iter().filter(|(_, a)| a.as_str() == account).map(|(h, _)| h.clone()).collect()
    }

    pub fn add_token_hash(&mut self, hash: &str, account: &str) {
        self.tokens.insert(hash.to_string(), account.to_string());
        let doc = json!({ "account": account });
        self.persist("a sign-in token", |db| db.put_doc(TOKENS, hash, &doc));
    }

    pub fn remove_token_hash(&mut self, hash: &str) {
        self.tokens.remove(hash);
        self.persist("a revoked token", |db| db.delete_doc(TOKENS, hash));
    }

    pub fn add_account(&mut self, a: Account) {
        let doc = a.to_json();
        self.persist("an account", |db| db.put_doc(ACCOUNTS, &a.id, &doc));
        self.accounts.insert(a.id.clone(), a);
    }

    pub fn meta(&self, key: &str) -> Option<String> {
        self.db.as_ref()?.meta(key).ok().flatten()
    }

    pub fn set_meta(&mut self, key: &str, value: &str) {
        self.persist(key, |db| db.set_meta(key, value));
    }

    pub fn account_by_login(&self, login: &str) -> Option<&Account> {
        self.accounts.values().find(|a| a.login == login)
    }

    /// Sets an account's password (argon2id).
    pub fn set_password(&mut self, account: &str, password: &str) -> Result<(), &'static str> {
        check_password_rules(password)?;
        use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
        let salt = SaltString::generate(&mut OsRng);
        let hash = argon2::Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| "could not hash the password")?
            .to_string();
        let doc = json!({ "hash": hash });
        self.persist("a password", |db| db.put_doc(PASSWORDS, account, &doc));
        self.passwords.insert(account.to_string(), hash);
        Ok(())
    }

    /// The account whose login and password these are. Wrong passwords lock the login for a while;
    /// an unknown login answers like a wrong password, after the same work.
    pub fn check_password(&mut self, login: &str, password: &str) -> Result<String, &'static str> {
        let now = SystemTime::now();
        if let Some((_, Some(until))) = self.failures.get(login) {
            if now < *until {
                return Err("too many wrong passwords: try again in 15 minutes");
            }
        }
        let account = self.account_by_login(login).map(|a| a.id.clone());
        let hash = account.as_ref().and_then(|a| self.passwords.get(a)).cloned();
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        // An unknown login is checked against a real hash of a random password, so it takes as long
        // as a known one and does not reveal which logins exist.
        static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let dummy = DUMMY.get_or_init(|| {
            use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
            let random = uuid::Uuid::new_v4().to_string();
            argon2::Argon2::default()
                .hash_password(random.as_bytes(), &SaltString::generate(&mut OsRng))
                .map(|h| h.to_string())
                .unwrap_or_default()
        });
        let phc = hash.clone().unwrap_or_else(|| dummy.clone());
        let ok = PasswordHash::new(&phc)
            .map(|h| argon2::Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
            .unwrap_or(false);
        match (ok && hash.is_some(), account) {
            (true, Some(a)) => {
                self.failures.remove(login);
                Ok(a)
            }
            _ => {
                let entry = self.failures.entry(login.to_string()).or_insert((0, None));
                entry.0 += 1;
                if entry.0 >= MAX_FAILURES {
                    *entry = (0, Some(now + LOCKOUT));
                }
                Err("that login and password do not match")
            }
        }
    }

    pub fn has_password(&self, account: &str) -> bool {
        self.passwords.contains_key(account)
    }

    /// A new invite link's code (shown once; only its hash is kept).
    pub fn create_invite(&mut self, by: &str) -> (String, SystemTime) {
        let code = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let expires = SystemTime::now() + INVITE_TTL;
        let doc = json!({ "createdBy": by, "createdAt": now(),
            "expiresAt": humantime::format_rfc3339_seconds(expires).to_string(), "usedBy": null });
        let id = store::token_hash(&code);
        self.persist("an invite", |db| db.put_doc(INVITES, &id, &doc));
        self.invites.insert(id, doc);
        (code, expires)
    }

    /// Whether an invite code can still be used.
    pub fn invite_open(&self, code: &str) -> bool {
        self.invites.get(&store::token_hash(code)).is_some_and(|i| {
            i["usedBy"].is_null()
                && i["expiresAt"]
                    .as_str()
                    .and_then(|e| humantime::parse_rfc3339(e).ok())
                    .is_some_and(|e| SystemTime::now() < e)
        })
    }

    /// Uses an invite: a new member account with this login and password.
    pub fn redeem_invite(&mut self, code: &str, login: &str, name: &str, password: &str) -> Result<Account, &'static str> {
        if !self.invite_open(code) {
            return Err("this invite link has expired or was already used");
        }
        check_login_rules(login)?;
        if self.account_by_login(login).is_some() {
            return Err("that login is taken");
        }
        check_password_rules(password)?;
        let name = name.trim();
        let account = Account::new_member(login, if name.is_empty() { login } else { name }, "");
        self.add_account(account.clone());
        self.set_password(&account.id, password)?;
        let id = store::token_hash(code);
        if let Some(i) = self.invites.get_mut(&id) {
            i["usedBy"] = json!(account.id);
            let doc = i.clone();
            self.persist("an invite", |db| db.put_doc(INVITES, &id, &doc));
        }
        Ok(account)
    }

    /// A new passkey challenge; returns (challenge id, challenge).
    pub fn new_challenge(&mut self, purpose: Purpose) -> (String, String) {
        self.challenges.retain(|_, c| c.created.elapsed().is_ok_and(|a| a < CHALLENGE_TTL));
        let id = uuid::Uuid::new_v4().simple().to_string();
        let challenge = crate::webauthn::challenge();
        self.challenges.insert(id.clone(), Challenge { challenge: challenge.clone(), purpose, created: SystemTime::now() });
        (id, challenge)
    }

    /// Takes (uses up) a live challenge.
    pub fn take_challenge(&mut self, id: &str) -> Option<Challenge> {
        let c = self.challenges.remove(id)?;
        c.created.elapsed().is_ok_and(|a| a < CHALLENGE_TTL).then_some(c)
    }

    pub fn add_passkey(&mut self, account: &str, cred: &crate::webauthn::Credential, name: &str) {
        let doc = json!({ "account": account, "alg": cred.alg, "publicKey": crate::store_b64(&cred.public_key),
                          "signCount": cred.sign_count, "name": name, "createdAt": now() });
        self.persist("a passkey", |db| db.put_doc(PASSKEYS, &cred.id, &doc));
        self.passkeys.insert(cred.id.clone(), doc);
    }

    /// A stored passkey: its account and credential.
    pub fn passkey(&self, id: &str) -> Option<(String, crate::webauthn::Credential)> {
        let d = self.passkeys.get(id)?;
        let cred = crate::webauthn::Credential {
            id: id.to_string(),
            alg: d["alg"].as_i64()?,
            public_key: crate::store_unb64(d["publicKey"].as_str()?)?,
            sign_count: d["signCount"].as_u64().and_then(|c| u32::try_from(c).ok()).unwrap_or(0),
        };
        Some((d["account"].as_str()?.to_string(), cred))
    }

    pub fn set_sign_count(&mut self, id: &str, count: u32) {
        if let Some(d) = self.passkeys.get_mut(id) {
            d["signCount"] = json!(count);
            let doc = d.clone();
            self.persist("a passkey", |db| db.put_doc(PASSKEYS, id, &doc));
        }
    }

    /// An account's passkeys, without their keys: `{ id, name, createdAt }`.
    pub fn passkeys_of(&self, account: &str) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .passkeys
            .iter()
            .filter(|(_, d)| d["account"] == account)
            .map(|(id, d)| json!({ "id": id, "name": d["name"], "createdAt": d["createdAt"] }))
            .collect();
        out.sort_by(|a, b| a["createdAt"].as_str().cmp(&b["createdAt"].as_str()));
        out
    }

    /// Removes one of an account's passkeys; false if it is not theirs.
    pub fn remove_passkey(&mut self, account: &str, id: &str) -> bool {
        if self.passkeys.get(id).is_none_or(|d| d["account"] != account) {
            return false;
        }
        self.passkeys.remove(id);
        self.persist("a passkey", |db| db.delete_doc(PASSKEYS, id));
        true
    }

    /// Removes a member: the account, its password and every token. Its store is the caller's to drop.
    pub fn remove_account(&mut self, account: &str) {
        self.accounts.remove(account);
        self.persist("an account", |db| db.delete_doc(ACCOUNTS, account));
        if self.passwords.remove(account).is_some() {
            self.persist("a password", |db| db.delete_doc(PASSWORDS, account));
        }
        for hash in self.hashes_of(account) {
            self.remove_token_hash(&hash);
        }
        let keys: Vec<String> = self.passkeys.iter().filter(|(_, d)| d["account"] == account).map(|(k, _)| k.clone()).collect();
        for k in keys {
            self.remove_passkey(account, &k);
        }
    }

    /// The device sign-in waiting under `user_code`: when it started. `None` once it is approved,
    /// denied or expired, or for an unknown code.
    pub fn pending_login(&self, user_code: &str) -> Option<SystemTime> {
        let p = self.logins.get(self.by_user.get(user_code)?)?;
        (p.token.is_none() && !p.denied && !p.expired()).then_some(p.created)
    }
}

/// The registry and every account's store.
pub struct World {
    pub registry: Arc<Mutex<Registry>>,
    stores: Mutex<HashMap<String, Arc<Mutex<Store>>>>,
    /// The registry file; `None` keeps everything in memory.
    data: Option<PathBuf>,
}

impl World {
    /// Opens the registry at `data` (`:memory:` keeps nothing), creating the owner account on first
    /// start. A server from before accounts has its sign-in tokens adopted by the owner.
    pub fn open(data: &str) -> World {
        let db = store::Db::open(data).unwrap_or_else(|e| panic!("cannot open the database {data}: {e}"));
        let loaded = db.load().unwrap_or_else(|e| panic!("cannot read the database {data}: {e}"));
        let mut reg = Registry::default();
        for (collection, id, doc) in &loaded.docs {
            match collection.as_str() {
                ACCOUNTS => {
                    if let Some(a) = Account::from_json(doc) {
                        reg.accounts.insert(id.clone(), a);
                    }
                }
                TOKENS => {
                    if let Some(a) = doc["account"].as_str() {
                        reg.tokens.insert(id.clone(), a.to_string());
                    }
                }
                PASSWORDS => {
                    if let Some(h) = doc["hash"].as_str() {
                        reg.passwords.insert(id.clone(), h.to_string());
                    }
                }
                INVITES => {
                    reg.invites.insert(id.clone(), doc.clone());
                }
                PASSKEYS => {
                    reg.passkeys.insert(id.clone(), doc.clone());
                }
                _ => {}
            }
        }
        reg.db = Some(db);
        if !reg.accounts.contains_key(OWNER_ID) {
            reg.add_account(Account {
                id: OWNER_ID.into(),
                login: "owner".into(),
                tenant: OWNER_TENANT.into(),
                name: "Owner".into(),
                email: "you@localhost".into(),
                role: "owner".into(),
                created_at: now(),
            });
            // Before accounts, every token was the one user's: they are the owner's now.
            for hash in &loaded.token_hashes {
                reg.add_token_hash(hash, OWNER_ID);
            }
        }
        World {
            registry: Arc::new(Mutex::new(reg)),
            stores: Mutex::new(HashMap::new()),
            data: (data != ":memory:").then(|| PathBuf::from(data)),
        }
    }

    /// Removes a member account: its registry entries, its loaded store and its file.
    pub fn remove(&self, account: &str) {
        if account == OWNER_ID {
            return;
        }
        self.registry.lock().unwrap().remove_account(account);
        self.stores.lock().unwrap().remove(account);
        if self.data.is_some() {
            let path = self.store_path(account);
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{path}{suffix}"));
            }
        }
    }

    /// Where an account's store lives: the owner shares the registry's file.
    fn store_path(&self, account: &str) -> String {
        match &self.data {
            None => ":memory:".into(),
            Some(registry) if account == OWNER_ID => registry.display().to_string(),
            Some(registry) => {
                let dir = registry.parent().map(PathBuf::from).unwrap_or_default().join("accounts");
                dir.join(format!("{account}.db")).display().to_string()
            }
        }
    }

    /// The store of `account`, loaded on first use; `None` for an unknown account. Never call this
    /// while holding the registry lock.
    pub fn store(&self, account: &str) -> Option<Arc<Mutex<Store>>> {
        let info = self.registry.lock().unwrap().accounts.get(account).cloned()?;
        let mut stores = self.stores.lock().unwrap();
        if let Some(s) = stores.get(account) {
            return Some(s.clone());
        }
        let path = self.store_path(account);
        let db = store::Db::open(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
        let loaded = db.load().unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
        let mut docs: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
        for (c, i, d) in loaded.docs {
            if !c.starts_with("registry.") {
                docs.entry(c).or_default().insert(i, d);
            }
        }
        let store = Store {
            account: info,
            registry: self.registry.clone(),
            devices: loaded.devices,
            org_settings: loaded.org_settings,
            sync: sync::SyncState::restore(loaded.sessions, loaded.threads),
            docs,
            db: Some(db),
        };
        let store = Arc::new(Mutex::new(store));
        stores.insert(account.to_string(), store.clone());
        Some(store)
    }

    /// A short summary for the start-up line.
    pub fn summary(&self) -> String {
        let n = self.registry.lock().unwrap().accounts.len();
        let owner = self.store(OWNER_ID).expect("owner account");
        let s = owner.lock().unwrap();
        format!(
            "{n} account(s); owner: {} devices, {} synced threads",
            s.devices.len(),
            sync::thread_count(&s)
        )
    }
}
