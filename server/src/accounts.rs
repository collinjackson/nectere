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

/// How long a device sign-in code lives (`expires_in`).
pub const LOGIN_TTL: std::time::Duration = std::time::Duration::from_secs(900);

#[derive(Clone, Debug)]
pub struct Account {
    /// The person id (`userId`, `personId`).
    pub id: String,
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
        json!({ "id": self.id, "tenant": self.tenant, "name": self.name, "email": self.email,
                "role": self.role, "createdAt": self.created_at })
    }

    fn from_json(v: &Value) -> Option<Account> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        Some(Account {
            id: s("id")?,
            tenant: s("tenant")?,
            name: s("name").unwrap_or_default(),
            email: s("email").unwrap_or_default(),
            role: s("role").unwrap_or_else(|| "member".into()),
            created_at: s("createdAt").unwrap_or_default(),
        })
    }

    /// A new member account with fresh ids.
    pub fn new_member(name: &str, email: &str) -> Account {
        let short = || uuid::Uuid::new_v4().simple().to_string()[..20].to_string();
        Account {
            id: format!("usr_{}", short()),
            tenant: format!("org_{}", short()),
            name: name.to_string(),
            email: email.to_string(),
            role: "member".into(),
            created_at: now(),
        }
    }
}

pub fn now() -> String {
    humantime::format_rfc3339_seconds(SystemTime::now()).to_string()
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
                _ => {}
            }
        }
        reg.db = Some(db);
        if !reg.accounts.contains_key(OWNER_ID) {
            reg.add_account(Account {
                id: OWNER_ID.into(),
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
