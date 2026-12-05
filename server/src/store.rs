//! Durable state: one SQLite file. Handlers work on the in-memory `Store` and write each change
//! through here; on start the server loads everything back.
//!
//! Sign-in tokens are kept only as SHA-256 hashes, so a copy of the file does not hold working
//! tokens. Synced session content is ciphertext already (the server never has its keys).

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

pub struct Db(Connection);

/// SHA-256 of a bearer token, hex. Only hashes are stored or compared.
pub fn token_hash(token: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What the server loads at start.
#[derive(Default)]
pub struct Loaded {
    pub token_hashes: Vec<String>,
    pub devices: Vec<Value>,
    pub org_settings: serde_json::Map<String, Value>,
    pub sessions: Vec<Value>,
    /// (thread id, metadata, events in order, key copies)
    pub threads: Vec<(String, Value, Vec<Value>, Vec<Value>)>,
    /// (collection, id, document) from the generic `docs` table
    pub docs: Vec<(String, String, Value)>,
}

impl Db {
    /// Opens (creating if needed) the database at `path`; `:memory:` keeps nothing.
    pub fn open(path: &str) -> rusqlite::Result<Db> {
        if path != ":memory:" {
            if let Some(dir) = std::path::Path::new(path).parent() {
                let _ = std::fs::create_dir_all(dir);
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
             CREATE TABLE IF NOT EXISTS devices (pos INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, doc TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS sessions (pos INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, doc TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS threads (id TEXT PRIMARY KEY, doc TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS events (thread TEXT NOT NULL, seq INTEGER NOT NULL, doc TEXT NOT NULL, PRIMARY KEY (thread, seq));
             CREATE TABLE IF NOT EXISTS docs (collection TEXT NOT NULL, id TEXT NOT NULL, doc TEXT NOT NULL, PRIMARY KEY (collection, id));
             CREATE TABLE IF NOT EXISTS thread_keys (thread TEXT NOT NULL, version INTEGER NOT NULL, device TEXT NOT NULL, doc TEXT NOT NULL, PRIMARY KEY (thread, version, device));",
        )?;
        // Owner-only file permissions (it holds token hashes and the owner token).
        #[cfg(unix)]
        if path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Db(conn))
    }

    pub fn meta(&self, key: &str) -> rusqlite::Result<Option<String>> {
        self.0.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0)).optional()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        self.0.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn add_token_hash(&self, hash: &str) -> rusqlite::Result<()> {
        self.0.execute("INSERT OR IGNORE INTO tokens (hash) VALUES (?1)", params![hash])?;
        Ok(())
    }

    pub fn put_device(&self, device: &Value) -> rusqlite::Result<()> {
        self.0.execute(
            "INSERT INTO devices (id, doc) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET doc = excluded.doc",
            params![device["id"].as_str().unwrap_or_default(), device.to_string()],
        )?;
        Ok(())
    }

    pub fn put_session(&self, session: &Value) -> rusqlite::Result<()> {
        self.0.execute(
            "INSERT INTO sessions (id, doc) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET doc = excluded.doc",
            params![session["id"].as_str().unwrap_or_default(), session.to_string()],
        )?;
        Ok(())
    }

    /// A thread's metadata and the events it just appended, in one transaction.
    pub fn put_thread(&mut self, id: &str, meta: &Value, new_events: &[Value]) -> rusqlite::Result<()> {
        let tx = self.0.transaction()?;
        tx.execute(
            "INSERT INTO threads (id, doc) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET doc = excluded.doc",
            params![id, meta.to_string()],
        )?;
        for e in new_events {
            tx.execute(
                "INSERT INTO events (thread, seq, doc) VALUES (?1, ?2, ?3)",
                params![id, e["seq"].as_i64().unwrap_or_default(), e.to_string()],
            )?;
        }
        tx.commit()
    }

    /// A thread's metadata and the key copies just stored, in one transaction.
    pub fn put_thread_keys(&mut self, id: &str, meta: &Value, copies: &[Value]) -> rusqlite::Result<()> {
        let tx = self.0.transaction()?;
        tx.execute(
            "INSERT INTO threads (id, doc) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET doc = excluded.doc",
            params![id, meta.to_string()],
        )?;
        for k in copies {
            tx.execute(
                "INSERT OR IGNORE INTO thread_keys (thread, version, device, doc) VALUES (?1, ?2, ?3, ?4)",
                params![id, k["keyVersion"].as_i64().unwrap_or_default(), k["deviceId"].as_str().unwrap_or_default(), k.to_string()],
            )?;
        }
        tx.commit()
    }

    /// Deletes every thread key copy locked to holder `device` (on revoke).
    pub fn delete_holder_thread_keys(&self, device: &str) -> rusqlite::Result<()> {
        self.0.execute("DELETE FROM thread_keys WHERE device = ?1", params![device])?;
        Ok(())
    }

    /// Writes one document of a collection (the generic store the API areas use).
    #[allow(dead_code)] // for areas/; drop once they use it
    pub fn put_doc(&self, collection: &str, id: &str, doc: &Value) -> rusqlite::Result<()> {
        self.0.execute(
            "INSERT INTO docs (collection, id, doc) VALUES (?1, ?2, ?3) ON CONFLICT(collection, id) DO UPDATE SET doc = excluded.doc",
            params![collection, id, doc.to_string()],
        )?;
        Ok(())
    }

    #[allow(dead_code)] // for areas/; drop once they use it
    pub fn delete_doc(&self, collection: &str, id: &str) -> rusqlite::Result<()> {
        self.0.execute("DELETE FROM docs WHERE collection = ?1 AND id = ?2", params![collection, id])?;
        Ok(())
    }

    /// Removes a synced thread with its events and key copies.
    #[allow(dead_code)] // for areas/; drop once they use it
    pub fn delete_thread(&mut self, id: &str) -> rusqlite::Result<()> {
        let tx = self.0.transaction()?;
        for table in ["events", "thread_keys"] {
            tx.execute(&format!("DELETE FROM {table} WHERE thread = ?1"), params![id])?;
        }
        tx.execute("DELETE FROM threads WHERE id = ?1", params![id])?;
        tx.commit()
    }

    #[allow(dead_code)] // for areas/; drop once they use it
    pub fn delete_session(&self, id: &str) -> rusqlite::Result<()> {
        self.0.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        Ok(())
    }

    #[allow(dead_code)] // for areas/; drop once they use it
    pub fn delete_token_hash(&self, hash: &str) -> rusqlite::Result<()> {
        self.0.execute("DELETE FROM tokens WHERE hash = ?1", params![hash])?;
        Ok(())
    }

    pub fn load(&self) -> rusqlite::Result<Loaded> {
        let docs = |sql: &str, arg: Option<&str>| -> rusqlite::Result<Vec<Value>> {
            let mut st = self.0.prepare(sql)?;
            let map = |r: &rusqlite::Row| r.get::<_, String>(0);
            let rows: Vec<String> = match arg {
                Some(a) => st.query_map(params![a], map)?.collect::<Result<_, _>>()?,
                None => st.query_map([], map)?.collect::<Result<_, _>>()?,
            };
            Ok(rows.iter().filter_map(|t| serde_json::from_str(t).ok()).collect())
        };
        let mut out = Loaded::default();
        let mut st = self.0.prepare("SELECT hash FROM tokens")?;
        out.token_hashes = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        out.devices = docs("SELECT doc FROM devices ORDER BY pos", None)?;
        out.sessions = docs("SELECT doc FROM sessions ORDER BY pos", None)?;
        if let Some(Value::Object(m)) = self.meta("org_settings")?.and_then(|t| serde_json::from_str(&t).ok()) {
            out.org_settings = m;
        }
        let mut st = self.0.prepare("SELECT collection, id, doc FROM docs ORDER BY collection, id")?;
        let rows: Vec<(String, String, String)> =
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        out.docs = rows.into_iter().filter_map(|(c, i, d)| Some((c, i, serde_json::from_str(&d).ok()?))).collect();
        let mut st = self.0.prepare("SELECT id, doc FROM threads")?;
        let threads: Vec<(String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        for (id, meta) in threads {
            let events = docs("SELECT doc FROM events WHERE thread = ?1 ORDER BY seq", Some(&id))?;
            let keys = docs("SELECT doc FROM thread_keys WHERE thread = ?1 ORDER BY version, device", Some(&id))?;
            out.threads.push((id, serde_json::from_str(&meta).unwrap_or(Value::Null), events, keys));
        }
        Ok(out)
    }
}
