//! HTTP client for the Nexus wire protocol, built to the public `openapi.json`.
//!
//! Thin read slice: OAuth device-flow sign-in, then `whoami` / `list_devices` /
//! `list_sessions`. Decryption of sealed session events (via the `nectere-crypto`
//! crate) is the next increment.

pub mod models;

use anyhow::{bail, Result};
use models::*;
use std::time::{Duration, Instant};

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

pub struct Client {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
}

impl Client {
    pub fn new(base: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base.into().trim_end_matches('/').to_string(),
            token: None,
        }
    }

    pub fn with_token(mut self, token: String) -> Self {
        self.token = Some(token);
        self
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        let b = self.http.get(self.url(path));
        match &self.token {
            Some(t) => b.bearer_auth(t),
            None => b,
        }
    }

    /// Start the device-authorization flow.
    pub async fn start_device_login(&self, client: &str) -> Result<DeviceAuth> {
        let r = self
            .http
            .post(self.url("/v1/auth/device"))
            .json(&serde_json::json!({ "client": client }))
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("start device login: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    /// Poll the token endpoint until the user approves, or the login expires.
    pub async fn poll_token(&self, device_code: &str, interval: u64, expires_in: u64) -> Result<TokenResponse> {
        let deadline = Instant::now() + Duration::from_secs(expires_in.max(60));
        let mut wait = interval.max(1);
        loop {
            if Instant::now() >= deadline {
                bail!("device login expired before approval");
            }
            tokio::time::sleep(Duration::from_secs(wait)).await;
            let r = self
                .http
                .post(self.url("/v1/auth/token"))
                .json(&serde_json::json!({ "device_code": device_code, "grant_type": DEVICE_GRANT }))
                .send()
                .await?;
            let status = r.status();
            if status.is_success() {
                return Ok(r.json().await?);
            }
            let body: serde_json::Value = r.json().await.unwrap_or(serde_json::Value::Null);
            let code = body
                .get("error")
                .and_then(|e| e.get("code").and_then(|c| c.as_str()).or_else(|| e.as_str()));
            match code {
                Some("authorization_pending") => {}
                Some("slow_down") => wait += 5,
                Some(e) => bail!("device login failed: {e}"),
                None => bail!("token endpoint returned {status}: {body}"),
            }
        }
    }

    pub async fn whoami(&self) -> Result<Whoami> {
        let r = self.get("/v1/auth/whoami").send().await?;
        if !r.status().is_success() {
            bail!("whoami: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    pub async fn list_devices(&self) -> Result<DeviceList> {
        let r = self.get("/v1/devices").send().await?;
        if !r.status().is_success() {
            bail!("devices: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    /// `GET /v1/threads` — the synced sessions, newest activity first.
    pub async fn list_threads(&self) -> Result<Vec<serde_json::Value>> {
        let r = self.get("/v1/threads").send().await?;
        if !r.status().is_success() {
            bail!("threads: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        let v: serde_json::Value = r.json().await?;
        Ok(v["threads"].as_array().cloned().unwrap_or_default())
    }

    /// `GET /v1/threads/{id}/events` — a page of sealed events after `after` (-1 for the start):
    /// `{events: [{seq, keyVersion, sealed}], more}`.
    pub async fn thread_events(&self, thread: &str, after: i64, limit: u32) -> Result<serde_json::Value> {
        let r = self.get(&format!("/v1/threads/{thread}/events?after={after}&limit={limit}")).send().await?;
        if !r.status().is_success() {
            bail!("events: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    /// `GET /v1/threads/{id}/keys` — this device's locked copy of the thread's content key at
    /// `version`: `{lockedKey, signature, senderDeviceId}`.
    pub async fn thread_key(&self, thread: &str, device: &str, version: i64) -> Result<serde_json::Value> {
        let r = self.get(&format!("/v1/threads/{thread}/keys?device={device}&version={version}")).send().await?;
        if !r.status().is_success() {
            bail!("thread key: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    /// Returns the raw JSON for now — the list envelope shape is still being pinned.
    pub async fn list_sessions(&self) -> Result<serde_json::Value> {
        let r = self.get("/v1/agents/sessions").send().await?;
        if !r.status().is_success() {
            bail!("sessions: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }
}

impl Client {
    fn post(&self, path: &str, body: &serde_json::Value) -> reqwest::RequestBuilder {
        let b = self.http.post(self.url(path)).json(body);
        match &self.token {
            Some(t) => b.bearer_auth(t),
            None => b,
        }
    }

    /// `POST /v1/devices` — register this device's public keys (base64url).
    pub async fn register_device(&self, name: &str, encryption_key: &str, signing_key: &str) -> Result<Device> {
        let body = serde_json::json!({
            "name": name, "kind": "device",
            "encryptionKey": encryption_key, "signingKey": signing_key,
        });
        let r = self.post("/v1/devices", &body).send().await?;
        if !r.status().is_success() {
            bail!("register device: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    /// `POST /v1/devices/{id}/approve` — vouch for a pending device as a trusted approver.
    pub async fn approve_device(
        &self,
        device_id: &str,
        approver_device_id: &str,
        signature: &str,
        handover: &str,
    ) -> Result<Device> {
        let body = serde_json::json!({
            "approverDeviceId": approver_device_id,
            "signature": signature,
            "handover": handover,
        });
        let r = self.post(&format!("/v1/devices/{device_id}/approve"), &body).send().await?;
        if !r.status().is_success() {
            bail!("approve device: {} {}", r.status(), r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }
}
