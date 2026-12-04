//! Typed shapes from the public `openapi.json` contract (only the fields the thin
//! read slice needs; serde ignores the rest).
//!
//! Some fields mirror the contract for completeness and aren't read yet.
#![allow(dead_code)]

use serde::Deserialize;

/// `startDeviceLogin` response — OAuth 2.0 device grant (RFC 8628).
#[derive(Debug, Deserialize)]
pub struct DeviceAuth {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    pub interval: u64,
}

/// `pollDeviceLogin` success response.
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub ui_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Whoami {
    pub kind: String,
    pub tenant_id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub encryption_key: String,
    #[serde(default)]
    pub signing_key: Option<String>,
    pub state: String,
}

/// `listDevices` response. `trust` is `"approvals"` or `"gateway"` — nectere always answers `"approvals"`.
#[derive(Debug, Deserialize)]
pub struct DeviceList {
    pub devices: Vec<Device>,
    pub trust: String,
}
