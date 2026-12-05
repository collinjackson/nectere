//! Remote control of a running Code session: the runner lease and encrypted, signed commands.
//!
//! Contract area "Nexus Gateway › Synced sessions". This module owns these operations (still to do):
//!
//! - `GET /v1/threads/{threadId}/control`
//! - `PUT /v1/threads/{threadId}/control`
//! - `POST /v1/threads/{threadId}/commands`
//! - `GET /v1/threads/{threadId}/commands`
//! - `GET /v1/threads/{threadId}/commands/{commandId}`
//! - `POST /v1/threads/{threadId}/commands/{commandId}/claim`
//! - `POST /v1/threads/{threadId}/commands/{commandId}/result`
//! - `POST /v1/threads/{threadId}/commands/{commandId}/cancel`
//! - `GET /v1/devices/{runnerDeviceId}/code-commands`

use crate::App;
use axum::Router;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
}
