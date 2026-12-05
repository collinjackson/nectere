//! Device revocation and recovery, per-device key listings, and organization/team key copies.
//!
//! Contract area "Nexus Gateway › Devices". This module owns these operations (still to do):
//!
//! - `GET /v1/orgs/members/{userId}/holders`
//! - `POST /v1/devices/recover`
//! - `POST /v1/devices/recover/challenge`
//! - `POST /v1/devices/{id}/revoke`
//! - `GET /v1/devices/{id}/keys`
//! - `PUT /v1/threads/{threadId}/org-key`
//! - `GET /v1/threads/{threadId}/org-keys`
//! - `PUT /v1/threads/{threadId}/team-key`
//! - `GET /v1/threads/{threadId}/team-keys`
//! - `PUT /v1/orgs/recovery-key`
//! - `GET /v1/orgs/recovery-key`
//! - `GET /v1/orgs/recovery-key/coverage`
//! - `GET /v1/orgs/team-key`
//! - `POST /v1/orgs/team-key`
//! - `PUT /v1/orgs/team-key/copies`

use crate::App;
use axum::Router;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
}
