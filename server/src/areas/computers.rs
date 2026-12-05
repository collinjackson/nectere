//! Phone-to-computer requests (encrypted, signed) and pairing by QR through the relay.
//!
//! Contract area "Nexus Gateway › Computers". This module owns these operations (still to do):
//!
//! - `GET /v1/computers`
//! - `GET /v1/computers/stream`
//! - `PUT /v1/computers/{computerId}/presence`
//! - `POST /v1/computers/{computerId}/requests`
//! - `GET /v1/computers/{computerId}/requests/inbox`
//! - `GET /v1/computers/{computerId}/requests/{id}`
//! - `POST /v1/computers/{computerId}/requests/{id}/claim`
//! - `POST /v1/computers/{computerId}/requests/{id}/reply`
//! - `POST /v1/devices/{inviterDeviceId}/pairing-requests`
//! - `GET /v1/devices/{inviterDeviceId}/pairing-requests`
//! - `POST /v1/devices/{inviterDeviceId}/pairing-requests/{id}/finish`

use crate::App;
use axum::Router;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
}
