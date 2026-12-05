//! Sign-in tokens, logout, and approving a pending sign-in from a signed-in app.
//!
//! Contract area "Nexus Gateway › Auth". This module owns these operations (still to do):
//!
//! - `GET /v1/auth/tokens`
//! - `POST /v1/auth/tokens`
//! - `DELETE /v1/auth/tokens/{id}`
//! - `POST /v1/auth/scoped-keys/revoke`
//! - `POST /v1/auth/logout`
//! - `GET /v1/auth/device/{code}`
//! - `POST /v1/auth/device/approve`
//! - `POST /v1/auth/authorize`
//! - `GET /v1/desktop/download-access`

use crate::App;
use axum::Router;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
}
