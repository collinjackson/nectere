//! The API areas of the Nexus contract beyond the core sign-in, devices and sync in `main.rs` and
//! `sync.rs`. Each area is one module with its own routes; its state lives in the generic document
//! store (`Store::doc_*`), so areas never change the database schema.

use crate::App;
use axum::Router;

pub mod auth;
pub mod devices;
pub mod threads;
pub mod control;
pub mod computers;
pub mod agents;
pub mod link;

pub fn routes() -> Router<App> {
    Router::new()
        .merge(auth::routes())
        .merge(devices::routes())
        .merge(threads::routes())
        .merge(control::routes())
        .merge(computers::routes())
        .merge(agents::routes())
        .merge(link::routes())
}
