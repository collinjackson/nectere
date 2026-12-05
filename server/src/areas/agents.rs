//! Agent routes and policy, session exports, the assistant's conversations, agent memory and profiles.
//!
//! Contract area "Nexus Gateway › Agents". This module owns these operations (still to do):
//!
//! - `GET /v1/agents/policy`
//! - `POST /v1/agents/policy`
//! - `POST /v1/agents/route`
//! - `GET /v1/agents/sessions/export.csv`
//! - `GET /v1/agents/sessions/export.jsonl`
//! - `PUT /v1/agents/access`
//! - `GET /v1/agents/conversations`
//! - `POST /v1/agents/conversations`
//! - `GET /v1/agents/conversations/{id}`
//! - `PATCH /v1/agents/conversations/{id}`
//! - `POST /v1/agents/conversations/{id}/messages`
//! - `POST /v1/agents/conversations/{id}/archive`
//! - `DELETE /v1/agents/memory`
//! - `GET /v1/agents/memory/{collection}`
//! - `GET /v1/agents/memory/{collection}/{key}`
//! - `PUT /v1/agents/memory/{collection}/{key}`
//! - `DELETE /v1/agents/memory/{collection}/{key}`
//! - `GET /v1/agents/profiles/{id}`
//! - `PUT /v1/agents/profiles/{id}`
//! - `DELETE /v1/agents/profiles/{id}`
//! - `GET /v1/agents/profiles`
//! - `POST /v1/agents/profiles`

use crate::App;
use axum::Router;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
}
