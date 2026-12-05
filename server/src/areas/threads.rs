//! The rest of the synced-session store: delete, privacy, follow, ratings, the live stream and presence.
//!
//! Contract area "Nexus Gateway › Session store". This module owns these operations (still to do):
//!
//! - `DELETE /v1/threads/{threadId}`
//! - `PUT /v1/threads/{threadId}/private`
//! - `PUT /v1/threads/{threadId}/follow`
//! - `DELETE /v1/threads/{threadId}/follow`
//! - `GET /v1/threads/{threadId}/answer-ratings`
//! - `PUT /v1/threads/{threadId}/answer-ratings/{answerSeq}`
//! - `GET /v1/threads/{threadId}/org-answer-ratings`
//! - `GET /v1/threads/{threadId}/stream`
//! - `POST /v1/threads/{threadId}/presence`

use crate::App;
use axum::Router;

/// This area's routes, merged into the server's router.
pub fn routes() -> Router<App> {
    Router::new()
}
