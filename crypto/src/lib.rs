//! Open client crypto for the Nexus wire protocol.
//!
//! `e2e.rs` is vendored VERBATIM from nexus-xyz/nexus
//! `crates/nexus-client/src/e2e.rs` (MIT, (c) 2025-2026 Nexus Laboratories, Inc.
//! — see LICENSE-NEXUS-MIT). We vendor the public MIT implementation so the
//! Flutter client can FFI the real protocol crypto instead of reimplementing it.
pub mod e2e;
