//! Pure Hexagonal domain core for Cobordum.
//!
//! Strict Dependency Rule: this crate has ZERO infrastructure, async runtime,
//! HTTP, SQL, or filesystem dependencies.

pub mod agent_config;
pub mod audit;
pub mod bearer_token;
pub mod budget;
pub mod compaction;
pub mod cron;
pub mod error;
pub mod eval;
pub mod events;
pub mod execution;
pub mod factory_checkpoint;
pub mod guardrails;
pub mod identity;
pub mod integration;
pub mod interaction;
pub mod learning;
pub mod machine;
pub mod memory;
pub mod model_limits;
pub mod oidc;
pub mod open_factory;
pub mod permission;
pub mod public_id;
pub mod rbac;
pub mod sandbox_contract;
pub mod secret;
pub mod skill;
pub mod ssrf;
pub mod swarm;
pub mod tool_catalog;
pub mod usage;
pub mod webhook;

/// Inclusive upper bound on public sequence numbers that must round-trip
/// exactly through signed database columns and JSON number consumers.
pub const MAX_EXACT_SEQUENCE: i64 = (1_i64 << 53) - 1;
