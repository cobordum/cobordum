//! Segregated Hexagonal Port traits (SOLID Interface Segregation & Dependency Inversion).
//!
//! Zero concrete infrastructure dependencies live here.

pub mod clock;
pub mod crypto;
pub mod event_bus;
pub mod factory_tree;
pub mod identity_provider;
pub mod machine_provider;
pub mod mcp;
pub mod model_provider;
pub mod observability;
pub mod rate_limit;
pub mod sandbox_zone;
pub mod storage;
pub mod web_access;
