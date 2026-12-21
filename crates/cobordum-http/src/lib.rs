//! Driving Axum HTTP/SSE/WebSocket/MCP/Observability Adapter.
//!
//! Strict Dependency Rule: depends ONLY on `cobordum-domain`, `cobordum-ports`, and `cobordum-app`.

pub mod auth_extract;
pub mod daemon_ws;
pub mod error;
pub mod routes;
pub mod sse;

pub use routes::{build_metrics_router, build_router};
