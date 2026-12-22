//! Driving Axum HTTP/SSE/WebSocket/MCP/Observability Adapter.
//!
//! Strict Dependency Rule: depends ONLY on `cobordum-domain`, `cobordum-ports`, and `cobordum-app`.

pub mod auth_extract;
pub mod daemon_ws;
pub mod error;
pub mod routes;
pub mod sse;

pub use routes::{build_metrics_router, build_router};

/// Optional shutdown signal and drain ticket. Upgraded sockets retain a
/// receiver through cleanup. Factory tasks retain one through publication,
/// even if the response connection is lost.
#[derive(Debug, Clone)]
pub struct ServerShutdown(pub tokio::sync::watch::Receiver<bool>);

async fn wait_for_shutdown(shutdown: &mut Option<axum::Extension<ServerShutdown>>) {
    let Some(axum::Extension(ServerShutdown(rx))) = shutdown else {
        return std::future::pending().await;
    };
    let _ = rx.wait_for(|&stop| stop).await;
}
