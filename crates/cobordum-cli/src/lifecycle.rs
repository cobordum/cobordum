//! Server listeners and coordinated shutdown for long-running roles.
use super::{
    Application, DomainError, DomainResult, run_worker_loop, shutdown_signal, wait_for_shutdown,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

// The API deployment allows 30s including 5s of pre-stop time. Maintenance
// has 15s. Reserve some of each budget for unwinding and process exit.
const HTTP_GRACE: Duration = Duration::from_secs(20);
const MAINTENANCE_GRACE: Duration = Duration::from_secs(10);
const ALL_IN_ONE_GRACE: Duration = Duration::from_secs(30);

pub(super) const DEFAULT_METRICS_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090);

pub(super) struct HttpListeners {
    api: TcpListener,
    metrics: TcpListener,
}

impl HttpListeners {
    /// Acquire both listeners before a local server starts consuming work.
    pub(super) async fn bind(api: SocketAddr, metrics: SocketAddr) -> DomainResult<Self> {
        if api == metrics && api.port() != 0 {
            return Err(DomainError::validation(format!(
                "listen_addr ({api}) and metrics_addr ({metrics}) must be distinct sockets"
            )));
        }
        let api = TcpListener::bind(api)
            .await
            .map_err(|e| DomainError::internal(format!("bind API {api} failed: {e}")))?;
        let metrics = TcpListener::bind(metrics)
            .await
            .map_err(|e| DomainError::internal(format!("bind metrics {metrics} failed: {e}")))?;
        Ok(Self { api, metrics })
    }

    pub(super) async fn serve(
        self,
        app: Application,
        shutdown: impl Future<Output = ()>,
    ) -> DomainResult<()> {
        // The last HTTP receiver drops after daemon disconnect cleanup and
        // any in-flight factory task, even if its caller already disconnected.
        let (stop, mut api_rx) = watch::channel(false);
        let mut metrics_rx = stop.subscribe();
        let router = cobordum_http::build_router(app.clone()).layer(axum::Extension(
            cobordum_http::ServerShutdown(stop.subscribe()),
        ));
        let runtime = app.agent_runtime.clone();
        let metrics_router = cobordum_http::build_metrics_router(app);
        tracing::info!(
            listen_addr = ?self.api.local_addr().ok(),
            metrics_addr = ?self.metrics.local_addr().ok(),
            "public API and observability listeners online"
        );
        let api = axum::serve(self.api, router).with_graceful_shutdown(async move {
            wait_for_shutdown(&mut api_rx).await;
        });
        let metrics =
            axum::serve(self.metrics, metrics_router).with_graceful_shutdown(async move {
                wait_for_shutdown(&mut metrics_rx).await;
            });
        let servers = async {
            tokio::try_join!(api, metrics)
                .map_err(|e| DomainError::internal(format!("HTTP server error: {e}")))?;
            stop.closed().await;
            // An approved tool can still be running for a client that left.
            runtime.wait_for_detached().await;
            Ok(())
        };
        tokio::pin!(servers);
        tokio::select! {
            result = &mut servers => result,
            _ = shutdown => {
                let _ = stop.send(true);
                timeout(HTTP_GRACE, servers).await
                    .map_err(|_| DomainError::internal("HTTP shutdown grace period elapsed"))?
            }
        }
    }

    pub(super) async fn serve_all(self, app: Application) -> DomainResult<()> {
        let (stop, mut api_rx) = watch::channel(false);
        let mut maint_rx = stop.subscribe();
        let mut tasks = JoinSet::new();
        tasks.spawn(run_worker_loop(
            app.clone(),
            super::RuntimeRole::DevAllInOne,
            stop.subscribe(),
        ));
        let maintenance = app.clone();
        tasks.spawn(async move {
            run_maintenance(
                maintenance,
                Duration::from_secs(30),
                true,
                wait_for_shutdown(&mut maint_rx),
            )
            .await
        });
        tasks.spawn(async move { self.serve(app, wait_for_shutdown(&mut api_rx)).await });

        // A failed component also stops its peers. Keep polling every task
        // during shutdown so the worker retains its full 25s drain period.
        let mut result = tokio::select! {
            _ = shutdown_signal() => Ok(()),
            completed = tasks.join_next() => match completed {
                Some(Ok(Err(e))) => Err(e),
                Some(Err(e)) => Err(DomainError::internal(format!("server task failed: {e}"))),
                _ => Err(DomainError::internal("server task stopped unexpectedly")),
            },
        };
        let _ = stop.send(true);
        let drain = async {
            while let Some(completed) = tasks.join_next().await {
                let outcome = completed.unwrap_or_else(|e| {
                    Err(DomainError::internal(format!("server task failed: {e}")))
                });
                if result.is_ok() {
                    result = outcome;
                }
            }
        };
        timeout(ALL_IN_ONE_GRACE, drain)
            .await
            .map_err(|_| DomainError::internal("server shutdown grace period elapsed"))?;
        result
    }
}

/// Workers and maintenance have no default address: several roles can share a
/// host. For the same reason a shared setting must not stop them from working.
pub(super) async fn bind_role_metrics(addr: Option<SocketAddr>) -> Option<TcpListener> {
    let addr = addr?;
    match TcpListener::bind(addr).await {
        Ok(listener) => Some(listener),
        Err(error) => {
            tracing::error!(%addr, %error, "metrics listener unavailable; continuing without it");
            None
        }
    }
}

/// Serve this process's own metrics until `role` ends, including its drain.
pub(super) async fn with_metrics(
    app: Application,
    listener: Option<TcpListener>,
    role: impl Future<Output = DomainResult<()>>,
) -> DomainResult<()> {
    let Some(listener) = listener else {
        return role.await;
    };
    tracing::info!(metrics_addr = ?listener.local_addr().ok(), "observability listener online");
    let server = axum::serve(listener, cobordum_http::build_metrics_router(app));
    tokio::select! {
        result = role => result,
        result = async { server.await } => {
            result.map_err(|e| DomainError::internal(format!("metrics server error: {e}")))
        }
    }
}

pub(super) async fn run_maintenance(
    app: Application,
    interval: Duration,
    mut immediate: bool,
    shutdown: impl Future<Output = ()>,
) -> DomainResult<()> {
    // A single subscription spans both sleep and execution. Recreating the
    // signal future every iteration loses SIGTERM while a job is running.
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => return Ok(()),
            _ = tokio::time::sleep(if immediate {Duration::ZERO} else {interval}) => {}
        }
        immediate = false;
        let cycle = app.platform.run_maintenance_cycle();
        tokio::pin!(cycle);
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                return timeout(MAINTENANCE_GRACE, cycle).await
                    .map_err(|_| DomainError::internal("maintenance shutdown grace period elapsed"))?
                    .map(|_| ());
            }
            result = &mut cycle => match result {
                Ok(report) => tracing::debug!(%report, "maintenance cycle complete"),
                Err(error) => tracing::error!(%error, "maintenance cycle failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests;
