//! Unified Cobordum Control-Plane Composition Root (`cobordum`).
//!
//! Composable run modes eliminating multi-container complexity:
//! - `cobordum serve`        — Zero-dep all-in-one local server (embedded SQLite, zero Redis/S3/Nginx!)
//! - `cobordum api`          — Stateless horizontally scalable K8s API pod
//! - `cobordum worker`       — Stateless horizontally scalable K8s worker (Direct or DualSandbox)
//! - `cobordum llm-worker`   — Optional K8s Zone A: LLM Reasoning Sandbox pod
//! - `cobordum exec-worker`  — Optional K8s Zone B: Tool Execution Sandbox pod
//! - `cobordum maintenance`  — Advisory-lock leader-elected K8s maintenance pod (all 30 jobs)
//! - `cobordum migrate`      — One-shot idempotent schema migration job
//! - `cobordum audit verify` — Verifies the SHA3-256 tamper-evident audit chain & PQC checkpoint

use base64::Engine as _;
use clap::{Parser, Subcommand, ValueEnum};
use futures::StreamExt as _;
use cobordum_adapters::clock::{SystemClock, SystemIdGenerator};
use cobordum_adapters::crypto_pqc::{
    Aes256GcmEnvelopeCrypto, Argon2idPasswordHasher, HybridPqcKem, HybridPqcSigner,
};
use cobordum_adapters::event_bus::{InMemoryEventBus, PostgresNotifyEventBus};
use cobordum_adapters::machine_providers::{TokioLocalExecAdapter, UnifiedMachinePoolProvider};
use cobordum_adapters::mcp_client::{InMemoryMcpRegistry, StreamableHttpMcpClient};
use cobordum_adapters::model_providers::ReqwestModelProvider;
use cobordum_adapters::observability::{
    ConsoleEmailAdapter, HttpOutboundDeliveryAdapter, PrometheusMetrics, init_tracing,
};
use cobordum_adapters::rate_limit::InMemoryGcraRateLimiter;
use cobordum_adapters::storage_sql::UnifiedSqlStore;
use cobordum_adapters::web_access::HttpWebAccessAdapter;
use cobordum_app::Application;
use cobordum_app::context::{AppConfig, AppDeps};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::event_bus::EventBusPort;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSandboxMode {
    Direct,
    Dual,
}

impl From<CliSandboxMode> for SandboxIsolationMode {
    fn from(m: CliSandboxMode) -> Self {
        match m {
            CliSandboxMode::Direct => SandboxIsolationMode::Direct,
            CliSandboxMode::Dual => SandboxIsolationMode::DualSandbox,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "cobordum",
    version,
    about = "Cobordum — Hexagonal Rust managed AI agent platform"
)]
struct Cli {
    /// Database URL: `sqlite://./cobordum.db` (0-dep local) or `postgres://...` (K8s production).
    #[arg(
        long,
        env = "COBORDUM_DATABASE_URL",
        default_value = "sqlite://cobordum.db?mode=rwc"
    )]
    database_url: String,

    /// Public HTTP listen address (API + SSE + Daemon WS + `/mcp`).
    #[arg(long, env = "COBORDUM_LISTEN_ADDR", default_value = "0.0.0.0:8000")]
    listen_addr: SocketAddr,

    /// Dedicated internal observability HTTP listen address (`/metrics`, `/healthz`, `/readyz`).
    #[arg(long, env = "COBORDUM_METRICS_ADDR", default_value = "0.0.0.0:9090")]
    metrics_addr: SocketAddr,

    /// Public origin URL.
    #[arg(long, env = "COBORDUM_PUBLIC_URL", default_value = "http://localhost:8000")]
    public_url: String,

    /// Sandbox isolation mode: `direct` (standard Cobordum) or `dual` (optional Dual-Sandbox Contract Broker).
    #[arg(
        long,
        global = true,
        env = "COBORDUM_SANDBOX_MODE",
        value_enum,
        default_value = "direct"
    )]
    sandbox_mode: CliSandboxMode,

    /// Log format (`pretty` locally, `json` in K8s).
    #[arg(long, env = "COBORDUM_LOG_JSON", default_value_t = false)]
    log_json: bool,

    #[arg(long, env = "COBORDUM_LOG_LEVEL", default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run all-in-one local server (API + Worker + Maintenance + Migrations in 1 binary, zero external infra).
    Serve,
    /// Run stateless K8s API pod (HTTP/SSE/WS/MCP on `:8000` + isolated observability on `:9090`).
    Api,
    /// Run stateless K8s unified worker pod.
    Worker,
    /// Run optional K8s Dual-Sandbox Zone A (LLM Reasoning Sandbox).
    LlmWorker,
    /// Run optional K8s Dual-Sandbox Zone B (Tool Execution Sandbox).
    ExecWorker,
    /// Run K8s maintenance loop (advisory leader-elected, all 30 jobs).
    Maintenance {
        #[arg(long, env = "COBORDUM_MAINTENANCE_INTERVAL_SECS", default_value_t = 5)]
        interval_secs: u64,
    },
    /// Run one-shot idempotent schema migrations and exit.
    Migrate,
    /// Verify tamper-evident SHA3-256 audit chain and print JSON evidence.
    AuditVerify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeRole {
    DevAllInOne,
    Api,
    UnifiedWorker,
    LlmSandbox,
    ExecSandbox,
    Maintenance,
}

async fn compose_application(cli: &Cli, role: RuntimeRole) -> DomainResult<Application> {
    let store = Arc::new(UnifiedSqlStore::connect(&cli.database_url).await?);

    // Zero-Redis EventBus: PG LISTEN/NOTIFY when connected to Postgres, InMemory broadcast when SQLite!
    let event_bus: Arc<dyn EventBusPort> = if let Some(pg) = store.pg_pool() {
        let bus = Arc::new(PostgresNotifyEventBus::new(pg.clone()));
        bus.spawn_listener();
        bus
    } else {
        Arc::new(InMemoryEventBus::new())
    };

    let ssrf_allowlist = std::env::var("COBORDUM_PRIVATE_ENDPOINT_CIDRS").unwrap_or_default();
    // Fail-closed by default on production subcommands; convenient dev default only on `serve` / `audit-verify`.
    let default_dev = matches!(role, RuntimeRole::DevAllInOne);
    let allow_insecure_dev = std::env::var("COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS")
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(default_dev);
    let ssrf_policy = SsrfPolicy::parse_allowlist(&ssrf_allowlist, allow_insecure_dev)?;

    let pqc_key_id =
        std::env::var("COBORDUM_PQC_KEY_ID").unwrap_or_else(|_| "cobordum-pqc-sig-v1".to_owned());
    let pqc_signer = match std::env::var("COBORDUM_PQC_SIGNING_SEED_B64")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(seed_b64) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(seed_b64.trim())
                .map_err(|e| {
                    DomainError::validation(format!("invalid COBORDUM_PQC_SIGNING_SEED_B64: {e}"))
                })?;
            let seed: [u8; 32] = bytes.try_into().map_err(|_| {
                DomainError::validation(
                    "COBORDUM_PQC_SIGNING_SEED_B64 must decode to exactly 32 bytes",
                )
            })?;
            Arc::new(HybridPqcSigner::from_seed(&pqc_key_id, &seed)?)
        }
        None if !allow_insecure_dev => {
            return Err(DomainError::validation(
                "COBORDUM_PQC_SIGNING_SEED_B64 is required in production (COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0)",
            ));
        }
        None => Arc::new(HybridPqcSigner::generate(&pqc_key_id)?),
    };

    let pqc_kem = Arc::new(HybridPqcKem::generate()?);

    let secret_crypto = match std::env::var("COBORDUM_SECRET_ENCRYPTION_KEYS")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(keys_json) => {
            let active_id = std::env::var("COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID")
                .map_err(|_| {
                    DomainError::validation(
                        "COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID is required alongside COBORDUM_SECRET_ENCRYPTION_KEYS",
                    )
                })?;
            Arc::new(Aes256GcmEnvelopeCrypto::from_env_json(
                &keys_json,
                &active_id,
            )?)
        }
        None if !allow_insecure_dev => {
            return Err(DomainError::validation(
                "COBORDUM_SECRET_ENCRYPTION_KEYS is required in production (COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0)",
            ));
        }
        None => Arc::new(Aes256GcmEnvelopeCrypto::dev_default()?),
    };

    // Zone A (LlmSandbox) does NOT mount execution/skill signing secrets (strict secret split!)
    let requires_skill_key = !allow_insecure_dev && !matches!(role, RuntimeRole::LlmSandbox);
    let skill_signing_key = match std::env::var("COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(k) => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(k.trim())
                .unwrap_or_else(|_| k.into_bytes());
            if !allow_insecure_dev && decoded.len() < 32 {
                return Err(DomainError::validation(
                    "COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY must be at least 32 bytes in production",
                ));
            }
            decoded
        }
        None if requires_skill_key => {
            return Err(DomainError::validation(
                "COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY is required in production",
            ));
        }
        None => AppConfig::default().skill_download_signing_key,
    };

    let ollama_base_url = std::env::var("OLLAMA_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:11434".to_owned());
    let allow_local_host_exec = std::env::var("COBORDUM_ALLOW_LOCAL_HOST_EXEC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let metrics = Arc::new(PrometheusMetrics::new()?);
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf_policy.clone())?);

    let config = AppConfig {
        public_url: cli.public_url.trim_end_matches('/').to_owned(),
        public_api_url: format!("{}/api/v1", cli.public_url.trim_end_matches('/')),
        allow_insecure_dev_defaults: allow_insecure_dev,
        docker_pools_enabled: std::env::var("COBORDUM_DOCKER_POOLS_ENABLED").as_deref() == Ok("1"),
        sandbox_mode: cli.sandbox_mode.into(),
        ssrf_policy: ssrf_policy.clone(),
        skill_download_signing_key: skill_signing_key,
        ollama_base_url,
        allow_local_host_exec,
        ..AppConfig::default()
    };

    let deps = Arc::new(AppDeps {
        config,
        clock: Arc::new(SystemClock),
        ids: Arc::new(SystemIdGenerator),
        resources: Arc::clone(&store) as _,
        events: Arc::clone(&store) as _,
        blobs: Arc::clone(&store) as _,
        memory_files: Arc::clone(&store) as _,
        audit_log: Arc::clone(&store) as _,
        health: store as _,
        event_bus,
        rate_limiter: Arc::new(InMemoryGcraRateLimiter::new()),
        pqc_signer,
        pqc_kem,
        secret_crypto,
        password_hasher: Arc::new(Argon2idPasswordHasher),
        model_provider: Arc::new(ReqwestModelProvider::new(ssrf_policy.clone())?),
        machine_provider: Arc::new(UnifiedMachinePoolProvider::new(ssrf_policy.clone())?),
        local_exec: Arc::new(TokioLocalExecAdapter),
        mcp_client: Arc::new(StreamableHttpMcpClient::new(ssrf_policy.clone())?),
        mcp_registry: Arc::new(InMemoryMcpRegistry::with_defaults()),
        web_access: Arc::new(HttpWebAccessAdapter::new(
            ssrf_policy,
            std::env::var("EXA_API_KEY").ok().filter(|s| !s.is_empty()),
        )?),
        metrics,
        email: Arc::new(ConsoleEmailAdapter),
        webhook_delivery: Arc::clone(&outbound) as _,
        otel_delivery: outbound as _,
    });

    Ok(Application::new(deps))
}

async fn run_http_servers(
    app: Application,
    api_addr: SocketAddr,
    metrics_addr: SocketAddr,
) -> DomainResult<()> {
    if api_addr == metrics_addr && api_addr.port() != 0 {
        return Err(DomainError::validation(format!(
            "listen_addr ({api_addr}) and metrics_addr ({metrics_addr}) must be distinct sockets"
        )));
    }

    let api_router = cobordum_http::build_router(app.clone());
    let metrics_router = cobordum_http::build_metrics_router(app);

    let api_listener = tokio::net::TcpListener::bind(api_addr)
        .await
        .map_err(|e| DomainError::internal(format!("bind API {api_addr} failed: {e}")))?;
    let metrics_listener = tokio::net::TcpListener::bind(metrics_addr)
        .await
        .map_err(|e| DomainError::internal(format!("bind metrics {metrics_addr} failed: {e}")))?;

    tracing::info!(
        listen_addr = %api_addr,
        metrics_addr = %metrics_addr,
        "Cobordum public API (:8000) and isolated observability (:9090) listeners online"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let sig_tx = shutdown_tx.clone();
    let sig_handle = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = sig_tx.send(true);
    });

    let mut api_rx = shutdown_rx.clone();
    let api_fail_tx = shutdown_tx.clone();
    let api_fut = async move {
        let res = axum::serve(api_listener, api_router)
            .with_graceful_shutdown(async move {
                let _ = api_rx.wait_for(|&v| v).await;
            })
            .await
            .map_err(|e| DomainError::internal(format!("API server error: {e}")));
        if res.is_err() {
            let _ = api_fail_tx.send(true);
        }
        res
    };

    let mut metrics_rx = shutdown_rx;
    let metrics_fail_tx = shutdown_tx;
    let metrics_fut = async move {
        let res = axum::serve(metrics_listener, metrics_router)
            .with_graceful_shutdown(async move {
                let _ = metrics_rx.wait_for(|&v| v).await;
            })
            .await
            .map_err(|e| DomainError::internal(format!("metrics server error: {e}")));
        if res.is_err() {
            let _ = metrics_fail_tx.send(true);
        }
        res
    };

    let (api_res, metrics_res) = tokio::join!(api_fut, metrics_fut);
    sig_handle.abort();
    api_res?;
    metrics_res?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT, draining gracefully"),
        _ = terminate => tracing::info!("received SIGTERM, draining gracefully"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    init_tracing(cli.log_json, &cli.log_level);

    match cli.command {
        Commands::Migrate => {
            let store = UnifiedSqlStore::connect(&cli.database_url).await?;
            store.migrate().await?;
            tracing::info!("schema migrations completed successfully");
        }
        Commands::Serve => {
            let app = compose_application(&cli, RuntimeRole::DevAllInOne).await?;
            let maint_app = app.clone();
            let maint_handle = tokio::spawn(async move {
                loop {
                    let _ = maint_app.platform.run_maintenance_cycle().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
            let res = run_http_servers(app, cli.listen_addr, cli.metrics_addr).await;
            maint_handle.abort();
            res?;
        }
        Commands::Api => {
            let app = compose_application(&cli, RuntimeRole::Api).await?;
            run_http_servers(app, cli.listen_addr, cli.metrics_addr).await?;
        }
        Commands::Worker | Commands::LlmWorker | Commands::ExecWorker => {
            let (role, zone) = match cli.command {
                Commands::LlmWorker => (RuntimeRole::LlmSandbox, "llm_reasoning_sandbox"),
                Commands::ExecWorker => (RuntimeRole::ExecSandbox, "tool_execution_sandbox"),
                _ => (RuntimeRole::UnifiedWorker, "unified_worker"),
            };
            let app = compose_application(&cli, role).await?;
            tracing::info!(
                zone,
                sandbox_mode = ?app.deps.config.sandbox_mode,
                "worker loop online and processing queued agent inputs"
            );
            let mut control_rx = app.deps.event_bus.subscribe_control().await?;
            let mut poll = tokio::time::interval(Duration::from_secs(2));
            let shutdown = shutdown_signal();
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    _ = &mut shutdown => break,
                    msg = control_rx.next() => {
                        match msg {
                            Some(signal) => {
                                tracing::debug!(zone, ?signal, "received worker control signal");
                                drain_pending_agent_inputs(&app, zone).await;
                            }
                            None => break,
                        }
                    }
                    _ = poll.tick() => {
                        drain_pending_agent_inputs(&app, zone).await;
                    }
                }
            }
        }
        Commands::Maintenance { interval_secs } => {
            let app = compose_application(&cli, RuntimeRole::Maintenance).await?;
            tracing::info!(interval_secs, "maintenance leader loop online");
            loop {
                tokio::select! {
                    _ = shutdown_signal() => break,
                    _ = tokio::time::sleep(Duration::from_secs(interval_secs.max(1))) => {
                        match app.platform.run_maintenance_cycle().await {
                            Ok(report) => tracing::debug!(%report, "maintenance cycle complete"),
                            Err(e) => tracing::error!(error = %e, "maintenance cycle failed"),
                        }
                    }
                }
            }
        }
        Commands::AuditVerify => {
            let app = compose_application(&cli, RuntimeRole::DevAllInOne).await?;
            let (verification, checkpoint) = app.audit.verify_and_checkpoint(false).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verification": verification,
                    "latest_checkpoint": checkpoint,
                }))?
            );
            if !verification.valid {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

/// Claims and executes pending `received` agent inputs across horizontally scaled worker pods
/// (each turn acquires a durable runtime lock in SQL so duplicate execution is impossible).
async fn drain_pending_agent_inputs(app: &Application, zone: &str) {
    let Ok(rows) = app
        .deps
        .resources
        .list(
            cobordum_app::agent_runtime_service::KIND_AGENT_INPUT,
            None,
            None,
            None,
            false,
        )
        .await
    else {
        return;
    };
    for rec in rows {
        if rec.state.as_deref() != Some("received") {
            continue;
        }
        let Ok(inp) = serde_json::from_value::<
            cobordum_app::agent_runtime_service::AgentInputRecord,
        >(rec.payload.clone()) else {
            continue;
        };
        // `run_agent_turn` acquires the durable agent runtime lock FIRST and transitions the input
        // from `received` -> `consumed` inside the lock, preventing both duplicate runs and lost inputs.
        if let Err(err) = app.agent_runtime.run_agent_turn(inp.agent_id, inp).await {
            tracing::debug!(zone, error = %err, "worker agent turn skipped or deferred");
        }
    }
}
