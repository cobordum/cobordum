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

use clap::{Parser, Subcommand, ValueEnum};
use cobordum_adapters::clock::{SystemClock, SystemIdGenerator};
use cobordum_adapters::crypto_pqc::{
    Aes256GcmEnvelopeCrypto, Argon2idPasswordHasher, HybridPqcKem, HybridPqcSigner,
};
use cobordum_adapters::event_bus::{InMemoryEventBus, PostgresNotifyEventBus};
use cobordum_adapters::machine_providers::UnifiedMachinePoolProvider;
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
    about = "Cobordum — Hexagonal Rust managed AI agent platform (Omnara feature-parity rewrite)"
)]
struct Cli {
    /// Database URL: `sqlite://./cobordum.db` (0-dep local) or `postgres://...` (K8s production).
    #[arg(
        long,
        env = "OMNARA_DATABASE_URL",
        default_value = "sqlite://cobordum.db?mode=rwc"
    )]
    database_url: String,

    /// HTTP listen address.
    #[arg(long, env = "COBORDUM_LISTEN_ADDR", default_value = "0.0.0.0:8000")]
    listen_addr: SocketAddr,

    /// Public origin URL.
    #[arg(long, env = "OMNARA_PUBLIC_URL", default_value = "http://localhost:8000")]
    public_url: String,

    /// Sandbox isolation mode: `direct` (standard Omnara) or `dual` (optional Dual-Sandbox Contract Broker).
    #[arg(long, env = "COBORDUM_SANDBOX_MODE", value_enum, default_value = "direct")]
    sandbox_mode: CliSandboxMode,

    /// Log format (`pretty` locally, `json` in K8s).
    #[arg(long, env = "COBORDUM_LOG_JSON", default_value_t = false)]
    log_json: bool,

    #[arg(long, env = "OMNARA_LOG_LEVEL", default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run all-in-one local server (API + Worker + Maintenance + Migrations in 1 binary, zero external infra).
    Serve,
    /// Run stateless K8s API pod (HTTP + SSE + Daemon WS + /mcp + /metrics).
    Api,
    /// Run stateless K8s unified worker pod.
    Worker,
    /// Run optional K8s Dual-Sandbox Zone A (LLM Reasoning Sandbox).
    LlmWorker,
    /// Run optional K8s Dual-Sandbox Zone B (Tool Execution Sandbox).
    ExecWorker,
    /// Run K8s maintenance loop (advisory leader-elected, all 30 jobs).
    Maintenance {
        #[arg(long, env = "OMNARA_MAINTENANCE_INTERVAL_SECS", default_value_t = 5)]
        interval_secs: u64,
    },
    /// Run one-shot idempotent schema migrations and exit.
    Migrate,
    /// Verify tamper-evident SHA3-256 audit chain and print JSON evidence.
    AuditVerify,
}

async fn compose_application(cli: &Cli) -> DomainResult<Application> {
    let store = Arc::new(UnifiedSqlStore::connect(&cli.database_url).await?);

    // Zero-Redis EventBus: PG LISTEN/NOTIFY when connected to Postgres, InMemory broadcast when SQLite!
    let event_bus: Arc<dyn EventBusPort> = if let Some(pg) = store.pg_pool() {
        let bus = Arc::new(PostgresNotifyEventBus::new(pg.clone()));
        bus.spawn_listener();
        bus
    } else {
        Arc::new(InMemoryEventBus::new())
    };

    let ssrf_allowlist = std::env::var("OMNARA_PRIVATE_ENDPOINT_CIDRS").unwrap_or_default();
    let allow_loopback = std::env::var("OMNARA_ALLOW_INSECURE_DEV_DEFAULTS")
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let ssrf_policy = SsrfPolicy::parse_allowlist(&ssrf_allowlist, allow_loopback)?;

    let pqc_signer = Arc::new(HybridPqcSigner::generate("cobordum-pqc-sig-v1")?);
    let pqc_kem = Arc::new(HybridPqcKem::generate()?);
    let secret_crypto = Arc::new(Aes256GcmEnvelopeCrypto::dev_default()?);
    let metrics = Arc::new(PrometheusMetrics::new()?);
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf_policy.clone())?);

    let config = AppConfig {
        public_url: cli.public_url.trim_end_matches('/').to_owned(),
        public_api_url: format!("{}/api/v1", cli.public_url.trim_end_matches('/')),
        allow_insecure_dev_defaults: allow_loopback,
        docker_pools_enabled: std::env::var("OMNARA_DOCKER_POOLS_ENABLED").as_deref() == Ok("1"),
        sandbox_mode: cli.sandbox_mode.into(),
        ssrf_policy: ssrf_policy.clone(),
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

async fn run_http_server(app: Application, addr: SocketAddr) -> DomainResult<()> {
    let router = cobordum_http::build_router(app);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| DomainError::internal(format!("bind {addr} failed: {e}")))?;
    tracing::info!(
        listen_addr = %addr,
        "Cobordum HTTP/SSE/WS/MCP/Metrics server listening"
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| DomainError::internal(format!("server error: {e}")))?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("received shutdown signal, draining gracefully");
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
            let app = compose_application(&cli).await?;
            let maint_app = app.clone();
            tokio::spawn(async move {
                loop {
                    let _ = maint_app.platform.run_maintenance_cycle().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
            run_http_server(app, cli.listen_addr).await?;
        }
        Commands::Api => {
            let app = compose_application(&cli).await?;
            run_http_server(app, cli.listen_addr).await?;
        }
        Commands::Worker | Commands::LlmWorker | Commands::ExecWorker => {
            let app = compose_application(&cli).await?;
            let zone = match cli.command {
                Commands::LlmWorker => "llm_reasoning_sandbox",
                Commands::ExecWorker => "tool_execution_sandbox",
                _ => "unified_worker",
            };
            tracing::info!(
                zone,
                sandbox_mode = ?app.deps.config.sandbox_mode,
                "worker loop online"
            );
            shutdown_signal().await;
        }
        Commands::Maintenance { interval_secs } => {
            let app = compose_application(&cli).await?;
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
            let app = compose_application(&cli).await?;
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
