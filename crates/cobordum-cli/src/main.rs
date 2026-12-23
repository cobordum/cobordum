//! Unified Cobordum Control-Plane Composition Root & Developer CLI (`cobordum`).
//!
//! Composable run modes eliminating multi-container complexity:
//! - `cobordum serve`        — Zero-dep all-in-one local server (embedded SQLite, zero Redis/S3/Nginx!)
//! - `cobordum api`          — Stateless horizontally scalable K8s API pod
//! - `cobordum worker`       — Stateless horizontally scalable K8s worker (Direct or DualSandbox)
//! - `cobordum llm-worker`   — Optional K8s Zone A: LLM Reasoning Sandbox pod
//! - `cobordum exec-worker`  — Optional K8s Zone B: Tool Execution Sandbox pod
//! - `cobordum maintenance`  — Leader-elected K8s maintenance and monitoring
//! - `cobordum migrate`      — One-shot idempotent schema migration job
//! - `cobordum audit-verify` — Verifies the SHA3-256 tamper-evident audit chain & PQC checkpoint
//! - `cobordum validate`     — Validates an agent, swarm, evaluation suite or factory
//! - `cobordum run`          — Runs a single agent YAML locally or against a remote Cobordum server
//! - `cobordum swarm`        — Validates or runs a multi-agent swarm YAML locally or remotely
//! - `cobordum eval`         — Runs an evaluation suite YAML against an agent YAML
//! - `cobordum factory`      — Validates, executes and resumes Open Factory runs

mod agent_report;
mod factory_runs;
mod factory_worker;
mod lifecycle;
mod worker;

use base64::Engine as _;
use clap::{Args, Parser, Subcommand, ValueEnum};
use cobordum_adapters::clock::{SystemClock, SystemIdGenerator};
use cobordum_adapters::crypto_pqc::{
    Aes256GcmEnvelopeCrypto, Argon2idPasswordHasher, HybridPqcKem, HybridPqcSigner,
};
use cobordum_adapters::event_bus::{InMemoryEventBus, PostgresNotifyEventBus};
use cobordum_adapters::factory_tree::LocalFsFactoryTreeAdapter;
use cobordum_adapters::machine_providers::{TokioLocalExecAdapter, UnifiedMachinePoolProvider};
use cobordum_adapters::mcp_client::{InMemoryMcpRegistry, StreamableHttpMcpClient};
use cobordum_adapters::model_providers::ReqwestModelProvider;
use cobordum_adapters::observability::{
    ConsoleEmailAdapter, HttpEmailAdapter, HttpOutboundDeliveryAdapter, PrometheusMetrics,
    init_tracing, init_tracing_with_writer,
};
use cobordum_adapters::oidc::OidcIdentityProvider;
use cobordum_adapters::rate_limit::InMemoryGcraRateLimiter;
use cobordum_adapters::storage_sql::{DatabaseAccess, UnifiedSqlStore};
use cobordum_adapters::web_access::HttpWebAccessAdapter;
use cobordum_app::Application;
use cobordum_app::agent_runtime_service::KIND_MODEL_PROVIDER;
use cobordum_app::auth_org_service::{KIND_PROJECT, KIND_USER};
use cobordum_app::context::{AppConfig, AppDeps, OidcSettings, OidcSignIn};
use cobordum_app::open_factory_service::{
    AutomationTriggerReport, AutomationTriggerRequest, BenchmarkRunReport, BenchmarkRunRequest,
    BenchmarkTaskStatus, OpenFactoryRunReport, OpenFactoryRunRequest, OpenFactoryRunStatus,
    resolve_provider_config,
};
use cobordum_app::platform_service::ProviderCredential;
use cobordum_app::swarm_service::{SwarmRunOutcome, SwarmRunReport, parse_provider_api_format};
use cobordum_domain::agent_config::{ConfigSourceFormat, MemoryStoreAccess, compile_agent_config};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::eval::{EvalManifest, EvalRun};
use cobordum_domain::machine::SandboxProviderKind;
use cobordum_domain::open_factory::{CompiledOpenFactory, OpenFactoryBundle};
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::{AuthContext, PrincipalKind};
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::secret::{EncryptedSecretEnvelope, SecretEnvelopeAad, SecretKind};
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_domain::swarm::{CompiledSwarmManifest, compile_swarm_manifest, parse_swarm_manifest};
use cobordum_ports::crypto::{PqcSignerPort, SecretEnvelopePort};
use cobordum_ports::event_bus::EventBusPort;
use cobordum_ports::factory_tree::FactoryTreeLoaderPort as _;
use cobordum_ports::identity_provider::IdentityProviderPort;
use cobordum_ports::machine_provider::{
    LocalExecPort, MachinePoolProviderPort, ProviderRuntimeState, ProvisionError, ProvisionOutcome,
    ProvisionRequest,
};
use cobordum_ports::mcp::{McpCallResult, McpClientPort, RemoteMcpTool};
use cobordum_ports::model_provider::{
    DiscoveredModel, ModelApiFormat, ModelApiVariant, ModelInvokeRequest, ModelInvokeResponse,
    ModelProviderPort,
};
use cobordum_ports::observability::EmailPort;
use cobordum_ports::storage::AuditLogPort as _;
use cobordum_ports::web_access::{WebAccessPort, WebFetchResult, WebSearchHit};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use worker::run_worker_loop;

const LOCAL_CLI_EMAIL: &str = "cli@cobordum.local";
const LOCAL_CLI_ORG_NAME: &str = "local-cli";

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

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ManifestKindArg {
    Auto,
    Agent,
    Swarm,
    Eval,
    Factory,
}

#[derive(Debug, Args, Clone, Default)]
struct RemoteServerArgs {
    /// Remote Cobordum server base URL (e.g. http://127.0.0.1:8000). When omitted, runs locally.
    #[arg(long, env = "COBORDUM_URL")]
    url: Option<String>,

    /// Personal access token or organization API key for remote server mode.
    #[arg(long, env = "COBORDUM_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// Organization ID (`org_...`) for remote server mode.
    #[arg(long, env = "COBORDUM_ORG")]
    org: Option<String>,

    /// Project ID (`proj_...`) for remote server mode.
    #[arg(long, env = "COBORDUM_PROJECT")]
    project: Option<String>,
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
        global = true,
        env = "COBORDUM_DATABASE_URL",
        hide_env_values = true,
        default_value = "sqlite://cobordum.db?mode=rwc"
    )]
    database_url: String,

    /// Public HTTP listen address (API + SSE + Daemon WS + `/mcp`).
    #[arg(
        long,
        global = true,
        env = "COBORDUM_LISTEN_ADDR",
        default_value = "0.0.0.0:8000"
    )]
    listen_addr: SocketAddr,

    /// Dedicated internal observability HTTP listen address (`/metrics`, `/healthz`, `/readyz`).
    /// `serve` and `api` default to 0.0.0.0:9090. Workers and maintenance listen only when it is set.
    #[arg(long, global = true, env = "COBORDUM_METRICS_ADDR")]
    metrics_addr: Option<SocketAddr>,

    /// Public origin URL.
    #[arg(
        long,
        global = true,
        env = "COBORDUM_PUBLIC_URL",
        default_value = "http://localhost:8000"
    )]
    public_url: String,

    /// Optional sandbox isolation mode override: `direct` (standard Cobordum) or `dual` (Dual-Sandbox Contract Broker).
    /// When omitted, swarm manifests keep their declared `sandbox_mode` (upgrade-only) and standalone runs default to `direct`.
    #[arg(long, global = true, env = "COBORDUM_SANDBOX_MODE", value_enum)]
    sandbox_mode: Option<CliSandboxMode>,

    /// Log format (`pretty` locally, `json` in K8s).
    #[arg(
        long,
        global = true,
        env = "COBORDUM_LOG_JSON",
        default_value_t = false
    )]
    log_json: bool,

    #[arg(
        long,
        global = true,
        env = "COBORDUM_LOG_LEVEL",
        default_value = "info"
    )]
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
    /// Run the leader-elected maintenance and monitoring loop.
    Maintenance {
        #[arg(long, env = "COBORDUM_MAINTENANCE_INTERVAL_SECS", default_value_t = 5)]
        interval_secs: u64,
    },
    /// Run one-shot idempotent schema migrations and exit.
    Migrate,
    /// Verify tamper-evident SHA3-256 audit chain and print JSON evidence.
    AuditVerify {
        /// Optional path to a PQC public key bundle file (raw base64 bundle or JSON from `/api/v1/pqc/public-keys`)
        /// for read-only verification without holding the signing seed.
        #[arg(long, env = "COBORDUM_PQC_PUBLIC_KEY_FILE")]
        pqc_public_key_file: Option<PathBuf>,
    },
    /// Validate an agent, swarm, evaluation suite, or Open Factory definition.
    Validate {
        /// Path to a YAML/JSON manifest or an Open Factory directory.
        file: PathBuf,
        /// Explicit kind, or infer it from the manifest.
        #[arg(long, value_enum, default_value = "auto")]
        kind: ManifestKindArg,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run a single declarative agent YAML locally or against a remote Cobordum server.
    Run {
        /// Path to the agent YAML/JSON file.
        agent_yaml: PathBuf,
        /// Initial user message sent to the agent.
        #[arg(short = 'm', long = "message")]
        message: String,
        /// Optional friendly display name for the launched agent.
        #[arg(long)]
        name: Option<String>,
        /// Model provider base URL (defaults to OLLAMA_BASE_URL or http://127.0.0.1:11434).
        #[arg(long)]
        provider_url: Option<String>,
        /// Model provider API format (`ollama-native`, `openai-chat-completions`, `openai-responses`, `anthropic-messages`).
        #[arg(long)]
        api_format: Option<String>,
        /// Optional environment variable name holding the provider API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Project memory store(s) to ensure exist before running (repeatable).
        #[arg(long = "memory-store")]
        memory_stores: Vec<String>,
        /// Enable local host `run_command` execution in dev mode.
        #[arg(long, default_value_t = false)]
        allow_local_exec: bool,
        /// Run against an ephemeral in-memory SQLite database instead of `--database-url`.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        remote: RemoteServerArgs,
    },
    /// Validate or run declarative multi-agent swarm manifests.
    Swarm {
        #[command(subcommand)]
        subcommand: SwarmCommands,
    },
    /// Run agent behavior evaluation suites from YAML.
    Eval {
        #[command(subcommand)]
        subcommand: EvalCommands,
    },
    /// Validate, run, resume, benchmark, and trigger Open Factory Spec (OFS v0.2.0) factories.
    Factory {
        #[command(subcommand)]
        command: FactoryCommands,
    },
}

#[derive(Debug, Subcommand)]
enum SwarmCommands {
    /// Validate and compile a multi-agent swarm YAML/JSON manifest.
    Validate {
        /// Path to the swarm YAML/JSON file.
        swarm_yaml: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Launch and execute a multi-agent swarm locally or against a remote server.
    Run {
        /// Path to the swarm YAML/JSON file.
        swarm_yaml: PathBuf,
        /// Optional entrypoint message passed to the swarm's entrypoint agent.
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
        /// Enable local host `run_command` execution in dev mode.
        #[arg(long, default_value_t = false)]
        allow_local_exec: bool,
        /// Run against an ephemeral in-memory SQLite database instead of `--database-url`.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        remote: RemoteServerArgs,
    },
}

#[derive(Debug, Subcommand)]
enum EvalCommands {
    /// Execute a YAML evaluation suite against an agent config YAML.
    Run {
        /// Path to the agent YAML/JSON file.
        agent_yaml: PathBuf,
        /// Path to the eval suite YAML/JSON file.
        #[arg(long)]
        suite: PathBuf,
        /// Model provider base URL (defaults to OLLAMA_BASE_URL or http://127.0.0.1:11434).
        #[arg(long)]
        provider_url: Option<String>,
        /// Model provider API format.
        #[arg(long)]
        api_format: Option<String>,
        /// Optional environment variable name holding the provider API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Enable local host `run_command` execution in dev mode.
        #[arg(long, default_value_t = false)]
        allow_local_exec: bool,
        /// Run against an ephemeral in-memory SQLite database instead of `--database-url`.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        remote: RemoteServerArgs,
    },
}

#[derive(Debug, Args)]
struct FactoryControls {
    /// Human gate answers (<stage>:<gate>=<value> or <gate>=<value>, repeatable).
    #[arg(long = "gate-answer", value_name = "KEY=VALUE")]
    gate_answers: Vec<String>,
    /// Maximum blueprint transitions per run.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    max_transitions: Option<u32>,
}

impl FactoryControls {
    fn answers(&self) -> DomainResult<BTreeMap<String, String>> {
        // An explicitly blank answer pauses the gate, including benchmarks
        // that would otherwise choose the first output automatically.
        parse_key_value_pairs(&self.gate_answers, "--gate-answer", true)
    }
}

#[derive(Debug, Subcommand)]
enum FactoryCommands {
    /// Validate and compile an Open Factory Spec (OFS v0.2.0) directory tree.
    Validate {
        /// Path to the Open Factory root directory (or `factory.yaml`).
        factory_dir: PathBuf,
        /// Optional imported shared-source directories (`<alias>=<dir>`, repeatable).
        #[arg(long = "import")]
        imports: Vec<String>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute an Open Factory Spec blueprint, stage, automation, or worker locally or remotely.
    Run {
        /// Path to the Open Factory root directory (or `factory.yaml`).
        factory_dir: PathBuf,
        /// Optional task input message.
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
        /// Optional blueprint stage to enter directly (including disconnected stages).
        #[arg(long, conflicts_with_all = ["automation", "worker"])]
        stage: Option<String>,
        /// Optional automation name to execute.
        #[arg(long, conflicts_with = "worker")]
        automation: Option<String>,
        /// Optional worker name to execute directly.
        #[arg(long)]
        worker: Option<String>,
        #[command(flatten)]
        controls: FactoryControls,
        /// Run matching LLM-as-a-judge scorers after completion.
        #[arg(long, default_value_t = false)]
        run_scorers: bool,
        /// Model provider base URL (defaults to OLLAMA_BASE_URL or http://127.0.0.1:11434).
        #[arg(long)]
        provider_url: Option<String>,
        /// Model provider API format (`ollama-native`, `openai-chat-completions`, `openai-responses`, `anthropic-messages`).
        #[arg(long)]
        api_format: Option<String>,
        /// Optional environment variable name holding the provider API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Optional imported shared-source directories (`<alias>=<dir>`, repeatable).
        #[arg(long = "import")]
        imports: Vec<String>,
        /// Enable local host `run_command` execution in dev mode.
        #[arg(long, default_value_t = false)]
        allow_local_exec: bool,
        /// Run against an ephemeral in-memory SQLite database instead of `--database-url`.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        remote: RemoteServerArgs,
    },
    /// Find saved runs after a restart or a lost response, newest first.
    List(factory_runs::ListOptions),
    /// Inspect a running, failed, paused or completed run without executing it.
    Status(factory_runs::RunRef),
    /// Inspect or answer a saved local worker. Remote clients use the agent API.
    Worker(factory_worker::WorkerOptions),
    /// Continue a saved run at a human gate or after a paused worker finishes.
    Resume {
        #[command(flatten)]
        run: factory_runs::RunRef,
        #[command(flatten)]
        options: factory_runs::ResumeOptions,
        /// Allow host command execution in the resumed local dev process.
        #[arg(long)]
        allow_local_exec: bool,
    },
    /// Run a comparative Open Factory benchmark suite across all configured variants.
    Benchmark {
        /// Path to the Open Factory root directory (or `factory.yaml`).
        factory_dir: PathBuf,
        /// Benchmark suite slug or name to execute.
        #[arg(long)]
        suite: String,
        #[command(flatten)]
        controls: FactoryControls,
        /// Model provider base URL (defaults to OLLAMA_BASE_URL or http://127.0.0.1:11434).
        #[arg(long)]
        provider_url: Option<String>,
        /// Model provider API format.
        #[arg(long)]
        api_format: Option<String>,
        /// Optional environment variable name holding the provider API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Optional imported shared-source directories (`<alias>=<dir>`, repeatable).
        #[arg(long = "import")]
        imports: Vec<String>,
        /// Enable local host `run_command` execution in dev mode.
        #[arg(long, default_value_t = false)]
        allow_local_exec: bool,
        /// Run against an ephemeral in-memory SQLite database instead of `--database-url`.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        remote: RemoteServerArgs,
    },
    /// Trigger matching Open Factory automations for a provider/event payload.
    Trigger {
        /// Path to the Open Factory root directory (or `factory.yaml`).
        factory_dir: PathBuf,
        /// Event provider name (e.g. `github`).
        #[arg(long)]
        provider: String,
        /// Event name (e.g. `pull_request_opened`).
        #[arg(long)]
        event: String,
        /// Optional JSON object payload string (defaults to `{}`).
        #[arg(long)]
        payload: Option<String>,
        /// Optional declared webhook name to authenticate against.
        #[arg(long)]
        webhook: Option<String>,
        /// Optional HMAC-SHA256 signature header value for signature-mode webhooks.
        #[arg(long)]
        signature: Option<String>,
        /// Optional token for token/url-token webhooks.
        #[arg(long)]
        auth_token: Option<String>,
        /// Optional env var holding a local webhook secret in ephemeral CLI mode.
        #[arg(long)]
        webhook_secret_env: Option<String>,
        #[command(flatten)]
        controls: FactoryControls,
        /// Run matching LLM-as-a-judge scorers after completion.
        #[arg(long, default_value_t = false)]
        run_scorers: bool,
        /// Model provider base URL (defaults to OLLAMA_BASE_URL or http://127.0.0.1:11434).
        #[arg(long)]
        provider_url: Option<String>,
        /// Model provider API format.
        #[arg(long)]
        api_format: Option<String>,
        /// Optional environment variable name holding the provider API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Optional imported shared-source directories (`<alias>=<dir>`, repeatable).
        #[arg(long = "import")]
        imports: Vec<String>,
        /// Enable local host `run_command` execution in dev mode.
        #[arg(long, default_value_t = false)]
        allow_local_exec: bool,
        /// Run against an ephemeral in-memory SQLite database instead of `--database-url`.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        #[command(flatten)]
        remote: RemoteServerArgs,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeRole {
    DevAllInOne,
    Api,
    UnifiedWorker,
    LlmSandbox,
    ExecSandbox,
    Maintenance,
    AuditVerify,
}

#[derive(Debug, Default)]
struct LocalComposeOverrides {
    ephemeral: bool,
    database_access: DatabaseAccess,
    allow_local_exec: bool,
    pqc_public_key_file: Option<PathBuf>,
    #[cfg(test)]
    allow_insecure_dev_override: Option<bool>,
    #[cfg(test)]
    pqc_signing_seed_override: Option<[u8; 32]>,
    #[cfg(test)]
    llm_provider_keys_json_override: Option<String>,
}

// ==================== DUAL-SANDBOX ZONE BOUNDARY ADAPTERS ====================

/// Zone A (LLM Reasoning Sandbox) denied machine pool provider boundary.
#[derive(Debug, Default, Clone, Copy)]
struct ZoneADeniedMachineProvider;

impl MachinePoolProviderPort for ZoneADeniedMachineProvider {
    fn check_connection<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _provider: SandboxProviderKind,
        _provider_config: &'life1 serde_json::Value,
        _credentials: Option<&'life2 serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = DomainResult<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot access machine providers",
            ))
        })
    }

    fn provision<'life0, 'async_trait>(
        &'life0 self,
        _req: ProvisionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ProvisionOutcome, ProvisionError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden("Zone A LLM sandbox cannot access machine providers").into())
        })
    }

    fn delete<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        _provider: SandboxProviderKind,
        _provider_config: &'life1 serde_json::Value,
        _credentials: Option<&'life2 serde_json::Value>,
        _provider_resource_id: &'life3 str,
    ) -> Pin<Box<dyn Future<Output = DomainResult<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot access machine providers",
            ))
        })
    }

    fn wake<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        _provider: SandboxProviderKind,
        _provider_config: &'life1 serde_json::Value,
        _credentials: Option<&'life2 serde_json::Value>,
        _provider_resource_id: &'life3 str,
        _sandbox_url: Option<&'life4 str>,
    ) -> Pin<Box<dyn Future<Output = DomainResult<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        'life4: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot access machine providers",
            ))
        })
    }

    fn observe_runtime<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        _provider: SandboxProviderKind,
        _provider_config: &'life1 serde_json::Value,
        _credentials: Option<&'life2 serde_json::Value>,
        _provider_resource_id: &'life3 str,
    ) -> Pin<Box<dyn Future<Output = DomainResult<ProviderRuntimeState>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot access machine providers",
            ))
        })
    }
}

/// Zone A (LLM Reasoning Sandbox) denied local shell execution boundary.
#[derive(Debug, Default, Clone, Copy)]
struct ZoneADeniedLocalExec;

impl LocalExecPort for ZoneADeniedLocalExec {
    fn run_command<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _agent_id: PublicId,
        _shell: &'life1 str,
        _command: &'life2 str,
        _timeout_secs: u64,
    ) -> Pin<Box<dyn Future<Output = DomainResult<(i32, String)>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot execute local host commands",
            ))
        })
    }
}

/// Zone A (LLM Reasoning Sandbox) denied outbound MCP client boundary.
#[derive(Debug, Default, Clone, Copy)]
struct ZoneADeniedMcpClient;

impl McpClientPort for ZoneADeniedMcpClient {
    fn discover_tools<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _endpoint_url: &'life1 str,
        _auth_header: Option<&'life2 str>,
    ) -> Pin<Box<dyn Future<Output = DomainResult<Vec<RemoteMcpTool>>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot call MCP servers",
            ))
        })
    }

    fn call_tool<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        _endpoint_url: &'life1 str,
        _auth_header: Option<&'life2 str>,
        _tool_name: &'life3 str,
        _arguments: serde_json::Value,
    ) -> Pin<Box<dyn Future<Output = DomainResult<McpCallResult>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot call MCP servers",
            ))
        })
    }
}

/// Zone A (LLM Reasoning Sandbox) denied outbound web access boundary.
#[derive(Debug, Default, Clone, Copy)]
struct ZoneADeniedWebAccess;

impl WebAccessPort for ZoneADeniedWebAccess {
    fn web_search<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        _query: &'life1 str,
        _num_results: usize,
        _recency: Option<&'life2 str>,
        _domains: &'life3 [String],
    ) -> Pin<Box<dyn Future<Output = DomainResult<Vec<WebSearchHit>>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot perform outbound web access",
            ))
        })
    }

    fn web_fetch<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _url: &'life1 str,
        _format: &'life2 str,
        _timeout_seconds: u64,
    ) -> Pin<Box<dyn Future<Output = DomainResult<WebFetchResult>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot perform outbound web access",
            ))
        })
    }
}

/// Zone A (LLM Reasoning Sandbox) isolated secret envelope boundary — holds zero execution KEKs.
#[derive(Debug, Default, Clone, Copy)]
struct ZoneADeniedSecretCrypto;

impl SecretEnvelopePort for ZoneADeniedSecretCrypto {
    fn active_key_id(&self) -> &str {
        "zone-a-disabled"
    }

    fn encrypt_payload(
        &self,
        _aad: &SecretEnvelopeAad,
        _payload: &BTreeMap<String, String>,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot encrypt execution secrets",
        ))
    }

    fn decrypt_payload(
        &self,
        _aad: &SecretEnvelopeAad,
        _envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<BTreeMap<String, String>> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot decrypt execution secrets",
        ))
    }

    fn rewrap_envelope(
        &self,
        _aad: &SecretEnvelopeAad,
        _envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot rewrap execution secrets",
        ))
    }

    fn seal_stateless_token(&self, _purpose: &str, _plaintext: &[u8]) -> DomainResult<String> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot seal stateless tokens",
        ))
    }

    fn unseal_stateless_token(&self, _purpose: &str, _token: &str) -> DomainResult<Vec<u8>> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot unseal stateless tokens",
        ))
    }
}

/// Zone A (LLM Reasoning Sandbox) scoped LLM-provider-only secret boundary.
///
/// Allows resolving ONLY explicitly provisioned LLM provider credentials (via
/// `COBORDUM_LLM_PROVIDER_KEYS_JSON` and/or a dedicated `COBORDUM_LLM_SECRET_ENCRYPTION_KEYS`
/// ring scoped strictly to `SecretKind::Generic`) while holding ZERO execution/skill/OAuth KEKs
/// and denying every mutation or non-LLM secret decryption.
#[derive(Debug)]
struct ZoneALlmOnlySecretCrypto {
    static_llm_keys: BTreeMap<String, BTreeMap<String, String>>,
    dedicated_llm_crypto: Option<Aes256GcmEnvelopeCrypto>,
}

impl ZoneALlmOnlySecretCrypto {
    fn from_config(
        keys_json: Option<&str>,
        llm_kek_json: Option<&str>,
        llm_kek_active_id: Option<&str>,
    ) -> DomainResult<Self> {
        let mut static_llm_keys = BTreeMap::new();
        if let Some(raw) = keys_json.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
                DomainError::validation(format!("invalid COBORDUM_LLM_PROVIDER_KEYS_JSON: {e}"))
            })?;
            let obj = parsed.as_object().ok_or_else(|| {
                DomainError::validation("COBORDUM_LLM_PROVIDER_KEYS_JSON must be a JSON object")
            })?;
            for (secret_id, val) in obj {
                if secret_id.trim().is_empty() {
                    return Err(DomainError::validation(
                        "COBORDUM_LLM_PROVIDER_KEYS_JSON contains an empty secret_id key",
                    ));
                }
                let mut map = BTreeMap::new();
                if let Some(s) = val.as_str() {
                    map.insert("value".to_owned(), s.to_owned());
                } else if let Some(inner) = val.as_object() {
                    for (k, v) in inner {
                        if let Some(vs) = v.as_str() {
                            map.insert(k.clone(), vs.to_owned());
                        }
                    }
                } else {
                    return Err(DomainError::validation(format!(
                        "COBORDUM_LLM_PROVIDER_KEYS_JSON entry '{secret_id}' must be a string or key/value object"
                    )));
                }
                static_llm_keys.insert(secret_id.clone(), map);
            }
        }
        let dedicated_llm_crypto = match llm_kek_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(kek_json) => {
                let active_id = llm_kek_active_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DomainError::validation(
                            "COBORDUM_LLM_SECRET_ENCRYPTION_ACTIVE_KEY_ID is required alongside COBORDUM_LLM_SECRET_ENCRYPTION_KEYS",
                        )
                    })?;
                Some(Aes256GcmEnvelopeCrypto::from_env_json(kek_json, active_id)?)
            }
            None => None,
        };
        Ok(Self {
            static_llm_keys,
            dedicated_llm_crypto,
        })
    }
}

impl SecretEnvelopePort for ZoneALlmOnlySecretCrypto {
    fn active_key_id(&self) -> &str {
        self.dedicated_llm_crypto
            .as_ref()
            .map_or("zone-a-llm-only", |c| c.active_key_id())
    }

    fn encrypt_payload(
        &self,
        _aad: &SecretEnvelopeAad,
        _payload: &BTreeMap<String, String>,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot encrypt execution secrets",
        ))
    }

    fn decrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<BTreeMap<String, String>> {
        if aad.kind != SecretKind::Generic {
            return Err(DomainError::forbidden(
                "Zone A LLM sandbox cannot decrypt non-LLM execution secrets",
            ));
        }
        if let Some(payload) = self.static_llm_keys.get(&aad.secret_id) {
            return Ok(payload.clone());
        }
        if let Some(crypto) = &self.dedicated_llm_crypto {
            return crypto.decrypt_payload(aad, envelope);
        }
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot decrypt execution secrets",
        ))
    }

    fn rewrap_envelope(
        &self,
        _aad: &SecretEnvelopeAad,
        _envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot rewrap execution secrets",
        ))
    }

    fn seal_stateless_token(&self, _purpose: &str, _plaintext: &[u8]) -> DomainResult<String> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot seal stateless tokens",
        ))
    }

    fn unseal_stateless_token(&self, _purpose: &str, _token: &str) -> DomainResult<Vec<u8>> {
        Err(DomainError::forbidden(
            "Zone A LLM sandbox cannot unseal stateless tokens",
        ))
    }
}

/// Fail-closed PQC verifier used ONLY by `cobordum audit-verify` on local SQLite databases that
/// have no signed checkpoints yet — never generates a bogus random keypair and always rejects any
/// checkpoint verification attempt unless a real public key or seed was provided.
#[derive(Debug, Default, Clone, Copy)]
struct NoKeyConfiguredPqcVerifier;

impl PqcSignerPort for NoKeyConfiguredPqcVerifier {
    fn key_id(&self) -> &str {
        "unconfigured-audit-verify"
    }

    fn algorithm_name(&self) -> &'static str {
        "Ed25519+ML-DSA-65"
    }

    fn public_key_bundle_b64(&self) -> String {
        String::new()
    }

    fn sign_hybrid(&self, _message: &[u8]) -> DomainResult<String> {
        Err(DomainError::forbidden(
            "audit-verify without signing seed cannot sign messages",
        ))
    }

    fn verify_hybrid(&self, _message: &[u8], _signature_b64: &str) -> DomainResult<()> {
        Err(DomainError::validation(
            "no PQC public key or signing seed configured: pass --pqc-public-key-file or set COBORDUM_PQC_SIGNING_SEED_B64 to verify signed checkpoints",
        ))
    }
}

/// Zone B (Tool Execution Sandbox) denied LLM model provider boundary.
#[derive(Debug, Default, Clone, Copy)]
struct ZoneBDeniedModelProvider;

impl ModelProviderPort for ZoneBDeniedModelProvider {
    fn invoke<'life0, 'async_trait>(
        &'life0 self,
        _req: ModelInvokeRequest,
    ) -> Pin<Box<dyn Future<Output = DomainResult<ModelInvokeResponse>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone B tool execution sandbox cannot call LLM model providers",
            ))
        })
    }

    fn list_models<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        _api_format: ModelApiFormat,
        _base_url: &'life1 str,
        _auth_header: Option<(&'life2 str, &'life3 str)>,
    ) -> Pin<Box<dyn Future<Output = DomainResult<Vec<DiscoveredModel>>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(DomainError::forbidden(
                "Zone B tool execution sandbox cannot call LLM model providers",
            ))
        })
    }
}

/// Read-only PQC hybrid verifier for `cobordum audit-verify --pqc-public-key-file`.
/// Verifies `Ed25519+ML-DSA-65` checkpoints without ever holding private signing key material.
#[derive(Debug, Clone)]
struct PublicKeyOnlyPqcVerifier {
    key_id: String,
    bundle_b64: String,
}

impl PqcSignerPort for PublicKeyOnlyPqcVerifier {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm_name(&self) -> &'static str {
        "Ed25519+ML-DSA-65"
    }

    fn public_key_bundle_b64(&self) -> String {
        self.bundle_b64.clone()
    }

    fn sign_hybrid(&self, _message: &[u8]) -> DomainResult<String> {
        Err(DomainError::forbidden(
            "read-only PQC public-key verifier cannot sign messages",
        ))
    }

    fn verify_hybrid(&self, message: &[u8], signature_b64: &str) -> DomainResult<()> {
        HybridPqcSigner::verify_with_public_key_bundle_b64(&self.bundle_b64, message, signature_b64)
    }
}

fn load_pqc_public_key_file(
    path: &Path,
    default_key_id: &str,
) -> DomainResult<PublicKeyOnlyPqcVerifier> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        DomainError::validation(format!(
            "failed to read PQC public key file '{}': {e}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::validation(format!(
            "PQC public key file '{}' is empty",
            path.display()
        )));
    }

    let (key_id, bundle_b64) = if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            DomainError::validation(format!(
                "invalid JSON in PQC public key file '{}': {e}",
                path.display()
            ))
        })?;
        if let Some(bundle) = val
            .pointer("/signature/public_key_bundle_b64")
            .and_then(serde_json::Value::as_str)
        {
            let kid = val
                .pointer("/signature/key_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(default_key_id)
                .to_owned();
            (kid, bundle.trim().to_owned())
        } else if let Some(bundle) = val
            .get("public_key_bundle_b64")
            .and_then(serde_json::Value::as_str)
        {
            let kid = val
                .get("key_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(default_key_id)
                .to_owned();
            (kid, bundle.trim().to_owned())
        } else if val
            .get("ed25519_pk_b64")
            .and_then(serde_json::Value::as_str)
            .is_some()
            && val
                .get("ml_dsa_65_pk_b64")
                .and_then(serde_json::Value::as_str)
                .is_some()
        {
            let alg = val
                .get("alg")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Ed25519+ML-DSA-65");
            let encoded_json = serde_json::to_vec(&serde_json::json!({
                "alg": alg,
                "ed25519_pk_b64": val["ed25519_pk_b64"],
                "ml_dsa_65_pk_b64": val["ml_dsa_65_pk_b64"],
            }))
            .map_err(|e| DomainError::internal(e.to_string()))?;
            let kid = val
                .get("key_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(default_key_id)
                .to_owned();
            (
                kid,
                base64::engine::general_purpose::STANDARD.encode(encoded_json),
            )
        } else {
            return Err(DomainError::validation(
                "PQC public key JSON must contain 'signature.public_key_bundle_b64', 'public_key_bundle_b64', or ('ed25519_pk_b64' + 'ml_dsa_65_pk_b64')",
            ));
        }
    } else {
        (default_key_id.to_owned(), trimmed.to_owned())
    };

    // Validate the bundle structure up front so malformed key files fail fast.
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&bundle_b64)
        .map_err(|e| {
            DomainError::validation(format!("invalid base64 PQC public key bundle: {e}"))
        })?;
    let parsed: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
        DomainError::validation(format!("malformed PQC public key bundle JSON: {e}"))
    })?;
    if parsed.get("alg").and_then(serde_json::Value::as_str) != Some("Ed25519+ML-DSA-65")
        || parsed
            .get("ed25519_pk_b64")
            .and_then(serde_json::Value::as_str)
            .is_none()
        || parsed
            .get("ml_dsa_65_pk_b64")
            .and_then(serde_json::Value::as_str)
            .is_none()
    {
        return Err(DomainError::validation(
            "PQC public key bundle must declare alg='Ed25519+ML-DSA-65' with ed25519_pk_b64 and ml_dsa_65_pk_b64",
        ));
    }

    Ok(PublicKeyOnlyPqcVerifier { key_id, bundle_b64 })
}

fn parse_development_setting(
    value: Result<String, std::env::VarError>,
) -> DomainResult<Option<bool>> {
    match value.as_deref().map(str::trim) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Ok(v) if v == "0" || v.eq_ignore_ascii_case("false") => Ok(Some(false)),
        Ok(v) if v == "1" || v.eq_ignore_ascii_case("true") => Ok(Some(true)),
        _ => Err(DomainError::validation(
            "COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS must be 0, 1, false or true",
        )),
    }
}

fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// An issuer alone is only advertised. A client ID also enables sign-in.
fn oidc_settings(get: impl Fn(&str) -> Option<String>) -> DomainResult<Option<OidcSettings>> {
    let client_id = get("COBORDUM_OIDC_CLIENT_ID");
    let Some(issuer) = get("COBORDUM_OIDC_ISSUER") else {
        return match client_id {
            None => Ok(None),
            Some(_) => Err(DomainError::validation(
                "COBORDUM_OIDC_CLIENT_ID needs COBORDUM_OIDC_ISSUER",
            )),
        };
    };
    let signup_enabled = match get("COBORDUM_OIDC_SIGNUP").as_deref() {
        None | Some("1" | "true") => true,
        Some("0" | "false") => false,
        Some(_) => {
            return Err(DomainError::validation(
                "COBORDUM_OIDC_SIGNUP must be 0, 1, false or true",
            ));
        }
    };
    let allowed_domains: Vec<String> = get("COBORDUM_OIDC_ALLOWED_DOMAINS")
        .unwrap_or_default()
        .split(',')
        .map(|domain| domain.trim().to_lowercase())
        .filter(|domain| !domain.is_empty())
        .collect();
    // A pattern would never match, and an address is a likely mistake.
    if allowed_domains.iter().any(|d| d.contains(['@', '*', ' '])) {
        return Err(DomainError::validation(
            "COBORDUM_OIDC_ALLOWED_DOMAINS takes exact domains such as example.com",
        ));
    }
    Ok(Some(OidcSettings {
        issuer,
        name: get("COBORDUM_OIDC_NAME").unwrap_or_else(|| "OIDC SSO".to_owned()),
        sign_in: client_id.map(|client_id| OidcSignIn {
            client_id,
            allowed_domains,
            signup_enabled,
        }),
    }))
}

async fn compose_application(
    cli: &Cli,
    role: RuntimeRole,
    overrides: &LocalComposeOverrides,
) -> DomainResult<Application> {
    let db_url = if overrides.ephemeral {
        "sqlite::memory:"
    } else {
        cli.database_url.as_str()
    };
    let is_sqlite = db_url.starts_with("sqlite:");

    let ssrf_allowlist = std::env::var("COBORDUM_PRIVATE_ENDPOINT_CIDRS").unwrap_or_default();
    // Fail-closed by default on ALL production subcommands including `audit-verify`;
    // convenient dev default ONLY on `serve` / one-shot local CLI dev runs.
    let default_dev = matches!(role, RuntimeRole::DevAllInOne);
    #[cfg(test)]
    let dev_override = overrides.allow_insecure_dev_override;
    #[cfg(not(test))]
    let dev_override = None;
    let explicit_dev = match dev_override {
        Some(flag) => Some(flag),
        None => parse_development_setting(std::env::var("COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS"))?,
    };
    let explicit_disable_dev = explicit_dev == Some(false);
    let allow_insecure_dev = explicit_dev.unwrap_or(default_dev);
    let ssrf_policy = SsrfPolicy::parse_allowlist(&ssrf_allowlist, allow_insecure_dev)?;

    let pqc_key_id =
        std::env::var("COBORDUM_PQC_KEY_ID").unwrap_or_else(|_| "cobordum-pqc-sig-v1".to_owned());
    let pqc_seed_env = std::env::var("COBORDUM_PQC_SIGNING_SEED_B64")
        .ok()
        .filter(|s| !s.trim().is_empty());
    #[cfg(test)]
    let has_test_seed = overrides.pqc_signing_seed_override.is_some();
    #[cfg(not(test))]
    let has_test_seed = false;

    // M3 fail-closed pre-connect check: `audit-verify` on Postgres or with dev defaults disabled
    // MUST NOT silently fall back to an ephemeral PQC keypair.
    if role == RuntimeRole::AuditVerify
        && overrides.pqc_public_key_file.is_none()
        && pqc_seed_env.is_none()
        && !has_test_seed
        && !allow_insecure_dev
        && (!is_sqlite || explicit_disable_dev)
    {
        return Err(DomainError::validation(
            "COBORDUM_PQC_SIGNING_SEED_B64 or --pqc-public-key-file is required for audit-verify (use COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=1 only for local dev)",
        ));
    }

    let access = if role == RuntimeRole::AuditVerify {
        DatabaseAccess::ReadOnly
    } else {
        overrides.database_access
    };
    let store = Arc::new(UnifiedSqlStore::connect_with_access(db_url, access).await?);

    // Zero-Redis EventBus: PG LISTEN/NOTIFY when connected to Postgres, InMemory broadcast when SQLite!
    let event_bus: Arc<dyn EventBusPort> = if access != DatabaseAccess::ReadOnly
        && let Some(pg) = store.pg_pool()
    {
        let bus = Arc::new(PostgresNotifyEventBus::new(pg.clone()));
        bus.spawn_listener();
        bus
    } else {
        Arc::new(InMemoryEventBus::new())
    };

    let pqc_signer: Arc<dyn PqcSignerPort> = if let Some(pk_file) = &overrides.pqc_public_key_file {
        Arc::new(load_pqc_public_key_file(pk_file, &pqc_key_id)?)
    } else {
        #[cfg(test)]
        let test_seed = overrides.pqc_signing_seed_override;
        #[cfg(not(test))]
        let test_seed: Option<[u8; 32]> = None;

        if let Some(seed) = test_seed {
            Arc::new(HybridPqcSigner::from_seed(&pqc_key_id, &seed)?)
        } else {
            match pqc_seed_env {
                Some(seed_b64) => {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(seed_b64.trim())
                        .map_err(|e| {
                            DomainError::validation(format!(
                                "invalid COBORDUM_PQC_SIGNING_SEED_B64: {e}"
                            ))
                        })?;
                    let seed: [u8; 32] = bytes.try_into().map_err(|_| {
                        DomainError::validation(
                            "COBORDUM_PQC_SIGNING_SEED_B64 must decode to exactly 32 bytes",
                        )
                    })?;
                    Arc::new(HybridPqcSigner::from_seed(&pqc_key_id, &seed)?)
                }
                None if role == RuntimeRole::AuditVerify => {
                    let has_checkpoint = store.latest_checkpoint().await?.is_some();
                    if has_checkpoint && !allow_insecure_dev {
                        return Err(DomainError::validation(
                            "audit_checkpoints exist in database; --pqc-public-key-file or COBORDUM_PQC_SIGNING_SEED_B64 is required to verify PQC checkpoint signatures",
                        ));
                    }
                    if !is_sqlite && !allow_insecure_dev {
                        return Err(DomainError::validation(
                            "COBORDUM_PQC_SIGNING_SEED_B64 or --pqc-public-key-file is required for audit-verify against non-SQLite databases",
                        ));
                    }
                    if explicit_disable_dev {
                        return Err(DomainError::validation(
                            "COBORDUM_PQC_SIGNING_SEED_B64 or --pqc-public-key-file is required for audit-verify when COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0",
                        ));
                    }
                    // Local SQLite without signed checkpoints (or explicit dev mode): verify SHA3-256
                    // hash chain without ever generating a bogus random PQC signing keypair.
                    Arc::new(NoKeyConfiguredPqcVerifier)
                }
                None if !allow_insecure_dev => {
                    return Err(DomainError::validation(
                        "COBORDUM_PQC_SIGNING_SEED_B64 is required in production (COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0)",
                    ));
                }
                None => Arc::new(HybridPqcSigner::dev_default(&pqc_key_id)?),
            }
        }
    };

    let pqc_kem = Arc::new(HybridPqcKem::generate()?);

    // Strict Zone A (LlmSandbox) and AuditVerify secret isolation: NEVER load execution KEKs or skill signing keys!
    let strip_exec_secrets = matches!(role, RuntimeRole::LlmSandbox | RuntimeRole::AuditVerify);

    let secret_crypto: Arc<dyn SecretEnvelopePort> = if role == RuntimeRole::LlmSandbox {
        #[cfg(test)]
        let llm_keys_json = overrides
            .llm_provider_keys_json_override
            .clone()
            .or_else(|| {
                std::env::var("COBORDUM_LLM_PROVIDER_KEYS_JSON")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        #[cfg(not(test))]
        let llm_keys_json = std::env::var("COBORDUM_LLM_PROVIDER_KEYS_JSON")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let llm_kek_json = std::env::var("COBORDUM_LLM_SECRET_ENCRYPTION_KEYS")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let llm_kek_active = std::env::var("COBORDUM_LLM_SECRET_ENCRYPTION_ACTIVE_KEY_ID")
            .ok()
            .filter(|s| !s.trim().is_empty());
        if llm_keys_json.is_some() || llm_kek_json.is_some() {
            Arc::new(ZoneALlmOnlySecretCrypto::from_config(
                llm_keys_json.as_deref(),
                llm_kek_json.as_deref(),
                llm_kek_active.as_deref(),
            )?)
        } else {
            Arc::new(ZoneADeniedSecretCrypto)
        }
    } else if role == RuntimeRole::AuditVerify {
        Arc::new(ZoneADeniedSecretCrypto)
    } else {
        match std::env::var("COBORDUM_SECRET_ENCRYPTION_KEYS")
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
                    &keys_json, &active_id,
                )?)
            }
            None if !allow_insecure_dev => {
                return Err(DomainError::validation(
                    "COBORDUM_SECRET_ENCRYPTION_KEYS is required in production (COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0)",
                ));
            }
            None => Arc::new(Aes256GcmEnvelopeCrypto::dev_default()?),
        }
    };

    let skill_signing_key = if strip_exec_secrets {
        Vec::new()
    } else {
        match std::env::var("COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY")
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
            None if !allow_insecure_dev => {
                return Err(DomainError::validation(
                    "COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY is required in production",
                ));
            }
            None => AppConfig::default().skill_download_signing_key,
        }
    };

    let ollama_base_url = std::env::var("OLLAMA_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:11434".to_owned());
    let allow_local_host_exec = if strip_exec_secrets {
        false
    } else {
        overrides.allow_local_exec
            || std::env::var("COBORDUM_ALLOW_LOCAL_HOST_EXEC")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
    };
    let docker_pools_enabled = if strip_exec_secrets {
        false
    } else {
        std::env::var("COBORDUM_DOCKER_POOLS_ENABLED").as_deref() == Ok("1")
    };
    // Force DualSandbox isolation on dedicated Zone A (`llm-worker`) and Zone B (`exec-worker`) processes!
    let sandbox_mode = if matches!(role, RuntimeRole::LlmSandbox | RuntimeRole::ExecSandbox) {
        SandboxIsolationMode::DualSandbox
    } else {
        cli.sandbox_mode
            .map(Into::into)
            .unwrap_or(SandboxIsolationMode::Direct)
    };
    // Zone A (`llm-worker`) dispatches PQC-signed `KIND_EXEC_GRANT`s to Zone B (`exec-worker`)
    // and awaits signed `KIND_EXEC_RECEIPT`s instead of executing tools locally.
    let server_queue = matches!(role, RuntimeRole::Api | RuntimeRole::Maintenance);
    // Server roles submit all asynchronous turns to the bounded queue poller.
    // In particular a spawn or message executed by Zone B must leave the new
    // input for Zone A. Local one-shot runs have no poller, except that the
    // factory worker command must only run its explicitly named response.
    let queue_only_async = server_queue
        || matches!(
            role,
            RuntimeRole::UnifiedWorker | RuntimeRole::LlmSandbox | RuntimeRole::ExecSandbox
        )
        || matches!(
            cli.command,
            Commands::Serve
                | Commands::Factory {
                    command: FactoryCommands::Worker(_)
                }
        );
    // Synchronous API calls and approvals must also send tools to the dedicated
    // execution workers in the production dual-sandbox topology.
    let remote_exec_zone_b = role == RuntimeRole::LlmSandbox
        || (server_queue && sandbox_mode == SandboxIsolationMode::DualSandbox);

    let metrics = Arc::new(PrometheusMetrics::new()?);
    let outbound = Arc::new(HttpOutboundDeliveryAdapter::new(ssrf_policy.clone())?);

    let model_provider: Arc<dyn ModelProviderPort> =
        if matches!(role, RuntimeRole::ExecSandbox | RuntimeRole::AuditVerify) {
            Arc::new(ZoneBDeniedModelProvider)
        } else {
            Arc::new(ReqwestModelProvider::new(ssrf_policy.clone())?)
        };

    let machine_provider: Arc<dyn MachinePoolProviderPort> = if strip_exec_secrets {
        Arc::new(ZoneADeniedMachineProvider)
    } else {
        let allow_simulated = allow_insecure_dev
            && std::env::var("COBORDUM_ALLOW_SIMULATED_PROVIDERS").as_deref() == Ok("1");
        let mut provider = UnifiedMachinePoolProvider::new(ssrf_policy.clone())?
            .with_simulated_providers(allow_simulated);
        if docker_pools_enabled
            && let Some(socket) = std::env::var("COBORDUM_DOCKER_SOCKET")
                .ok()
                .filter(|s| !s.trim().is_empty())
        {
            provider = provider.with_docker_socket(socket.trim())?;
        }
        Arc::new(provider)
    };

    let local_exec: Arc<dyn LocalExecPort> = if strip_exec_secrets {
        Arc::new(ZoneADeniedLocalExec)
    } else {
        Arc::new(TokioLocalExecAdapter)
    };

    let mcp_client: Arc<dyn McpClientPort> = if strip_exec_secrets {
        Arc::new(ZoneADeniedMcpClient)
    } else {
        Arc::new(StreamableHttpMcpClient::new(ssrf_policy.clone())?)
    };

    let web_access: Arc<dyn WebAccessPort> = if strip_exec_secrets {
        Arc::new(ZoneADeniedWebAccess)
    } else {
        Arc::new(HttpWebAccessAdapter::new(
            ssrf_policy.clone(),
            std::env::var("EXA_API_KEY").ok().filter(|s| !s.is_empty()),
        )?)
    };

    let email: Arc<dyn EmailPort> = match std::env::var("COBORDUM_EMAIL_WEBHOOK_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(url) => {
            let from_addr = std::env::var("COBORDUM_EMAIL_FROM")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "noreply@cobordum.local".to_owned());
            let api_key = std::env::var("COBORDUM_EMAIL_API_KEY")
                .ok()
                .filter(|s| !s.trim().is_empty());
            Arc::new(HttpEmailAdapter::new(
                ssrf_policy.clone(),
                url,
                from_addr,
                api_key,
            )?)
        }
        None => Arc::new(ConsoleEmailAdapter),
    };

    // Only the roles that serve the sign-in routes hold the client secret.
    let oidc = if matches!(role, RuntimeRole::DevAllInOne | RuntimeRole::Api) {
        oidc_settings(setting)?
    } else {
        None
    };
    let identity_provider = match &oidc {
        Some(OidcSettings {
            issuer,
            sign_in: Some(sign_in),
            ..
        }) => Some(Arc::new(OidcIdentityProvider::new(
            ssrf_policy.clone(),
            issuer,
            &sign_in.client_id,
            setting("COBORDUM_OIDC_CLIENT_SECRET"),
        )?) as Arc<dyn IdentityProviderPort>),
        _ => None,
    };

    let config = AppConfig {
        public_url: cli.public_url.trim_end_matches('/').to_owned(),
        public_api_url: format!("{}/api/v1", cli.public_url.trim_end_matches('/')),
        allow_insecure_dev_defaults: allow_insecure_dev,
        docker_pools_enabled,
        sandbox_mode,
        ssrf_policy,
        skill_download_signing_key: skill_signing_key,
        ollama_base_url,
        allow_local_host_exec,
        remote_exec_zone_b,
        queue_only_async,
        oidc,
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
        identity_provider,
        model_provider,
        machine_provider,
        local_exec,
        mcp_client,
        mcp_registry: Arc::new(InMemoryMcpRegistry::with_defaults()),
        web_access,
        metrics,
        email,
        webhook_delivery: Arc::clone(&outbound) as _,
        otel_delivery: outbound as _,
    });

    Ok(Application::new(deps))
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn shutdown_signal() {
    let (name, _) = stop_signal(false).await;
    tracing::info!("received {name}, draining gracefully");
}

/// The first stop signal and the exit code that shells use for it.
/// With `hangup`, closing the terminal counts too.
async fn stop_signal(hangup: bool) -> (&'static str, u8) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let received = |kind| async move {
        match tokio::signal::unix::signal(kind) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(unix)]
    let (terminate, closed) = {
        use tokio::signal::unix::SignalKind;
        let closed = async move {
            if !hangup {
                std::future::pending::<()>().await;
            }
            received(SignalKind::hangup()).await;
        };
        (received(SignalKind::terminate()), closed)
    };
    #[cfg(not(unix))]
    let (terminate, closed) = {
        let _ = hangup;
        (std::future::pending::<()>(), std::future::pending::<()>())
    };

    tokio::select! {
        _ = ctrl_c => ("SIGINT", 130),
        _ = terminate => ("SIGTERM", 143),
        _ = closed => ("SIGHUP", 129),
    }
}

/// `nohup` starts a command with SIGHUP ignored, and handling the signal would
/// undo that. A child inherits an ignored signal, so ask a shell.
#[cfg(unix)]
fn survives_hangup() -> bool {
    std::process::Command::new("/bin/sh")
        .args(["-c", "kill -HUP $$"])
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(not(unix))]
fn survives_hangup() -> bool {
    true
}

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let local_work = matches!(
        cli.command,
        Commands::Run { .. }
            | Commands::Swarm { .. }
            | Commands::Eval { .. }
            | Commands::Factory { .. }
    );
    let hangup = local_work && !survives_hangup();
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        if !local_work {
            return run_command(&cli).await;
        }
        tokio::select! {
            result = run_command(&cli) => result,
            (_, code) = stop_signal(hangup) => Ok(ExitCode::from(code)),
        }
    });
    // Commands on this host run in their own process groups, which a terminal
    // does not signal. Dropping the tasks that wait for them kills them.
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

async fn run_command(cli: &Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let is_one_shot_cli = matches!(
        cli.command,
        Commands::AuditVerify { .. }
            | Commands::Validate { .. }
            | Commands::Run { .. }
            | Commands::Swarm { .. }
            | Commands::Eval { .. }
            | Commands::Factory { .. }
    );
    if !is_one_shot_cli {
        init_tracing(cli.log_json, &cli.log_level);
    } else if std::env::var("RUST_LOG").is_ok() {
        init_tracing_with_writer(cli.log_json, &cli.log_level, std::io::stderr);
    }

    match &cli.command {
        Commands::Migrate => {
            UnifiedSqlStore::migrate_database(&cli.database_url).await?;
            tracing::info!("schema migrations completed successfully");
        }
        Commands::Serve | Commands::Api => {
            let metrics_addr = cli.metrics_addr.unwrap_or(lifecycle::DEFAULT_METRICS_ADDR);
            let listeners = lifecycle::HttpListeners::bind(cli.listen_addr, metrics_addr).await?;
            let role = if matches!(cli.command, Commands::Serve) {
                RuntimeRole::DevAllInOne
            } else {
                RuntimeRole::Api
            };
            let app = compose_application(cli, role, &LocalComposeOverrides::default()).await?;
            if role == RuntimeRole::DevAllInOne {
                listeners.serve_all(app).await?;
            } else {
                listeners.serve(app, shutdown_signal()).await?;
            }
        }
        Commands::Worker | Commands::LlmWorker | Commands::ExecWorker => {
            let role = match cli.command {
                Commands::LlmWorker => RuntimeRole::LlmSandbox,
                Commands::ExecWorker => RuntimeRole::ExecSandbox,
                _ => RuntimeRole::UnifiedWorker,
            };
            let app = compose_application(cli, role, &LocalComposeOverrides::default()).await?;
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let sig_tx = shutdown_tx.clone();
            let sig_handle = tokio::spawn(async move {
                shutdown_signal().await;
                let _ = sig_tx.send(true);
            });
            let metrics = lifecycle::bind_role_metrics(cli.metrics_addr).await;
            let work = run_worker_loop(app.clone(), role, shutdown_rx);
            let res = lifecycle::with_metrics(app, metrics, work).await;
            let _ = shutdown_tx.send(true);
            sig_handle.abort();
            res?;
        }
        Commands::Maintenance { interval_secs } => {
            let app = compose_application(
                cli,
                RuntimeRole::Maintenance,
                &LocalComposeOverrides::default(),
            )
            .await?;
            let interval = *interval_secs;
            tracing::info!(interval_secs = interval, "maintenance leader loop online");
            let metrics = lifecycle::bind_role_metrics(cli.metrics_addr).await;
            let work = lifecycle::run_maintenance(
                app.clone(),
                Duration::from_secs(interval.max(1)),
                false,
                shutdown_signal(),
            );
            lifecycle::with_metrics(app, metrics, work).await?;
        }
        Commands::AuditVerify {
            pqc_public_key_file,
        } => {
            let app = compose_application(
                cli,
                RuntimeRole::AuditVerify,
                &LocalComposeOverrides {
                    pqc_public_key_file: pqc_public_key_file.clone(),
                    ..LocalComposeOverrides::default()
                },
            )
            .await?;
            let (verification, checkpoint) = app.audit.verify_and_checkpoint(false).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verification": verification,
                    "latest_checkpoint": checkpoint,
                }))?
            );
            if !verification.valid {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Validate { file, kind, json } => {
            if let Err(err) = cmd_validate(file, *kind, *json) {
                eprintln!("Validation failed: {err}");
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Run {
            agent_yaml,
            message,
            name,
            provider_url,
            api_format,
            api_key_env,
            memory_stores,
            allow_local_exec,
            ephemeral,
            json,
            remote,
        } => {
            if let Err(err) = cmd_run_agent(
                cli,
                agent_yaml,
                message,
                name.as_deref(),
                provider_url.as_deref(),
                api_format.as_deref(),
                api_key_env.as_deref(),
                memory_stores,
                *allow_local_exec,
                *ephemeral,
                *json,
                remote,
            )
            .await
            {
                eprintln!("Agent run failed: {err}");
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Swarm { subcommand } => match subcommand {
            SwarmCommands::Validate { swarm_yaml, json } => {
                if let Err(err) = cmd_validate_swarm(swarm_yaml, *json) {
                    eprintln!("Swarm validation failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            SwarmCommands::Run {
                swarm_yaml,
                message,
                allow_local_exec,
                ephemeral,
                json,
                remote,
            } => {
                if let Err(err) = cmd_run_swarm(
                    cli,
                    swarm_yaml,
                    message.as_deref(),
                    *allow_local_exec,
                    *ephemeral,
                    *json,
                    remote,
                )
                .await
                {
                    eprintln!("Swarm run failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
        },
        Commands::Eval { subcommand } => match subcommand {
            EvalCommands::Run {
                agent_yaml,
                suite,
                provider_url,
                api_format,
                api_key_env,
                allow_local_exec,
                ephemeral,
                json,
                remote,
            } => match cmd_eval_run(
                cli,
                agent_yaml,
                suite,
                provider_url.as_deref(),
                api_format.as_deref(),
                api_key_env.as_deref(),
                *allow_local_exec,
                *ephemeral,
                *json,
                remote,
            )
            .await
            {
                Ok(passed) => {
                    if !passed {
                        return Ok(ExitCode::FAILURE);
                    }
                }
                Err(err) => {
                    eprintln!("Eval run failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            },
        },
        Commands::Factory { command } => match command {
            FactoryCommands::Validate {
                factory_dir,
                imports,
                json,
            } => {
                if let Err(err) = cmd_factory_validate(factory_dir, imports, *json) {
                    eprintln!("Factory validation failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::Run {
                factory_dir,
                message,
                stage,
                automation,
                worker,
                controls,
                run_scorers,
                provider_url,
                api_format,
                api_key_env,
                imports,
                allow_local_exec,
                ephemeral,
                json,
                remote,
            } => {
                if let Err(err) = cmd_factory_run(
                    cli,
                    factory_dir,
                    message.as_deref(),
                    stage.as_deref(),
                    automation.as_deref(),
                    worker.as_deref(),
                    controls,
                    *run_scorers,
                    provider_url.as_deref(),
                    api_format.as_deref(),
                    api_key_env.as_deref(),
                    imports,
                    *allow_local_exec,
                    *ephemeral,
                    *json,
                    remote,
                )
                .await
                {
                    eprintln!("Factory run failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::List(query) => {
                if let Err(err) = query.execute(cli).await {
                    eprintln!("Factory list failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::Status(run) => {
                if let Err(err) = run.execute(cli, None, false).await {
                    eprintln!("Factory status failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::Worker(worker) => {
                if let Err(err) = worker.execute(cli).await {
                    eprintln!("Factory worker failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::Resume {
                run,
                options,
                allow_local_exec,
            } => {
                if let Err(err) = run.execute(cli, Some(options), *allow_local_exec).await {
                    eprintln!("Factory resume failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::Benchmark {
                factory_dir,
                suite,
                controls,
                provider_url,
                api_format,
                api_key_env,
                imports,
                allow_local_exec,
                ephemeral,
                json,
                remote,
            } => {
                if let Err(err) = cmd_factory_benchmark(
                    cli,
                    factory_dir,
                    suite,
                    controls,
                    provider_url.as_deref(),
                    api_format.as_deref(),
                    api_key_env.as_deref(),
                    imports,
                    *allow_local_exec,
                    *ephemeral,
                    *json,
                    remote,
                )
                .await
                {
                    eprintln!("Factory benchmark failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
            FactoryCommands::Trigger {
                factory_dir,
                provider,
                event,
                payload,
                webhook,
                signature,
                auth_token,
                webhook_secret_env,
                controls,
                run_scorers,
                provider_url,
                api_format,
                api_key_env,
                imports,
                allow_local_exec,
                ephemeral,
                json,
                remote,
            } => {
                if let Err(err) = cmd_factory_trigger(
                    cli,
                    factory_dir,
                    provider,
                    event,
                    payload.as_deref(),
                    webhook.as_deref(),
                    signature.as_deref(),
                    auth_token.as_deref(),
                    webhook_secret_env.as_deref(),
                    controls,
                    *run_scorers,
                    provider_url.as_deref(),
                    api_format.as_deref(),
                    api_key_env.as_deref(),
                    imports,
                    *allow_local_exec,
                    *ephemeral,
                    *json,
                    remote,
                )
                .await
                {
                    eprintln!("Factory trigger failed: {err}");
                    return Ok(ExitCode::FAILURE);
                }
            }
        },
    }
    Ok(ExitCode::SUCCESS)
}

// ==================== YAML / SWARM / EVAL CLI HANDLERS ====================

fn format_from_path(path: &Path) -> ConfigSourceFormat {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => ConfigSourceFormat::Json,
        _ => ConfigSourceFormat::Yaml,
    }
}

fn read_manifest_file(path: &Path) -> DomainResult<(String, ConfigSourceFormat)> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        DomainError::validation(format!("failed to read '{}': {e}", path.display()))
    })?;
    Ok((raw, format_from_path(path)))
}

fn detect_manifest_kind(raw: &str, fmt: ConfigSourceFormat) -> DomainResult<ManifestKindArg> {
    // YAML rejects the surrogate pairs that JSON uses to escape some characters.
    let val: serde_yaml::Value = match fmt {
        ConfigSourceFormat::Json => serde_json::from_str(raw).map_err(|e| e.to_string()),
        ConfigSourceFormat::Yaml => serde_yaml::from_str(raw).map_err(|e| e.to_string()),
    }
    .map_err(|e| DomainError::validation(format!("failed to parse YAML/JSON: {e}")))?;
    let Some(map) = val.as_mapping() else {
        return Err(DomainError::validation(
            "manifest root must be a YAML/JSON mapping object",
        ));
    };
    if map.contains_key("cases") {
        Ok(ManifestKindArg::Eval)
    } else if !map.contains_key("instruction")
        && map.get("agents").is_some_and(serde_yaml::Value::is_mapping)
    {
        Ok(ManifestKindArg::Swarm)
    } else {
        Ok(ManifestKindArg::Agent)
    }
}

/// Safely loads and compiles a swarm YAML/JSON file, resolving relative `config_file` paths
/// while enforcing canonical path containment inside the swarm file's parent directory.
fn load_and_compile_swarm_file(
    swarm_path: &Path,
) -> DomainResult<(
    String,
    ConfigSourceFormat,
    BTreeMap<String, String>,
    CompiledSwarmManifest,
)> {
    let (raw, fmt) = read_manifest_file(swarm_path)?;
    let manifest = parse_swarm_manifest(&raw, fmt)?;

    let parent_dir = swarm_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_base = std::fs::canonicalize(parent_dir).map_err(|e| {
        DomainError::validation(format!(
            "failed to canonicalize swarm directory '{}': {e}",
            parent_dir.display()
        ))
    })?;

    let mut resolved_external: BTreeMap<String, (String, ConfigSourceFormat)> = BTreeMap::new();
    let mut raw_external_for_http: BTreeMap<String, String> = BTreeMap::new();
    for (agent_key, spec) in &manifest.agents {
        if let Some(rel_path) = &spec.config_file {
            let joined = parent_dir.join(rel_path);
            let canonical_target = std::fs::canonicalize(&joined).map_err(|e| {
                DomainError::validation(format!(
                    "swarm agent '{agent_key}' config_file '{rel_path}' could not be resolved: {e}"
                ))
            })?;
            if !canonical_target.starts_with(&canonical_base) {
                return Err(DomainError::validation(format!(
                    "swarm agent '{agent_key}' config_file '{rel_path}' escapes swarm directory"
                )));
            }
            let (cfg_src, cfg_fmt) = read_manifest_file(&canonical_target)?;
            raw_external_for_http.insert(rel_path.clone(), cfg_src.clone());
            resolved_external.insert(rel_path.clone(), (cfg_src, cfg_fmt));
        }
    }

    let compiled = compile_swarm_manifest(manifest, &resolved_external)?;
    Ok((raw, fmt, raw_external_for_http, compiled))
}

fn cmd_validate(file: &Path, kind: ManifestKindArg, json_out: bool) -> DomainResult<()> {
    // Auto-detect Open Factory directory (containing `factory.yaml`) or `factory.yaml` file (OFS SPEC §2).
    let looks_like_factory = (file.is_dir() && file.join("factory.yaml").is_file())
        || file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "factory.yaml");
    if kind == ManifestKindArg::Factory || (kind == ManifestKindArg::Auto && looks_like_factory) {
        return cmd_factory_validate(file, &[], json_out);
    }

    let (raw, fmt) = read_manifest_file(file)?;
    let effective_kind = if kind == ManifestKindArg::Auto {
        detect_manifest_kind(&raw, fmt)?
    } else {
        kind
    };
    match effective_kind {
        ManifestKindArg::Factory => cmd_factory_validate(file, &[], json_out),
        ManifestKindArg::Swarm => cmd_validate_swarm(file, json_out),
        ManifestKindArg::Eval => {
            let suite = EvalManifest::parse(&raw, fmt)?;
            let digest = suite.effective_hash()?;
            if json_out {
                let info = serde_json::json!({
                    "valid":true,"kind":"eval","suite_name":suite.name,
                    "cases":suite.cases.len(), "pass_threshold_pct":suite.pass_threshold_pct,
                    "effective_hash":digest
                });
                println!("{info:#}");
            } else {
                println!(
                    "VALID eval suite: {} ({} cases)",
                    suite.name,
                    suite.cases.len()
                );
                println!("  hash:  {digest}");
            }
            Ok(())
        }
        ManifestKindArg::Agent | ManifestKindArg::Auto => {
            let compiled = compile_agent_config(&raw, fmt)?;
            let tools: Vec<&str> = compiled
                .effective_tools
                .iter()
                .filter(|(_, e)| e.enabled.unwrap_or(true))
                .map(|(k, _)| k.as_str())
                .collect();
            if json_out {
                let out = serde_json::json!({
                    "valid": true,
                    "kind": "agent",
                    "effective_definition_hash": compiled.effective_definition_hash,
                    "model": compiled.definition.model,
                    "effective_tools": tools,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out)
                        .map_err(|e| DomainError::internal(e.to_string()))?
                );
            } else {
                println!("VALID agent config: {}", file.display());
                println!("  hash:  {}", compiled.effective_definition_hash);
                println!(
                    "  model: {}/{}",
                    compiled.definition.model.provider_config, compiled.definition.model.name
                );
                println!("  tools ({}): {}", tools.len(), tools.join(", "));
            }
            Ok(())
        }
    }
}

fn cmd_validate_swarm(swarm_yaml: &Path, json_out: bool) -> DomainResult<()> {
    let (_, _, _, compiled) = load_and_compile_swarm_file(swarm_yaml)?;
    let per_agent_tools: BTreeMap<String, Vec<String>> = compiled
        .agents
        .iter()
        .map(|(k, a)| {
            let tools = a
                .compiled_config
                .effective_tools
                .iter()
                .filter(|(_, e)| e.enabled.unwrap_or(true))
                .map(|(name, _)| name.clone())
                .collect();
            (k.clone(), tools)
        })
        .collect();

    if json_out {
        let out = serde_json::json!({
            "valid": true,
            "kind": "swarm",
            "swarm_name": compiled.manifest.name,
            "effective_hash": compiled.effective_hash,
            "entrypoint": compiled.entrypoint,
            "execution_order": compiled.execution_order,
            "agents": per_agent_tools,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        println!(
            "VALID swarm manifest: {} ({})",
            compiled.manifest.name,
            swarm_yaml.display()
        );
        println!("  hash:            {}", compiled.effective_hash);
        println!("  entrypoint:      {}", compiled.entrypoint);
        println!(
            "  execution_order: {}",
            compiled.execution_order.join(" -> ")
        );
        for key in &compiled.execution_order {
            if let Some(tools) = per_agent_tools.get(key) {
                println!(
                    "  agent '{key}' tools ({}): {}",
                    tools.len(),
                    tools.join(", ")
                );
            }
        }
    }
    Ok(())
}

/// Find the same workspace for launches and read-only recovery. In an
/// existing organization the default project may not have been created.
async fn find_local_cli_workspace(
    app: &Application,
    ctx: &AuthContext,
) -> DomainResult<Option<(PublicId, Option<PublicId>)>> {
    let orgs = app.auth_org.list_orgs(ctx).await?;
    let Some(org) = orgs.iter().find(|o| o.name == LOCAL_CLI_ORG_NAME) else {
        return Ok(None);
    };
    let projects = app
        .deps
        .resources
        .list(KIND_PROJECT, Some(&org.id.encode()), None, None, false)
        .await?;
    let project = projects
        .iter()
        .find(|r| r.name.as_deref() == Some("Default"))
        .or_else(|| projects.first())
        .map(|r| PublicId::parse(IdKind::Project, &r.id))
        .transpose()?;
    Ok(Some((org.id, project)))
}

async fn bootstrap_local_cli_workspace(
    app: &Application,
) -> DomainResult<(AuthContext, PublicId, PublicId)> {
    let user_id = if let Some(user_rec) = app
        .deps
        .resources
        .find_by_name(KIND_USER, None, None, LOCAL_CLI_EMAIL)
        .await?
    {
        PublicId::parse(IdKind::User, &user_rec.id)?
    } else {
        // H6: Generate a cryptographically random 256-bit password at bootstrap (never hardcoded!).
        let entropy = app.deps.ids.random_bytes(32);
        let random_pw = format!(
            "Cb!9{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&entropy)
        );
        let tokens = app
            .auth_org
            .create_user_with_password(LOCAL_CLI_EMAIL, &random_pw, "Cobordum CLI")
            .await?;
        tokens.user.id
    };

    let mut ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, user_id, true)
        .await?;

    let (org_id, project_id) = match find_local_cli_workspace(app, &ctx).await? {
        Some((org, Some(project))) => (org, project),
        Some((org, None)) => (
            org,
            app.auth_org.create_project(&ctx, org, "Default").await?.id,
        ),
        None => {
            let (org, proj) = app.auth_org.create_org(&ctx, LOCAL_CLI_ORG_NAME).await?;
            ctx = app
                .auth_org
                .build_auth_context(PrincipalKind::User, user_id, true)
                .await?;
            (org.id, proj.id)
        }
    };

    Ok((ctx, org_id, project_id))
}

#[allow(clippy::too_many_arguments)]
async fn ensure_local_provider(
    app: &Application,
    ctx: &AuthContext,
    org_id: PublicId,
    provider_name: &str,
    provider_url_override: Option<&str>,
    api_format_override: Option<&str>,
    api_key_env: Option<&str>,
) -> DomainResult<()> {
    let api_format = parse_provider_api_format(api_format_override.unwrap_or("ollama-native"))?;
    let base_url = provider_url_override
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("OLLAMA_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "http://127.0.0.1:11434".to_owned());

    // M2: Validate SSRF policy BEFORE mutating any existing provider or creating any secret!
    app.deps
        .config
        .ssrf_policy
        .validate_endpoint_url(&base_url, "model_provider")?;

    let existing_opt = app
        .deps
        .resources
        .find_by_name(
            KIND_MODEL_PROVIDER,
            Some(&org_id.encode()),
            None,
            provider_name,
        )
        .await?;

    // L3: When updating an existing provider with --api-key-env without --api-format,
    // preserve the existing provider's api_format so auth_kind matches Anthropic vs Bearer cleanly.
    let effective_api_format = if api_format_override.is_some() {
        api_format
    } else if let Some(ref existing) = existing_opt {
        existing
            .payload
            .get("api_format")
            .and_then(|v| serde_json::from_value::<ModelApiFormat>(v.clone()).ok())
            .unwrap_or(api_format)
    } else {
        api_format
    };

    let (existing, mut fields) = if let Some(record) = &existing_opt {
        let id = PublicId::parse(IdKind::ModelProviderConfig, &record.id)?;
        let mut patch = serde_json::json!({});
        if provider_url_override.is_some() {
            patch["base_url"] = serde_json::json!(base_url);
        }
        if api_format_override.is_some() {
            patch["api_format"] = serde_json::json!(api_format);
        }
        (Some(id), patch)
    } else {
        (
            None,
            serde_json::json!({
                "name":provider_name, "api_format":api_format,
                "api_variant":ModelApiVariant::Default, "base_url":base_url,
            }),
        )
    };
    let credential = if let Some(env_var) = api_key_env {
        let key_val = std::env::var(env_var).map_err(|_| {
            DomainError::validation(format!(
                "environment variable '{env_var}' specified by --api-key-env is not set"
            ))
        })?;
        if key_val.trim().is_empty() {
            return Err(DomainError::validation(format!(
                "environment variable '{env_var}' specified by --api-key-env is empty"
            )));
        }
        let auth_kind = if effective_api_format == ModelApiFormat::AnthropicMessages {
            "api_key_header"
        } else {
            fields["auth_options"] = serde_json::json!({});
            "bearer_token"
        };
        fields["auth_kind"] = serde_json::json!(auth_kind);
        Some(ProviderCredential::Cli {
            variable: env_var,
            value: key_val,
            expected: existing_opt.as_ref(),
        })
    } else {
        None
    };
    if fields.as_object().is_some_and(|o| !o.is_empty()) {
        app.platform
            .save_provider_with_credential(ctx, org_id, existing, &fields, credential)
            .await?;
    }
    Ok(())
}

async fn ensure_local_memory_stores(
    app: &Application,
    ctx: &AuthContext,
    org_id: PublicId,
    project_id: PublicId,
    names: &BTreeSet<String>,
) -> DomainResult<()> {
    for name in names {
        if app
            .secret_skill_memory
            .get_memory_store_by_name(org_id, project_id, name)
            .await?
            .is_none()
        {
            app.secret_skill_memory
                .create_memory_store(
                    ctx,
                    org_id,
                    project_id,
                    name,
                    "CLI provisioned memory store",
                    MemoryStoreAccess::ReadWrite,
                )
                .await?;
        }
    }
    Ok(())
}

fn require_remote_coords(remote: &RemoteServerArgs) -> DomainResult<(&str, &str, &str, &str)> {
    let url = remote
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DomainError::validation("--url is required for remote mode"))?;
    let token = remote
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::validation("--token (or COBORDUM_TOKEN) is required when --url is set")
        })?;
    let org = remote
        .org
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::validation("--org (or COBORDUM_ORG) is required when --url is set")
        })?;
    let project = remote
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DomainError::validation("--project (or COBORDUM_PROJECT) is required when --url is set")
        })?;
    Ok((url.trim_end_matches('/'), token, org, project))
}

/// M4: Reads raw response text first so non-JSON proxy errors (e.g. 502/504 HTML) surface cleanly.
async fn parse_remote_json_response(
    resp: reqwest::Response,
    op_label: &str,
) -> DomainResult<serde_json::Value> {
    let status = resp.status();
    let raw_body = resp.text().await.map_err(|e| {
        DomainError::internal(format!("{op_label}: failed to read response body: {e}"))
    })?;
    if !status.is_success() {
        let snippet: String = raw_body.chars().take(1024).collect();
        return Err(DomainError::validation(format!(
            "{op_label} failed ({status}): {snippet}"
        )));
    }
    serde_json::from_str(&raw_body).map_err(|e| {
        let snippet: String = raw_body.chars().take(512).collect();
        DomainError::internal(format!(
            "{op_label} returned non-JSON body ({status}): {e} — body: {snippet}"
        ))
    })
}

fn reject_local_only_flags_in_remote_mode(
    ephemeral: bool,
    allow_local_exec: bool,
    provider_url: Option<&str>,
    api_format: Option<&str>,
    api_key_env: Option<&str>,
    memory_stores: &[String],
) -> DomainResult<()> {
    let mut conflicts = Vec::new();
    if ephemeral {
        conflicts.push("--ephemeral");
    }
    if allow_local_exec {
        conflicts.push("--allow-local-exec");
    }
    if provider_url.is_some() {
        conflicts.push("--provider-url");
    }
    if api_format.is_some() {
        conflicts.push("--api-format");
    }
    if api_key_env.is_some() {
        conflicts.push("--api-key-env");
    }
    if !memory_stores.is_empty() {
        conflicts.push("--memory-store");
    }
    if !conflicts.is_empty() {
        return Err(DomainError::validation(format!(
            "local-only flag(s) {} cannot be combined with remote mode (--url)",
            conflicts.join(", ")
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run_agent(
    cli: &Cli,
    agent_yaml: &Path,
    message: &str,
    name: Option<&str>,
    provider_url: Option<&str>,
    api_format: Option<&str>,
    api_key_env: Option<&str>,
    extra_memory_stores: &[String],
    allow_local_exec: bool,
    ephemeral: bool,
    json_out: bool,
    remote: &RemoteServerArgs,
) -> DomainResult<()> {
    if message.trim().is_empty() {
        return Err(DomainError::validation("--message cannot be blank"));
    }
    let (raw, fmt) = read_manifest_file(agent_yaml)?;
    let compiled = compile_agent_config(&raw, fmt)?;

    if remote.url.is_some() {
        reject_local_only_flags_in_remote_mode(
            ephemeral,
            allow_local_exec,
            provider_url,
            api_format,
            api_key_env,
            extra_memory_stores,
        )?;
        let (base_url, token, org, project) = require_remote_coords(remote)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;

        let cfg_resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/agent-configs"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "source": raw,
                "source_format": fmt,
            }))
            .send()
            .await
            .map_err(|e| {
                DomainError::internal(format!("remote agent-config request failed: {e}"))
            })?;
        let cfg_body = parse_remote_json_response(cfg_resp, "remote agent-config creation").await?;
        let cfg_id = cfg_body
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("remote response missing agent config id"))?;

        let sandbox_mode: Option<SandboxIsolationMode> = cli.sandbox_mode.map(Into::into);
        let launch_resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/agents"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "config": cfg_id,
                "name": name,
                "message": message,
                "sandbox_mode": sandbox_mode,
                "sync": true,
            }))
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("remote launch request failed: {e}")))?;
        let launch = parse_remote_json_response(launch_resp, "remote agent launch").await?;
        let endpoint = format!("{base_url}/api/v1/orgs/{org}/projects/{project}/agents");
        return agent_report::remote(&client, token, &endpoint, launch, json_out).await;
    }

    // Local mode
    let overrides = LocalComposeOverrides {
        ephemeral,
        allow_local_exec,
        ..LocalComposeOverrides::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &overrides).await?;
    let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await?;

    ensure_local_provider(
        &app,
        &ctx,
        org_id,
        &compiled.definition.model.provider_config,
        provider_url,
        api_format,
        api_key_env,
    )
    .await?;

    let mut store_names: BTreeSet<String> = extra_memory_stores.iter().cloned().collect();
    if let Some(ms_list) = &compiled.definition.memory_stores {
        for ms in ms_list {
            store_names.insert(ms.name.clone());
        }
    }
    ensure_local_memory_stores(&app, &ctx, org_id, project_id, &store_names).await?;

    let cfg_rec = app
        .agent_runtime
        .create_agent_config(&ctx, org_id, project_id, &raw, fmt)
        .await?;
    let (agent, summary_opt) = app
        .agent_runtime
        .launch_agent(
            &ctx,
            org_id,
            project_id,
            cfg_rec.id,
            None,
            name.map(str::to_owned),
            Some(message.to_owned()),
            cli.sandbox_mode.map(Into::into),
            true,
        )
        .await?;

    // L3: Surface timeout clearly instead of silently swallowing stuck subagents.
    let tree_agents = app
        .agent_runtime
        .wait_for_agents_settled(
            &[agent.id],
            None,
            org_id,
            project_id,
            agent_report::SETTLE_TIMEOUT,
        )
        .await?;
    let mut subagents = Vec::new();
    for a in tree_agents {
        if a.id != agent.id {
            let output = app.agent_runtime.latest_turn_output(&a).await?;
            subagents.push(agent_report::child(&a, output));
        }
    }
    let summary = summary_opt
        .ok_or_else(|| DomainError::internal("agent launch returned no turn summary"))?;
    agent_report::print(&agent, &summary, subagents, json_out, ephemeral);
    Ok(())
}

async fn cmd_run_swarm(
    cli: &Cli,
    swarm_yaml: &Path,
    message: Option<&str>,
    allow_local_exec: bool,
    ephemeral: bool,
    json_out: bool,
    remote: &RemoteServerArgs,
) -> DomainResult<()> {
    let (raw, fmt, raw_external, compiled) = load_and_compile_swarm_file(swarm_yaml)?;

    if remote.url.is_some() {
        reject_local_only_flags_in_remote_mode(ephemeral, allow_local_exec, None, None, None, &[])?;
        let (base_url, token, org, project) = require_remote_coords(remote)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(
                compiled.manifest.limits.timeout_seconds.saturating_add(30),
            ))
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let sandbox_mode: Option<SandboxIsolationMode> = cli.sandbox_mode.map(Into::into);
        let resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/swarms/run"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "source": raw,
                "source_format": fmt,
                "external_configs": raw_external,
                "message": message,
                "sandbox_mode": sandbox_mode,
            }))
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("remote swarm request failed: {e}")))?;
        let body = parse_remote_json_response(resp, "remote swarm run").await?;
        let report = serde_json::from_value(body.get("report").cloned().unwrap_or(body))
            .map_err(|e| DomainError::internal(format!("invalid remote swarm report: {e}")))?;
        return emit_swarm_report(&report, json_out, false);
    }

    // Local mode: resolve declared api_key_env values from process env before entering pure app layer.
    let mut secret_env_values = BTreeMap::new();
    for spec in compiled.manifest.providers.values() {
        if let Some(env_var) = &spec.api_key_env
            && let Ok(val) = std::env::var(env_var)
            && !val.trim().is_empty()
        {
            secret_env_values.insert(env_var.clone(), val);
        }
    }

    let overrides = LocalComposeOverrides {
        ephemeral,
        allow_local_exec,
        ..LocalComposeOverrides::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &overrides).await?;
    let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await?;

    let report = app
        .swarm
        .run_swarm(
            &ctx,
            org_id,
            project_id,
            &compiled,
            message,
            &secret_env_values,
            cli.sandbox_mode.map(Into::into),
        )
        .await?;

    emit_swarm_report(&report, json_out, ephemeral)
}

fn emit_swarm_report(report: &SwarmRunReport, json_out: bool, ephemeral: bool) -> DomainResult<()> {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(report)
                .map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        print_swarm_report(report);
    }
    match report.outcome {
        Some(SwarmRunOutcome::Incomplete) => {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "incomplete swarm. Inspect each agent's activity and stop reason.",
            ));
        }
        Some(SwarmRunOutcome::Paused) if ephemeral => {
            eprintln!("note: ephemeral mode discards pending interactions on exit");
        }
        Some(SwarmRunOutcome::Paused) if !json_out => {
            eprintln!("note: one or more agents are waiting for interaction");
        }
        _ => {}
    }
    Ok(())
}

fn report_label(value: impl serde::Serialize) -> String {
    serde_json::json!(value)
        .as_str()
        .unwrap_or("unknown")
        .to_owned()
}

fn print_swarm_report(report: &SwarmRunReport) {
    println!("{}", report.entrypoint_response);
    eprintln!(
        "\n--- swarm '{}' (outcome={}, entrypoint={}, agents={}, subagents={}, tokens={}in/{}out, latency={}ms) ---",
        report.swarm_name,
        report_label(report.outcome),
        report.entrypoint,
        report.agents.len(),
        report.spawned_subagents.len(),
        report.total_input_tokens,
        report.total_output_tokens,
        report.total_latency_ms,
    );
    for a in &report.agents {
        eprintln!(
            "  [{}] id={} activity={} stop={} tools=[{}] tokens={}in/{}out latency={}ms",
            a.key,
            a.agent_id.encode(),
            report_label(a.activity_state),
            report_label(a.stop_reason),
            a.invoked_tools.join(", "),
            a.total_input_tokens,
            a.total_output_tokens,
            a.latency_ms,
        );
    }
    for sub in &report.spawned_subagents {
        eprintln!(
            "  [subagent depth={}] {} ({}) parent={} state={} activity={} stop={}",
            sub.depth,
            sub.name,
            sub.id.encode(),
            sub.parent_agent_id.encode(),
            report_label(sub.state),
            report_label(sub.activity_state),
            report_label(sub.stop_reason),
        );
    }
}

fn print_eval_run(suite_name: &str, run: &EvalRun, json_out: bool) -> DomainResult<()> {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(run).map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        let status_label = if run.passed { "PASSED" } else { "FAILED" };
        println!(
            "EVAL {status_label}: {suite_name} ({}/{} cases passed, pass_rate={}%, mean_score={}%, latency={}ms)",
            run.passed_cases,
            run.total_cases,
            run.pass_rate_pct,
            run.mean_score_pct,
            run.total_latency_ms
        );
        for case in &run.case_results {
            let mark = if case.passed { "PASS" } else { "FAIL" };
            println!(
                "  [{mark}] {} ({}) — score={}%",
                case.case_id, case.case_name, case.score_pct
            );
            if let Some(err) = &case.error {
                println!("        error: {err}");
            }
            for ao in &case.assertion_outcomes {
                let amark = if ao.passed { "ok" } else { "FAIL" };
                println!("        - [{amark}] {}", ao.detail);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_eval_run(
    cli: &Cli,
    agent_yaml: &Path,
    suite_yaml: &Path,
    provider_url: Option<&str>,
    api_format: Option<&str>,
    api_key_env: Option<&str>,
    allow_local_exec: bool,
    ephemeral: bool,
    json_out: bool,
    remote: &RemoteServerArgs,
) -> DomainResult<bool> {
    let (agent_raw, agent_fmt) = read_manifest_file(agent_yaml)?;
    let compiled = compile_agent_config(&agent_raw, agent_fmt)?;

    let (suite_raw, suite_fmt) = read_manifest_file(suite_yaml)?;
    let suite_file = EvalManifest::parse(&suite_raw, suite_fmt)?;

    if remote.url.is_some() {
        reject_local_only_flags_in_remote_mode(
            ephemeral,
            allow_local_exec,
            provider_url,
            api_format,
            api_key_env,
            &[],
        )?;
        let (base_url, token, org, project) = require_remote_coords(remote)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;

        // 1. Upload agent config
        let cfg_resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/agent-configs"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "source": agent_raw,
                "source_format": agent_fmt,
            }))
            .send()
            .await
            .map_err(|e| {
                DomainError::internal(format!("remote agent-config request failed: {e}"))
            })?;
        let cfg_body = parse_remote_json_response(cfg_resp, "remote agent-config creation").await?;
        let cfg_id = cfg_body
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("remote response missing agent config id"))?;

        // 2. Create eval suite
        let suite_resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/eval-suites"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "name": suite_file.name,
                "description": suite_file.description,
                "target_agent_config_id": cfg_id,
                "cases": suite_file.cases,
                "pass_threshold_pct": suite_file.pass_threshold_pct,
            }))
            .send()
            .await
            .map_err(|e| {
                DomainError::internal(format!("remote eval-suite creation request failed: {e}"))
            })?;
        let suite_body =
            parse_remote_json_response(suite_resp, "remote eval-suite creation").await?;
        let suite_id = suite_body
            .pointer("/eval_suite/id")
            .or_else(|| suite_body.get("id"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| DomainError::internal("remote response missing eval suite id"))?;

        // 3. Execute eval suite run
        let sandbox_mode: Option<SandboxIsolationMode> = cli.sandbox_mode.map(Into::into);
        let run_resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/eval-suites/{suite_id}/runs"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "override_config_id": serde_json::Value::Null,
                "sandbox_mode": sandbox_mode,
            }))
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("remote eval run request failed: {e}")))?;
        let run_body = parse_remote_json_response(run_resp, "remote eval run").await?;
        let run_val = run_body.get("eval_run").unwrap_or(&run_body);
        let run: EvalRun = serde_json::from_value(run_val.clone()).map_err(|e| {
            DomainError::internal(format!("failed to decode remote EvalRun response: {e}"))
        })?;
        print_eval_run(&suite_file.name, &run, json_out)?;
        return Ok(run.passed);
    }

    let overrides = LocalComposeOverrides {
        ephemeral,
        allow_local_exec,
        ..LocalComposeOverrides::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &overrides).await?;
    let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await?;

    ensure_local_provider(
        &app,
        &ctx,
        org_id,
        &compiled.definition.model.provider_config,
        provider_url,
        api_format,
        api_key_env,
    )
    .await?;

    let mut store_names = BTreeSet::new();
    if let Some(ms_list) = &compiled.definition.memory_stores {
        for ms in ms_list {
            store_names.insert(ms.name.clone());
        }
    }
    ensure_local_memory_stores(&app, &ctx, org_id, project_id, &store_names).await?;

    let cfg_rec = app
        .agent_runtime
        .create_agent_config(&ctx, org_id, project_id, &agent_raw, agent_fmt)
        .await?;
    let suite = app
        .eval_learning
        .create_eval_suite(
            &ctx,
            org_id,
            project_id,
            suite_file.name,
            suite_file.description,
            cfg_rec.id,
            suite_file.cases,
            suite_file.pass_threshold_pct,
        )
        .await?;

    let run = app
        .eval_learning
        .run_eval_suite(&ctx, suite.id, None, cli.sandbox_mode.map(Into::into))
        .await?;

    print_eval_run(&suite.name, &run, json_out)?;
    Ok(run.passed)
}

// ==================== OPEN FACTORY SPEC (OFS v0.2.0) CLI HANDLERS ====================

fn resolve_factory_root(path: &Path) -> PathBuf {
    if path.is_file()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "factory.yaml")
    {
        return path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
    }
    path.to_path_buf()
}

fn parse_key_value_pairs(
    entries: &[String],
    flag_name: &str,
    allow_blank_values: bool,
) -> DomainResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in entries {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(DomainError::validation(format!(
                "{flag_name} entry '{entry}' must be formatted as KEY=VALUE"
            )));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || (!allow_blank_values && val.is_empty()) {
            return Err(DomainError::validation(format!(
                "{flag_name} entry must have a non-empty key{}",
                if allow_blank_values { "" } else { " and value" }
            )));
        }
        map.insert(key.to_owned(), val.to_owned());
    }
    Ok(map)
}

fn load_and_compile_factory(
    factory_dir: &Path,
    imports: &[String],
) -> DomainResult<(OpenFactoryBundle, CompiledOpenFactory)> {
    let root = resolve_factory_root(factory_dir);
    let import_map = parse_key_value_pairs(imports, "--import", false)?;
    let loader = LocalFsFactoryTreeAdapter::new();
    let root_str = root.to_str().ok_or_else(|| {
        DomainError::validation(format!(
            "factory path '{}' is not valid UTF-8",
            root.display()
        ))
    })?;
    loader.load_and_compile_factory(root_str, &import_map)
}

fn cmd_factory_validate(
    factory_dir: &Path,
    imports: &[String],
    json_out: bool,
) -> DomainResult<()> {
    let (_, compiled) = load_and_compile_factory(factory_dir, imports)?;
    let stages: Vec<&str> = compiled
        .blueprint
        .as_ref()
        .map(|b| b.all_stage_names.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let workers: Vec<&str> = compiled.workers.keys().map(String::as_str).collect();
    let scorers: Vec<&str> = compiled.scorers.keys().map(String::as_str).collect();
    let benchmarks: Vec<&str> = compiled.benchmarks.keys().map(String::as_str).collect();
    let automations: Vec<&str> = compiled.automations.keys().map(String::as_str).collect();
    let webhooks: Vec<&str> = compiled.webhooks.keys().map(String::as_str).collect();

    if json_out {
        let out = serde_json::json!({
            "valid": true,
            "kind": "factory",
            "schema_version": compiled.schema_version,
            "factory_name": compiled.manifest.name,
            "effective_hash": compiled.effective_hash,
            "foreman_worker": compiled.foreman_worker,
            "has_blueprint": compiled.blueprint.is_some(),
            "workers": workers,
            "stages": stages,
            "automations": automations,
            "scorers": scorers,
            "benchmarks": benchmarks,
            "webhooks": webhooks,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        println!(
            "VALID Open Factory (OFS v{}): {} ({})",
            compiled.schema_version,
            compiled.manifest.name,
            factory_dir.display()
        );
        println!("  hash:        {}", compiled.effective_hash);
        println!("  foreman:     {}", compiled.foreman_worker);
        println!("  workers ({}): {}", workers.len(), workers.join(", "));
        if !stages.is_empty() {
            println!("  stages ({}):  {}", stages.len(), stages.join(", "));
        }
        if !automations.is_empty() {
            println!("  automations: {}", automations.join(", "));
        }
        if !scorers.is_empty() {
            println!("  scorers:     {}", scorers.join(", "));
        }
        if !benchmarks.is_empty() {
            println!("  benchmarks:  {}", benchmarks.join(", "));
        }
        if !webhooks.is_empty() {
            println!("  webhooks:    {}", webhooks.join(", "));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_factory_run(
    cli: &Cli,
    factory_dir: &Path,
    message: Option<&str>,
    stage: Option<&str>,
    automation: Option<&str>,
    worker: Option<&str>,
    controls: &FactoryControls,
    run_scorers: bool,
    provider_url: Option<&str>,
    api_format: Option<&str>,
    api_key_env: Option<&str>,
    imports: &[String],
    allow_local_exec: bool,
    ephemeral: bool,
    json_out: bool,
    remote: &RemoteServerArgs,
) -> DomainResult<()> {
    let (bundle, compiled) = load_and_compile_factory(factory_dir, imports)?;
    let gate_answers = controls.answers()?;
    let max_transitions = controls.max_transitions;
    let sandbox_mode: Option<SandboxIsolationMode> = cli.sandbox_mode.map(Into::into);

    if remote.url.is_some() {
        reject_local_only_flags_in_remote_mode(
            ephemeral,
            allow_local_exec,
            provider_url,
            api_format,
            api_key_env,
            &[],
        )?;
        let (base_url, token, org, project) = require_remote_coords(remote)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/open-factory/run"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "bundle": bundle,
                "message": message,
                "stage": stage,
                "automation": automation,
                "worker": worker,
                "gate_answers": gate_answers,
                "run_scorers": run_scorers,
                "max_transitions": max_transitions,
                "sandbox_mode": sandbox_mode,
            }))
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("remote factory run failed: {e}")))?;
        let body = parse_remote_json_response(resp, "remote factory run").await?;
        let report_val = body.get("report").unwrap_or(&body);
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(report_val)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        } else if let Ok(report) =
            serde_json::from_value::<OpenFactoryRunReport>(report_val.clone())
        {
            print_factory_run_report(&report, true);
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(report_val)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        }
        return Ok(());
    }

    let overrides = LocalComposeOverrides {
        ephemeral,
        allow_local_exec,
        ..LocalComposeOverrides::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &overrides).await?;
    let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await?;
    let provider_name = resolve_provider_config(&compiled, None);
    ensure_local_provider(
        &app,
        &ctx,
        org_id,
        &provider_name,
        provider_url,
        api_format,
        api_key_env,
    )
    .await?;

    let report = app
        .open_factory
        .run_factory(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            OpenFactoryRunRequest {
                message: message.map(ToOwned::to_owned),
                stage: stage.map(ToOwned::to_owned),
                automation: automation.map(ToOwned::to_owned),
                worker: worker.map(ToOwned::to_owned),
                gate_answers,
                run_scorers,
                max_transitions,
                provider_config: Some(provider_name),
                sandbox_mode,
                hook_context_commands: Vec::new(),
                initial_taint: None,
            },
        )
        .await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        print_factory_run_report(&report, !ephemeral);
    }
    Ok(())
}

fn print_factory_run_report(report: &OpenFactoryRunReport, persistent: bool) {
    eprintln!("Factory run {}", report.run_id);
    if !report.final_output.is_empty() {
        println!("{}", report.final_output);
    }
    if let Some(gate) = &report.pending_gate {
        eprintln!(
            "\n[PAUSED ON HUMAN GATE] stage='{}' gate='{}' interaction='{}'",
            gate.stage,
            gate.gate,
            gate.interaction_id.encode()
        );
        eprintln!("  prompt:  {}", gate.prompt);
        eprintln!("  outputs: {}", gate.outputs);
        if persistent {
            eprintln!(
                "  cobordum factory resume {} --interaction {} --answer <value>",
                report.run_id, gate.interaction_id
            );
            eprintln!("  Use the same database or remote project as the original run.");
        } else {
            eprintln!(
                "  Ephemeral mode discards this checkpoint on exit. Use a persistent database to resume runs."
            );
        }
    }
    if let Some(control) = &report.paused_tool_interaction {
        eprintln!("\n[PAUSED ON WORKER] control='{control}'");
        if persistent {
            if let Some(stage) = report.stages.last() {
                eprintln!(
                    "  Inspect local controls with cobordum factory worker {} or use the remote agent API for {}.",
                    report.run_id, stage.agent_id
                );
            }
            eprintln!(
                "  Then run cobordum factory resume {} --after-tool {control}",
                report.run_id
            );
        } else {
            eprintln!(
                "  Ephemeral mode discards this checkpoint on exit. Use a persistent database to resume runs."
            );
        }
    }
    let status_label = match report.status {
        OpenFactoryRunStatus::Completed => "completed",
        OpenFactoryRunStatus::PausedOnGate => "paused_on_gate",
        OpenFactoryRunStatus::PausedOnToolApproval => "paused_on_tool_approval",
    };
    eprintln!(
        "\n--- factory '{}' (status={}, sandbox={:?}, stages={}, transitions={}, scorers={}, tokens={}in/{}out, latency={}ms) ---",
        report.factory_name,
        status_label,
        report.sandbox_mode,
        report.stages.len(),
        report.transitions_taken,
        report.scorers.len(),
        report.total_input_tokens,
        report.total_output_tokens,
        report.total_latency_ms,
    );
    for st in &report.stages {
        eprintln!(
            "  [stage={}] worker={} mode={} agent={} tokens={}in/{}out latency={}ms",
            st.stage,
            st.worker,
            st.execution_mode,
            st.agent_id.encode(),
            st.input_tokens,
            st.output_tokens,
            st.latency_ms,
        );
    }
    for sc in &report.scorers {
        eprintln!(
            "  [scorer={}] model={} label='{}' score={:.2}/{:.2} passed={}",
            sc.scorer_name,
            sc.model,
            sc.verdict.label,
            sc.verdict.score,
            sc.verdict.passing_score,
            sc.verdict.passed,
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_factory_benchmark(
    cli: &Cli,
    factory_dir: &Path,
    suite: &str,
    controls: &FactoryControls,
    provider_url: Option<&str>,
    api_format: Option<&str>,
    api_key_env: Option<&str>,
    imports: &[String],
    allow_local_exec: bool,
    ephemeral: bool,
    json_out: bool,
    remote: &RemoteServerArgs,
) -> DomainResult<()> {
    let (bundle, compiled) = load_and_compile_factory(factory_dir, imports)?;
    let gate_answers = controls.answers()?;
    let max_transitions = controls.max_transitions;
    let sandbox_mode: Option<SandboxIsolationMode> = cli.sandbox_mode.map(Into::into);

    if remote.url.is_some() {
        reject_local_only_flags_in_remote_mode(
            ephemeral,
            allow_local_exec,
            provider_url,
            api_format,
            api_key_env,
            &[],
        )?;
        let (base_url, token, org, project) = require_remote_coords(remote)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/open-factory/benchmark"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "bundle": bundle,
                "suite": suite,
                "gate_answers": gate_answers,
                "max_transitions": max_transitions,
                "sandbox_mode": sandbox_mode,
            }))
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("remote factory benchmark failed: {e}")))?;
        let body = parse_remote_json_response(resp, "remote factory benchmark").await?;
        let report_val = body.get("report").unwrap_or(&body);
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(report_val)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        } else if let Ok(report) = serde_json::from_value::<BenchmarkRunReport>(report_val.clone())
        {
            print_factory_benchmark_report(&report, true);
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(report_val)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        }
        return Ok(());
    }

    let overrides = LocalComposeOverrides {
        ephemeral,
        allow_local_exec,
        ..LocalComposeOverrides::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &overrides).await?;
    let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await?;
    let provider_name = resolve_provider_config(&compiled, None);
    ensure_local_provider(
        &app,
        &ctx,
        org_id,
        &provider_name,
        provider_url,
        api_format,
        api_key_env,
    )
    .await?;

    let report = app
        .open_factory
        .run_benchmark(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            BenchmarkRunRequest {
                suite: suite.to_owned(),
                provider_config: Some(provider_name),
                sandbox_mode,
                max_transitions,
                gate_answers,
            },
        )
        .await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        print_factory_benchmark_report(&report, !ephemeral);
    }
    Ok(())
}

fn print_factory_benchmark_report(report: &BenchmarkRunReport, persistent: bool) {
    println!(
        "BENCHMARK '{}' ({}) on factory '{}' ({}ms):",
        report.suite_name, report.suite_slug, report.factory_name, report.total_latency_ms
    );
    for cfg in &report.configurations {
        println!(
            "  [config={}] passed={}/{} pass_rate={:.1}% mean_score={:.2} tokens={}in/{}out latency={}ms",
            cfg.configuration_name,
            cfg.passed_tasks,
            cfg.total_tasks,
            cfg.pass_rate * 100.0,
            cfg.mean_score,
            cfg.total_input_tokens,
            cfg.total_output_tokens,
            cfg.total_latency_ms,
        );
        for t in &cfg.tasks {
            let label = match t.run_status {
                BenchmarkTaskStatus::Completed if t.passed => "PASS",
                BenchmarkTaskStatus::Completed => "FAIL",
                BenchmarkTaskStatus::Failed => "FAILED",
                BenchmarkTaskStatus::PausedOnGate => "PAUSED ON HUMAN GATE",
                BenchmarkTaskStatus::PausedOnToolApproval => "PAUSED ON WORKER",
            };
            println!(
                "    - [{label}] {} (run={}, score={:.2}) {}",
                t.task_slug, t.run_id, t.score, t.correctness_rationale
            );
            if matches!(
                t.run_status,
                BenchmarkTaskStatus::Completed | BenchmarkTaskStatus::Failed
            ) {
                continue;
            }
            if !persistent {
                println!("      Ephemeral mode discards this checkpoint on exit.");
                continue;
            }
            println!("      cobordum factory status {}", t.run_id);
            if let Some(gate) = &t.pending_gate {
                println!("      {} ({})", gate.prompt, gate.outputs);
                println!(
                    "      cobordum factory resume {} --interaction {} --answer <value>",
                    t.run_id, gate.interaction_id
                );
            }
            if let Some(control) = t.paused_tool_interaction {
                println!("      Finish the worker response first, then run");
                println!(
                    "      cobordum factory resume {} --after-tool {control}",
                    t.run_id
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_factory_trigger(
    cli: &Cli,
    factory_dir: &Path,
    provider: &str,
    event: &str,
    payload_str: Option<&str>,
    webhook: Option<&str>,
    signature: Option<&str>,
    auth_token: Option<&str>,
    webhook_secret_env: Option<&str>,
    controls: &FactoryControls,
    run_scorers: bool,
    provider_url: Option<&str>,
    api_format: Option<&str>,
    api_key_env: Option<&str>,
    imports: &[String],
    allow_local_exec: bool,
    ephemeral: bool,
    json_out: bool,
    remote: &RemoteServerArgs,
) -> DomainResult<()> {
    let (bundle, compiled) = load_and_compile_factory(factory_dir, imports)?;
    let gate_answers = controls.answers()?;
    let max_transitions = controls.max_transitions;
    let raw_body_str = payload_str.unwrap_or("{}").to_owned();
    let payload_val: serde_json::Value = serde_json::from_str(&raw_body_str)
        .map_err(|e| DomainError::validation(format!("--payload must be valid JSON: {e}")))?;
    let payload_map = payload_val
        .as_object()
        .cloned()
        .ok_or_else(|| DomainError::validation("--payload must be a JSON object"))?;
    let sandbox_mode: Option<SandboxIsolationMode> = cli.sandbox_mode.map(Into::into);

    if remote.url.is_some() {
        reject_local_only_flags_in_remote_mode(
            ephemeral,
            allow_local_exec,
            provider_url,
            api_format,
            api_key_env,
            &[],
        )?;
        if webhook_secret_env.is_some() {
            return Err(DomainError::validation(
                "local-only flag --webhook-secret-env cannot be combined with remote mode (--url)",
            ));
        }
        let (base_url, token, org, project) = require_remote_coords(remote)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| DomainError::internal(e.to_string()))?;
        let resp = client
            .post(format!(
                "{base_url}/api/v1/orgs/{org}/projects/{project}/open-factory/trigger"
            ))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "bundle": bundle,
                "provider": provider,
                "event": event,
                "payload": payload_map,
                "webhook_name": webhook,
                "auth_token": auth_token,
                "signature_header": signature,
                "raw_body": raw_body_str,
                "gate_answers": gate_answers,
                "run_scorers": run_scorers,
                "max_transitions": max_transitions,
                "sandbox_mode": sandbox_mode,
            }))
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("remote factory trigger failed: {e}")))?;
        let body = parse_remote_json_response(resp, "remote factory trigger").await?;
        let report_val = body.get("report").unwrap_or(&body);
        let report = serde_json::from_value::<AutomationTriggerReport>(report_val.clone()).ok();
        match &report {
            Some(report) if !json_out => print_factory_trigger_report(report, true),
            _ => println!(
                "{}",
                serde_json::to_string_pretty(report_val)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            ),
        }
        return report
            .as_ref()
            .map_or(Ok(()), check_factory_trigger_failures);
    }

    let webhook_secret_override = if let Some(env_var) = webhook_secret_env {
        let val = std::env::var(env_var).map_err(|_| {
            DomainError::validation(format!(
                "environment variable '{env_var}' specified by --webhook-secret-env is not set"
            ))
        })?;
        if val.trim().is_empty() {
            return Err(DomainError::validation(format!(
                "environment variable '{env_var}' specified by --webhook-secret-env is empty"
            )));
        }
        Some(val)
    } else {
        None
    };

    let overrides = LocalComposeOverrides {
        ephemeral,
        allow_local_exec,
        ..LocalComposeOverrides::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &overrides).await?;
    let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await?;
    let provider_name = resolve_provider_config(&compiled, None);
    ensure_local_provider(
        &app,
        &ctx,
        org_id,
        &provider_name,
        provider_url,
        api_format,
        api_key_env,
    )
    .await?;

    let report = app
        .open_factory
        .trigger_automations(
            &ctx,
            org_id,
            project_id,
            &compiled,
            &bundle,
            AutomationTriggerRequest {
                provider: provider.to_owned(),
                event: event.to_owned(),
                payload: payload_map,
                webhook_name: webhook.map(ToOwned::to_owned),
                auth_token: auth_token.map(ToOwned::to_owned),
                signature_header: signature.map(ToOwned::to_owned),
                raw_body: Some(raw_body_str),
                webhook_secret_override,
                provider_config: Some(provider_name),
                sandbox_mode,
                run_scorers,
                max_transitions,
                gate_answers,
            },
        )
        .await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| DomainError::internal(e.to_string()))?
        );
    } else {
        print_factory_trigger_report(&report, !ephemeral);
    }
    check_factory_trigger_failures(&report)
}

fn print_factory_trigger_report(report: &AutomationTriggerReport, persistent: bool) {
    println!(
        "TRIGGER {}/{} on factory '{}' (webhook_verified={}, matched={})",
        report.provider,
        report.event,
        report.factory_name,
        report.webhook_verified,
        report.matched_automations.len(),
    );
    for r in &report.runs {
        println!("  automation '{}':", r.automation_name);
        print_factory_run_report(&r.report, persistent);
    }
    for f in &report.failures {
        println!("  automation '{}' failed: {}", f.automation_name, f.message);
    }
}

/// The report is printed either way. The exit code still has to tell a script
/// that part of the event was not handled.
fn check_factory_trigger_failures(report: &AutomationTriggerReport) -> DomainResult<()> {
    let Some(first) = report.failures.first() else {
        return Ok(());
    };
    Err(DomainError::new(
        first.error_code,
        format!(
            "{} of {} matched automations failed",
            report.failures.len(),
            report.matched_automations.len()
        ),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_app::agent_runtime_service::{KIND_EXEC_GRANT, KIND_EXEC_RECEIPT};
    use cobordum_domain::audit::{AuditCategory, AuditOutcome};
    use cobordum_domain::error::ErrorCode;
    use cobordum_domain::permission::ToolPermissionMode;
    use cobordum_domain::sandbox_contract::{
        Capability, ExecutionIntent, ExecutionResultReceipt, SandboxContract, TaintLevel,
    };
    use cobordum_domain::secret::SecretOwnerKind;
    use cobordum_ports::event_bus::WorkerControlSignal;
    use cobordum_ports::sandbox_zone::{BrokerDecision, ContractBrokerPort as _};
    use cobordum_ports::storage::StoredResource;
    use futures::StreamExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    /// compose.yaml points at Ollama on the Docker host. Its own defaults must
    /// let that endpoint through, on that port only.
    #[test]
    fn compose_defaults_allow_exactly_the_configured_ollama_endpoint() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compose.yaml");
        let compose: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let service = &compose["services"]["cobordum"];
        let default = |name: &str| {
            service["environment"][name]
                .as_str()
                .and_then(|v| v.strip_prefix(&format!("${{{name}:-")))
                .and_then(|v| v.strip_suffix('}'))
                .unwrap()
                .to_owned()
        };
        let policy =
            SsrfPolicy::parse_allowlist(&default("COBORDUM_PRIVATE_ENDPOINT_CIDRS"), true).unwrap();
        let url = policy
            .validate_endpoint_url(&default("OLLAMA_BASE_URL"), "model_provider")
            .unwrap();
        let (host, port) = (url.host_str().unwrap(), url.port().unwrap());
        // Docker Engine, Docker Desktop (both families), Colima and OrbStack.
        for gateway in [
            "172.17.0.1",
            "192.168.65.254",
            "fdc4:f303:9324::254",
            "192.168.5.2",
            "0.250.250.254",
        ] {
            let ip = gateway.parse().unwrap();
            assert!(policy.is_resolved_ip_allowed(host, ip, port), "{gateway}");
            assert!(!policy.is_ip_allowed(ip, 80), "{gateway}");
        }
        assert!(
            policy
                .validate_endpoint_url("http://host.docker.internal:8000", "webhook")
                .is_err()
        );
        // Docker Engine on Linux defines the name only on request.
        assert_eq!(
            service["extra_hosts"][0],
            "host.docker.internal:host-gateway"
        );
    }

    #[test]
    fn cli_parses_global_server_flags_after_subcommand_and_new_options() {
        // Global server flags after `serve`
        let cli = Cli::try_parse_from([
            "cobordum",
            "serve",
            "--listen-addr",
            "127.0.0.1:8080",
            "--metrics-addr",
            "127.0.0.1:9091",
            "--public-url",
            "https://agents.example.com",
            "--log-json",
            "--log-level",
            "debug",
        ])
        .unwrap();
        assert_eq!(cli.listen_addr.to_string(), "127.0.0.1:8080");
        assert_eq!(cli.metrics_addr, "127.0.0.1:9091".parse().ok());
        assert_eq!(cli.public_url, "https://agents.example.com");
        assert!(cli.log_json);
        assert_eq!(cli.log_level, "debug");

        // `audit-verify --pqc-public-key-file`
        let audit_cli = Cli::try_parse_from([
            "cobordum",
            "audit-verify",
            "--pqc-public-key-file",
            "/tmp/pqc-pub.json",
        ])
        .unwrap();
        match audit_cli.command {
            Commands::AuditVerify {
                pqc_public_key_file,
            } => assert_eq!(
                pqc_public_key_file.as_deref(),
                Some(Path::new("/tmp/pqc-pub.json"))
            ),
            other => panic!("expected AuditVerify, got {other:?}"),
        }

        // `eval run --allow-local-exec --url ...`
        let eval_cli = Cli::try_parse_from([
            "cobordum",
            "eval",
            "run",
            "agent.yaml",
            "--suite",
            "suite.yaml",
            "--allow-local-exec",
            "--url",
            "http://127.0.0.1:8000",
            "--token",
            "cbdm_test",
            "--org",
            "org_1",
            "--project",
            "prj_1",
        ])
        .unwrap();
        match eval_cli.command {
            Commands::Eval {
                subcommand:
                    EvalCommands::Run {
                        allow_local_exec,
                        remote,
                        ..
                    },
            } => {
                assert!(allow_local_exec);
                assert_eq!(remote.url.as_deref(), Some("http://127.0.0.1:8000"));
                assert_eq!(remote.token.as_deref(), Some("cbdm_test"));
                assert_eq!(remote.org.as_deref(), Some("org_1"));
                assert_eq!(remote.project.as_deref(), Some("prj_1"));
            }
            other => panic!("expected Eval Run, got {other:?}"),
        }
    }

    #[test]
    fn remote_mode_rejects_all_conflicting_local_only_flags() {
        assert!(
            reject_local_only_flags_in_remote_mode(false, false, None, None, None, &[]).is_ok()
        );

        for (label, res) in [
            (
                "--ephemeral",
                reject_local_only_flags_in_remote_mode(true, false, None, None, None, &[]),
            ),
            (
                "--allow-local-exec",
                reject_local_only_flags_in_remote_mode(false, true, None, None, None, &[]),
            ),
            (
                "--provider-url",
                reject_local_only_flags_in_remote_mode(
                    false,
                    false,
                    Some("http://127.0.0.1:11434"),
                    None,
                    None,
                    &[],
                ),
            ),
            (
                "--api-format",
                reject_local_only_flags_in_remote_mode(
                    false,
                    false,
                    None,
                    Some("ollama-native"),
                    None,
                    &[],
                ),
            ),
            (
                "--api-key-env",
                reject_local_only_flags_in_remote_mode(
                    false,
                    false,
                    None,
                    None,
                    Some("OPENAI_API_KEY"),
                    &[],
                ),
            ),
            (
                "--memory-store",
                reject_local_only_flags_in_remote_mode(
                    false,
                    false,
                    None,
                    None,
                    None,
                    &["notes".to_owned()],
                ),
            ),
        ] {
            let err = res.expect_err("expected validation error");
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert!(
                err.message.contains(label),
                "error '{}' should mention '{label}'",
                err.message
            );
        }
    }

    #[tokio::test]
    async fn zone_a_and_zone_b_boundary_adapters_enforce_zero_privilege() {
        let cli = Cli::try_parse_from(["cobordum", "llm-worker"]).unwrap();

        // Even with allow_insecure_dev = false and zero secret KEK/skill env vars, Zone A
        // composes cleanly using a PQC signing seed (proving zero execution-secret KEK dependency!).
        let llm_secret_id = PublicId::new(IdKind::Secret);
        let exec_secret_id = PublicId::new(IdKind::Secret);
        let llm_keys_json = serde_json::json!({
            llm_secret_id.encode(): "sk-zone-a-llm-only-token",
        })
        .to_string();

        let zone_a_overrides = LocalComposeOverrides {
            ephemeral: true,
            allow_local_exec: true,
            pqc_public_key_file: None,
            allow_insecure_dev_override: Some(false),
            pqc_signing_seed_override: Some([0x42u8; 32]),
            llm_provider_keys_json_override: Some(llm_keys_json),
            ..LocalComposeOverrides::default()
        };

        // Zone A (`LlmSandbox`) forces DualSandbox + remote_exec_zone_b and denies all execution tools.
        let zone_a = compose_application(&cli, RuntimeRole::LlmSandbox, &zone_a_overrides)
            .await
            .unwrap();
        assert_eq!(
            zone_a.deps.config.sandbox_mode,
            SandboxIsolationMode::DualSandbox
        );
        assert!(zone_a.deps.config.remote_exec_zone_b);
        assert!(!zone_a.deps.config.allow_local_host_exec);
        assert!(zone_a.deps.config.skill_download_signing_key.is_empty());

        let err = zone_a
            .deps
            .machine_provider
            .check_connection(SandboxProviderKind::Docker, &serde_json::json!({}), None)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        let err = zone_a
            .deps
            .local_exec
            .run_command(PublicId::new(IdKind::Agent), "sh", "echo hi", 5)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        let err = zone_a
            .deps
            .mcp_client
            .discover_tools("https://mcp.example.com", None)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        let err = zone_a
            .deps
            .web_access
            .web_fetch("https://example.com", "markdown", 5)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // ZoneALlmOnlySecretCrypto resolves ONLY the configured LLM provider secret...
        let dummy_env = EncryptedSecretEnvelope {
            scheme: cobordum_domain::secret::SECRET_ENVELOPE_SCHEME.to_owned(),
            key_id: "cluster-kek-v1".to_owned(),
            wrapped_by: "local".to_owned(),
            payload_keys: vec!["value".to_owned()],
            encrypted_dek_b64: String::new(),
            dek_nonce_b64: String::new(),
            payload_nonce_b64: String::new(),
            ciphertext_b64: String::new(),
        };
        let llm_aad = SecretEnvelopeAad {
            schema_version: 1,
            org_id: PublicId::new(IdKind::Organization).encode(),
            secret_id: llm_secret_id.encode(),
            version_id: "ver_1".to_owned(),
            version_number: 1,
            kind: SecretKind::Generic,
            payload_keys: vec!["value".to_owned()],
        };
        let decrypted = zone_a
            .deps
            .secret_crypto
            .decrypt_payload(&llm_aad, &dummy_env)
            .unwrap();
        assert_eq!(
            decrypted.get("value").map(String::as_str),
            Some("sk-zone-a-llm-only-token")
        );

        // ...while DENYING any non-allowlisted execution secret, any non-Generic kind, and all mutations!
        let exec_aad = SecretEnvelopeAad {
            secret_id: exec_secret_id.encode(),
            ..llm_aad.clone()
        };
        assert_eq!(
            zone_a
                .deps
                .secret_crypto
                .decrypt_payload(&exec_aad, &dummy_env)
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        let aws_aad = SecretEnvelopeAad {
            kind: SecretKind::AwsCredentials,
            ..llm_aad.clone()
        };
        assert_eq!(
            zone_a
                .deps
                .secret_crypto
                .decrypt_payload(&aws_aad, &dummy_env)
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            zone_a
                .deps
                .secret_crypto
                .encrypt_payload(&llm_aad, &BTreeMap::new())
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );

        // Zone B (`ExecSandbox`) forces DualSandbox (with remote_exec_zone_b = false) and denies all LLM calls.
        let zone_b_overrides = LocalComposeOverrides {
            ephemeral: true,
            allow_local_exec: false,
            pqc_public_key_file: None,
            allow_insecure_dev_override: Some(true),
            ..LocalComposeOverrides::default()
        };
        let zone_b = compose_application(&cli, RuntimeRole::ExecSandbox, &zone_b_overrides)
            .await
            .unwrap();
        assert_eq!(
            zone_b.deps.config.sandbox_mode,
            SandboxIsolationMode::DualSandbox
        );
        assert!(!zone_b.deps.config.remote_exec_zone_b);
        let err = zone_b
            .deps
            .model_provider
            .list_models(ModelApiFormat::OllamaNative, "http://127.0.0.1:11434", None)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);
    }

    #[tokio::test]
    async fn audit_verify_fails_closed_on_postgres_explicit_disable_and_signed_checkpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("audit_verify_test.db");
        let sqlite_url = format!("sqlite://{}?mode=rwc", db_path.display());

        // 1. Postgres URL with NO key/seed MUST fail closed even before connecting!
        let pg_cli = Cli::try_parse_from([
            "cobordum",
            "--database-url",
            "postgres://user:pass@127.0.0.1:5432/cobordum",
            "audit-verify",
        ])
        .unwrap();
        let pg_err = compose_application(
            &pg_cli,
            RuntimeRole::AuditVerify,
            &LocalComposeOverrides::default(),
        )
        .await
        .expect_err("audit-verify on postgres without PQC key/seed must fail closed");
        assert_eq!(pg_err.code, ErrorCode::ValidationFailed);

        // 2. SQLite URL with explicit allow_insecure_dev = false and NO key/seed MUST fail closed!
        let sqlite_cli =
            Cli::try_parse_from(["cobordum", "--database-url", &sqlite_url, "audit-verify"])
                .unwrap();
        let disabled_err = compose_application(
            &sqlite_cli,
            RuntimeRole::AuditVerify,
            &LocalComposeOverrides {
                allow_insecure_dev_override: Some(false),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .expect_err("audit-verify with dev defaults disabled and no key/seed must fail closed");
        assert_eq!(disabled_err.code, ErrorCode::ValidationFailed);

        // 3. Seed an audit entry WITHOUT a checkpoint -> local SQLite audit-verify succeeds cleanly!
        let prod_seed = [0x77u8; 32];
        let writer = compose_application(
            &sqlite_cli,
            RuntimeRole::DevAllInOne,
            &LocalComposeOverrides {
                pqc_signing_seed_override: Some(prod_seed),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();
        writer
            .audit
            .record(
                None,
                None,
                None,
                AuditCategory::ContractBroker,
                "test.audit_entry",
                None,
                AuditOutcome::Succeeded,
                Some("test"),
                serde_json::json!({"ok": true}),
            )
            .await
            .unwrap();

        let local_no_cp = compose_application(
            &sqlite_cli,
            RuntimeRole::AuditVerify,
            &LocalComposeOverrides::default(),
        )
        .await
        .unwrap();
        let (v_no_cp, cp_none) = local_no_cp
            .audit
            .verify_and_checkpoint(false)
            .await
            .unwrap();
        assert!(v_no_cp.valid);
        assert!(cp_none.is_none());

        // 4. Now sign a PQC checkpoint into the SQLite DB -> audit-verify WITHOUT key/seed MUST fail closed!
        let (_, signed_cp) = writer.audit.verify_and_checkpoint(true).await.unwrap();
        assert!(signed_cp.is_some());
        let cp_missing_key_err = compose_application(
            &sqlite_cli,
            RuntimeRole::AuditVerify,
            &LocalComposeOverrides::default(),
        )
        .await
        .expect_err("audit-verify with signed checkpoints and no key/seed must fail closed");
        assert_eq!(cp_missing_key_err.code, ErrorCode::ValidationFailed);

        // 5. Passing --pqc-public-key-file verifies the signed checkpoint cleanly with zero private seed!
        let pk_file = tmp.path().join("pqc_pub.b64");
        std::fs::write(&pk_file, writer.deps.pqc_signer.public_key_bundle_b64()).unwrap();
        let verified_app = compose_application(
            &sqlite_cli,
            RuntimeRole::AuditVerify,
            &LocalComposeOverrides {
                pqc_public_key_file: Some(pk_file),
                allow_insecure_dev_override: Some(false),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();
        let (v_with_cp, cp_some) = verified_app
            .audit
            .verify_and_checkpoint(false)
            .await
            .unwrap();
        assert!(v_with_cp.valid);
        assert!(cp_some.is_some());
    }

    #[tokio::test]
    async fn a_development_installation_keeps_its_signer_across_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}?mode=rwc", tmp.path().join("dev.db").display());
        let cli = Cli::try_parse_from(["cobordum", "--database-url", &url, "serve"]).unwrap();
        for _ in 0..2 {
            let overrides = LocalComposeOverrides {
                allow_insecure_dev_override: Some(true),
                ..LocalComposeOverrides::default()
            };
            let app = compose_application(&cli, RuntimeRole::DevAllInOne, &overrides)
                .await
                .unwrap();
            app.audit
                .record(
                    None,
                    None,
                    None,
                    AuditCategory::ContractBroker,
                    "test.audit_entry",
                    None,
                    AuditOutcome::Succeeded,
                    Some("test"),
                    serde_json::json!({}),
                )
                .await
                .unwrap();
            let (chain, checkpoint) = app.audit.verify_and_checkpoint(true).await.unwrap();
            assert!(chain.valid, "{chain:?}");
            assert!(checkpoint.is_some());
        }
    }

    #[tokio::test]
    async fn exec_worker_drains_verified_grants_and_rejects_forged_and_contractless_grants() {
        let cli = Cli::try_parse_from(["cobordum", "exec-worker"]).unwrap();
        let app = compose_application(
            &cli,
            RuntimeRole::ExecSandbox,
            &LocalComposeOverrides {
                ephemeral: true,
                allow_local_exec: false,
                pqc_public_key_file: None,
                allow_insecure_dev_override: Some(true),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();

        let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&app).await.unwrap();
        let cfg_yaml = r#"version: v1
instruction: "Test exec-worker agent"
model:
  provider_config: local-ollama
  name: mock-model
tools:
  get_current_time:
    enabled: true
"#;
        let cfg_rec = app
            .agent_runtime
            .create_agent_config(&ctx, org_id, project_id, cfg_yaml, ConfigSourceFormat::Yaml)
            .await
            .unwrap();
        let (agent, _) = app
            .agent_runtime
            .launch_agent(
                &ctx,
                org_id,
                project_id,
                cfg_rec.id,
                None,
                Some("zone-b-target".to_owned()),
                None,
                Some(SandboxIsolationMode::DualSandbox),
                false,
            )
            .await
            .unwrap();
        let agent_id = agent.id;
        let turn_id = PublicId::new(IdKind::AgentTurn);
        let tool_call_id = PublicId::new(IdKind::ToolCall);

        let contract = SandboxContract {
            contract_id: app.deps.ids.next_uuid(),
            org_id,
            project_id,
            agent_id,
            config_id: cfg_rec.id,
            allowed_tools: BTreeSet::from(["get_current_time".to_owned()]),
            allowed_capabilities: BTreeSet::from([Capability::TimeRead]),
            allowed_machines: BTreeSet::new(),
            allowed_memory_stores_read: BTreeSet::new(),
            allowed_memory_stores_write: BTreeSet::new(),
            max_result_bytes: 51_200,
            grant_ttl_seconds: 60,
            require_human_approval_on_tainted_escalation: true,
            exec_only_secret_redactions: Vec::new(),
        };
        let intent = ExecutionIntent {
            intent_id: app.deps.ids.next_uuid(),
            tool_call_id,
            agent_id,
            turn_id,
            tool_name: "get_current_time".to_owned(),
            capability: Capability::TimeRead,
            arguments: serde_json::json!({}),
            target_machine_id: None,
            target_memory_store: None,
            taint: TaintLevel::Trusted,
            idempotency_key: "exec-worker-test-1".to_owned(),
            issued_at: app.deps.clock.now(),
        };
        let BrokerDecision::Granted(valid_grant) = app
            .contract_broker
            .evaluate_and_mint_grant(
                &contract,
                &intent,
                ToolPermissionMode::AlwaysAllow,
                false,
                0,
                0,
            )
            .await
            .unwrap()
        else {
            panic!("expected BrokerDecision::Granted");
        };

        // Forged grant with invalid PQC signature
        let mut forged_grant = valid_grant.clone();
        forged_grant.grant_id = app.deps.ids.next_uuid();
        forged_grant.hybrid_signature_b64 = "Zm9yZ2VkLXNpZ25hdHVyZQ==".to_owned();

        // Contract-less grant (MUST be rejected — never bypass SandboxContract verification!)
        let mut contractless_grant = valid_grant.clone();
        contractless_grant.grant_id = app.deps.ids.next_uuid();

        let now = app.deps.clock.now();
        let tool = StoredResource {
            id: tool_call_id.encode(),
            org_id: Some(org_id.encode()),
            project_id: Some(project_id.encode()),
            parent_id: Some(agent_id.encode()),
            kind: cobordum_app::agent_runtime_service::KIND_TOOL_CALL.to_owned(),
            name: Some(intent.tool_name.clone()),
            state: Some("running".into()),
            payload: serde_json::json!({
                "id":tool_call_id,"org_id":org_id,"project_id":project_id,"agent_id":agent_id,
                "turn_id":turn_id,"provider_call_id":"test-call","caller":"model","tool_type":"built_in",
                "name":intent.tool_name,"input":intent.arguments,"state":"running","created_at":now,
            }),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        app.deps.resources.upsert(tool.clone()).await.unwrap();
        for (grant_item, include_contract) in [
            (valid_grant.clone(), true),
            (forged_grant.clone(), true),
            (contractless_grant.clone(), false),
        ] {
            let mut payload = serde_json::json!({
                "grant": grant_item,
                "intent": intent,
                "org_id": org_id.encode(),
                "project_id": project_id.encode(),
                "agent_id": agent_id.encode(),
                "turn_id": turn_id.encode(),
                "tool_call_id": tool_call_id.encode(),
            });
            if include_contract {
                payload["contract"] = serde_json::to_value(&contract).unwrap();
            }
            let rec = StoredResource {
                id: grant_item.grant_id.to_string(),
                org_id: Some(org_id.encode()),
                project_id: Some(project_id.encode()),
                parent_id: Some(agent_id.encode()),
                kind: KIND_EXEC_GRANT.to_owned(),
                name: Some(grant_item.tool_name.clone()),
                state: Some("pending".to_owned()),
                payload,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            };
            app.deps.resources.upsert(rec).await.unwrap();
        }

        let mut control_rx = app.deps.event_bus.subscribe_control().await.unwrap();
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let mut tasks = worker::WorkerTasks::new(RuntimeRole::ExecSandbox, rx).unwrap();
        tasks.poll(&app).await;

        // Wait for WakeAgent signal published by Zone B after executing the valid grant.
        let wake = tokio::time::timeout(Duration::from_secs(5), control_rx.next())
            .await
            .expect("timed out waiting for WakeAgent")
            .expect("control stream closed");
        match wake {
            WorkerControlSignal::WakeAgent { agent_id: woken } => assert_eq!(woken, agent_id),
            other => panic!("expected WakeAgent, got {other:?}"),
        }

        for _ in 0..50 {
            let g_valid = app
                .deps
                .resources
                .get(KIND_EXEC_GRANT, &valid_grant.grant_id.to_string())
                .await
                .unwrap()
                .unwrap();
            let g_forged = app
                .deps
                .resources
                .get(KIND_EXEC_GRANT, &forged_grant.grant_id.to_string())
                .await
                .unwrap()
                .unwrap();
            let g_nocontract = app
                .deps
                .resources
                .get(KIND_EXEC_GRANT, &contractless_grant.grant_id.to_string())
                .await
                .unwrap()
                .unwrap();
            if g_valid.state.as_deref() == Some("completed")
                && g_forged.state.as_deref() == Some("rejected")
                && g_nocontract.state.as_deref() == Some("rejected")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Valid grant produced a PQC-verified ExecutionResultReceipt.
        let receipt_rec = app
            .deps
            .resources
            .get(KIND_EXEC_RECEIPT, &valid_grant.grant_id.to_string())
            .await
            .unwrap()
            .expect("expected persisted execution receipt");
        let receipt_val = receipt_rec
            .payload
            .get("receipt")
            .cloned()
            .unwrap_or(receipt_rec.payload);
        let receipt: ExecutionResultReceipt = serde_json::from_value(receipt_val).unwrap();
        assert!(receipt.succeeded);
        assert!(receipt.output_text.contains("current_time"));
        app.contract_broker
            .verify_receipt(&valid_grant, &receipt)
            .await
            .unwrap();

        // A late worker must not consume a completed tool or replace a receipt
        // that is already on disk, even with a correctly issued grant.
        for existing_receipt in [true, false] {
            let BrokerDecision::Granted(grant) = app
                .contract_broker
                .evaluate_and_mint_grant(
                    &contract,
                    &intent,
                    ToolPermissionMode::AlwaysAllow,
                    false,
                    0,
                    0,
                )
                .await
                .unwrap()
            else {
                panic!("expected grant");
            };
            let mut pending = app
                .deps
                .resources
                .get(KIND_EXEC_GRANT, &valid_grant.grant_id.to_string())
                .await
                .unwrap()
                .unwrap();
            let id = grant.grant_id.to_string();
            pending.id = id.clone();
            pending.state = Some("pending".into());
            pending.payload["grant"] = serde_json::json!(grant);
            let expected = if existing_receipt {
                let saved = StoredResource {
                    kind: KIND_EXEC_RECEIPT.to_owned(),
                    state: Some("completed".into()),
                    payload: serde_json::json!({"already_published": true}),
                    ..pending.clone()
                };
                app.deps.resources.upsert(saved.clone()).await.unwrap();
                Some(saved)
            } else {
                let mut canceled = tool.clone();
                canceled.state = Some("completed".into());
                canceled.payload["state"] = "completed".into();
                canceled.payload["outcome"] = "canceled".into();
                app.deps.resources.upsert(canceled).await.unwrap();
                None
            };
            app.deps.resources.upsert(pending).await.unwrap();
            assert!(
                app.agent_runtime
                    .execute_pending_zone_b_grant(&id)
                    .await
                    .is_err()
            );
            assert_eq!(
                app.deps
                    .resources
                    .get(KIND_EXEC_GRANT, &id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state
                    .as_deref(),
                Some("rejected")
            );
            assert_eq!(
                app.deps
                    .resources
                    .get(KIND_EXEC_RECEIPT, &id)
                    .await
                    .unwrap(),
                expected
            );
        }

        // Forged AND contract-less grants were rejected and NEVER produced receipts.
        for bad_id in [
            forged_grant.grant_id.to_string(),
            contractless_grant.grant_id.to_string(),
        ] {
            let bad_rec = app
                .deps
                .resources
                .get(KIND_EXEC_GRANT, &bad_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(bad_rec.state.as_deref(), Some("rejected"));
            assert!(
                app.deps
                    .resources
                    .get(KIND_EXEC_RECEIPT, &bad_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    struct ZoneARoundTripMock(Arc<AtomicUsize>);

    impl Respond for ZoneARoundTripMock {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let call_num = self.0.fetch_add(1, Ordering::SeqCst);
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("valid Ollama chat JSON");
            if call_num == 0 {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "model": "mock-dual-model",
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{
                            "id": "call_zone_b_1",
                            "function": {
                                "name": "get_current_time",
                                "arguments": {}
                            }
                        }]
                    },
                    "done": true,
                    "prompt_eval_count": 20,
                    "eval_count": 10
                }))
            } else {
                let tool_msg = body["messages"]
                    .as_array()
                    .and_then(|arr| arr.iter().rev().find(|m| m["role"] == "tool"))
                    .and_then(|m| m["content"].as_str())
                    .unwrap_or("");
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "model": "mock-dual-model",
                    "message": {
                        "role": "assistant",
                        "content": format!("Zone B receipt verified: {tool_msg}"),
                    },
                    "done": true,
                    "prompt_eval_count": 30,
                    "eval_count": 15
                }))
            }
        }
    }

    #[tokio::test]
    async fn zone_a_to_zone_b_full_round_trip_with_llm_only_secret_crypto() {
        let mock_server = MockServer::start().await;
        let call_counter = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .and(header("Authorization", "Bearer sk-zone-a-roundtrip-secret"))
            .respond_with(ZoneARoundTripMock(Arc::clone(&call_counter)))
            .mount(&mock_server)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("zone_a_zone_b_handoff.db");
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
        let shared_pqc_seed = [0x99u8; 32];

        // 1. Control-plane setup (creates org/project/secret/model-provider/agent-config)
        let setup_cli =
            Cli::try_parse_from(["cobordum", "--database-url", &db_url, "serve"]).unwrap();
        let setup_app = compose_application(
            &setup_cli,
            RuntimeRole::DevAllInOne,
            &LocalComposeOverrides {
                pqc_signing_seed_override: Some(shared_pqc_seed),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();
        let (ctx, org_id, project_id) = bootstrap_local_cli_workspace(&setup_app).await.unwrap();

        let mut llm_secret_payload = BTreeMap::new();
        llm_secret_payload.insert("value".to_owned(), "sk-zone-a-roundtrip-secret".to_owned());
        let llm_secret = setup_app
            .secret_skill_memory
            .create_secret(
                &ctx,
                org_id,
                "zone-a-llm-key",
                SecretKind::Generic,
                SecretOwnerKind::Org,
                None,
                llm_secret_payload,
                serde_json::json!({}),
            )
            .await
            .unwrap();
        setup_app
            .platform
            .create_model_provider_config(
                &ctx,
                org_id,
                "zone-a-ollama",
                ModelApiFormat::OllamaNative,
                ModelApiVariant::Default,
                &mock_server.uri(),
                "bearer_token",
                Some(llm_secret.id),
            )
            .await
            .unwrap();

        let cfg_yaml = r#"version: v1
instruction: "Call get_current_time and report the result."
model:
  provider_config: zone-a-ollama
  name: mock-dual-model
tools:
  get_current_time:
    enabled: true
"#;
        let cfg_rec = setup_app
            .agent_runtime
            .create_agent_config(&ctx, org_id, project_id, cfg_yaml, ConfigSourceFormat::Yaml)
            .await
            .unwrap();

        // 2. Boot Zone A (`cobordum llm-worker`) with `remote_exec_zone_b = true` and ONLY the LLM secret!
        let llm_keys_json = serde_json::json!({
            llm_secret.id.encode(): "sk-zone-a-roundtrip-secret",
        })
        .to_string();
        let zone_a_cli =
            Cli::try_parse_from(["cobordum", "--database-url", &db_url, "llm-worker"]).unwrap();
        let zone_a = compose_application(
            &zone_a_cli,
            RuntimeRole::LlmSandbox,
            &LocalComposeOverrides {
                allow_insecure_dev_override: Some(true),
                pqc_signing_seed_override: Some(shared_pqc_seed),
                llm_provider_keys_json_override: Some(llm_keys_json),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();
        assert!(zone_a.deps.config.remote_exec_zone_b);
        assert_eq!(
            zone_a.deps.config.sandbox_mode,
            SandboxIsolationMode::DualSandbox
        );

        // 3. Boot Zone B (`cobordum exec-worker`) with `ZoneBDeniedModelProvider` in background loop!
        let zone_b_cli =
            Cli::try_parse_from(["cobordum", "--database-url", &db_url, "exec-worker"]).unwrap();
        let zone_b = compose_application(
            &zone_b_cli,
            RuntimeRole::ExecSandbox,
            &LocalComposeOverrides {
                allow_insecure_dev_override: Some(true),
                pqc_signing_seed_override: Some(shared_pqc_seed),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let zone_b_handle = tokio::spawn(run_worker_loop(
            zone_b.clone(),
            RuntimeRole::ExecSandbox,
            shutdown_rx,
        ));

        // 4. Execute full turn on Zone A -> persists KIND_EXEC_GRANT -> Zone B verifies & executes
        //    -> persists PQC-signed KIND_EXEC_RECEIPT -> Zone A verifies receipt & completes turn!
        let (_, summary_opt) = zone_a
            .agent_runtime
            .launch_agent(
                &ctx,
                org_id,
                project_id,
                cfg_rec.id,
                None,
                Some("dual-sandbox-e2e".to_owned()),
                Some("What time is it?".to_owned()),
                Some(SandboxIsolationMode::DualSandbox),
                true,
            )
            .await
            .unwrap();

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), zone_b_handle)
            .await
            .expect("Zone B did not shut down in time")
            .expect("Zone B task panicked")
            .unwrap();

        let summary = summary_opt.expect("expected TurnRunSummary");
        assert!(
            summary
                .invoked_tools
                .iter()
                .any(|t| t == "get_current_time"),
            "expected get_current_time in invoked_tools: {:?}",
            summary.invoked_tools
        );
        assert!(
            summary.final_response.contains("Zone B receipt verified:")
                && summary.final_response.contains("current_time"),
            "expected Zone B tool output in final response, got: {}",
            summary.final_response
        );
        assert_eq!(call_counter.load(Ordering::SeqCst), 2);

        // Verify durable grant & receipt states + tamper-evident audit chain across both zones!
        let grants = setup_app
            .deps
            .resources
            .list(
                KIND_EXEC_GRANT,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].state.as_deref(), Some("completed"));

        let receipts = setup_app
            .deps
            .resources
            .list(
                KIND_EXEC_RECEIPT,
                Some(&org_id.encode()),
                Some(&project_id.encode()),
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].state.as_deref(), Some("completed"));

        let (verification, _) = setup_app.audit.verify_and_checkpoint(false).await.unwrap();
        assert!(verification.valid);
    }

    #[test]
    fn public_key_only_pqc_verifier_loads_all_formats_and_verifies_signatures() {
        let signer = HybridPqcSigner::generate("prod-pqc-v1").unwrap();
        let msg = b"cobordum-audit-checkpoint-v1:42:abc123";
        let sig = signer.sign_hybrid(msg).unwrap();
        let bundle = signer.public_key_bundle_b64();

        let tmp = tempfile::tempdir().unwrap();

        // Format 1: raw base64 bundle
        let raw_file = tmp.path().join("raw.b64");
        std::fs::write(&raw_file, &bundle).unwrap();
        let v1 = load_pqc_public_key_file(&raw_file, "fallback").unwrap();
        v1.verify_hybrid(msg, &sig).unwrap();
        assert_eq!(v1.sign_hybrid(msg).unwrap_err().code, ErrorCode::Forbidden);

        // Format 2: JSON from GET /api/v1/pqc/public-keys
        let api_file = tmp.path().join("api.json");
        std::fs::write(
            &api_file,
            serde_json::to_string_pretty(&serde_json::json!({
                "signature": {
                    "key_id": "prod-pqc-v1",
                    "algorithm": "Ed25519+ML-DSA-65",
                    "public_key_bundle_b64": bundle,
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let v2 = load_pqc_public_key_file(&api_file, "fallback").unwrap();
        assert_eq!(v2.key_id(), "prod-pqc-v1");
        v2.verify_hybrid(msg, &sig).unwrap();
        assert!(v2.verify_hybrid(b"tampered", &sig).is_err());
    }

    #[tokio::test]
    async fn worker_loop_shuts_down_cleanly_via_watch_channel() {
        let cli = Cli::try_parse_from(["cobordum", "worker"]).unwrap();
        let app = compose_application(
            &cli,
            RuntimeRole::UnifiedWorker,
            &LocalComposeOverrides {
                ephemeral: true,
                allow_local_exec: false,
                pqc_public_key_file: None,
                allow_insecure_dev_override: Some(true),
                ..LocalComposeOverrides::default()
            },
        )
        .await
        .unwrap();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_worker_loop(app, RuntimeRole::DevAllInOne, rx));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("worker loop did not shut down in time")
            .expect("worker task panicked");
        res.unwrap();
    }

    #[test]
    fn oidc_settings_reject_values_that_would_silently_not_apply() {
        let read = |values: &[(&str, &str)]| {
            oidc_settings(|name| {
                let found = values
                    .iter()
                    .find(|(k, _)| name.strip_prefix("COBORDUM_OIDC_") == Some(k));
                found.map(|(_, v)| (*v).to_owned())
            })
        };
        let issuer = ("ISSUER", "https://id.example.com");
        let client = ("CLIENT_ID", "cobordum");
        assert_eq!(read(&[]).unwrap(), None);
        assert_eq!(read(&[issuer]).unwrap().unwrap().sign_in, None);
        let sign_in = |more| {
            let settings = read(&[issuer, client, more]).unwrap().unwrap();
            settings.sign_in.unwrap()
        };
        let domains = sign_in(("ALLOWED_DOMAINS", "Example.com, example.org,"));
        assert_eq!(domains.allowed_domains, ["example.com", "example.org"]);
        assert!(domains.signup_enabled);
        assert!(!sign_in(("SIGNUP", "0")).signup_enabled);
        assert!(read(&[client]).is_err());
        for mistake in [
            ("SIGNUP", "no"),
            ("ALLOWED_DOMAINS", "*.example.com"),
            ("ALLOWED_DOMAINS", "@example.com"),
        ] {
            assert!(read(&[issuer, client, mistake]).is_err(), "{mistake:?}");
        }
    }
}
