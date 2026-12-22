use cobordum_domain::guardrails::GuardrailPolicy;
use cobordum_domain::sandbox_contract::SandboxIsolationMode;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::clock::{ClockPort, IdGeneratorPort};
use cobordum_ports::crypto::{PasswordHasherPort, PqcKemPort, PqcSignerPort, SecretEnvelopePort};
use cobordum_ports::event_bus::EventBusPort;
use cobordum_ports::identity_provider::IdentityProviderPort;
use cobordum_ports::machine_provider::{LocalExecPort, MachinePoolProviderPort};
use cobordum_ports::mcp::{McpClientPort, McpRegistryPort};
use cobordum_ports::model_provider::ModelProviderPort;
use cobordum_ports::observability::{
    EmailPort, MetricsPort, OtelDeliveryPort, WebhookDeliveryPort,
};
use cobordum_ports::rate_limit::RateLimiterPort;
use cobordum_ports::storage::{
    AgentEventStorePort, AuditLogPort, BlobStorePort, ClusterHealthPort, MemoryFileStorePort,
    ResourceStorePort,
};
use cobordum_ports::web_access::WebAccessPort;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcSettings {
    pub issuer: String,
    /// Shown to people who choose how to sign in.
    pub name: String,
    /// Without it, the issuer is only advertised to other clients.
    pub sign_in: Option<OidcSignIn>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcSignIn {
    pub client_id: String,
    /// Lowercase email domains. Empty permits every user of the provider.
    pub allowed_domains: Vec<String>,
    /// Create an account for a user who has none.
    pub signup_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub public_url: String,
    pub public_api_url: String,
    pub allow_insecure_dev_defaults: bool,
    pub docker_pools_enabled: bool,
    pub signup_enabled: bool,
    pub password_reset_enabled: bool,
    pub oidc: Option<OidcSettings>,
    pub sandbox_mode: SandboxIsolationMode,
    pub default_guardrails: GuardrailPolicy,
    pub ssrf_policy: SsrfPolicy,
    pub skill_download_signing_key: Vec<u8>,
    pub daemon_release_url: String,
    pub ollama_base_url: String,
    /// Explicitly gates host-process `run_command` fallback (false in production; use `cobordum-daemon`).
    pub allow_local_host_exec: bool,
    /// When true in DualSandbox mode, Zone A persists PQC-signed ExecutionGrants for an external
    /// Zone B `exec-worker` to execute and return signed ExecutionResultReceipts.
    pub remote_exec_zone_b: bool,
    /// Long-lived roles hand asynchronous turns to the worker queue. Only a
    /// process with a model-capable poller may consume a new turn there.
    pub queue_only_async: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            public_url: "http://localhost:8000".to_owned(),
            public_api_url: "http://localhost:8000/api/v1".to_owned(),
            allow_insecure_dev_defaults: true,
            docker_pools_enabled: false,
            signup_enabled: true,
            password_reset_enabled: true,
            oidc: None,
            sandbox_mode: SandboxIsolationMode::Direct,
            default_guardrails: GuardrailPolicy::default(),
            ssrf_policy: SsrfPolicy {
                allowlist: Vec::new(),
                allow_loopback: true,
            },
            skill_download_signing_key: b"cobordum-dev-skill-signing-key-32b!".to_vec(),
            daemon_release_url: "https://github.com/cobordum/cobordum/releases/latest/download"
                .to_owned(),
            ollama_base_url: "http://127.0.0.1:11434".to_owned(),
            allow_local_host_exec: false,
            remote_exec_zone_b: false,
            queue_only_async: false,
        }
    }
}

/// Pure port-injected dependency container (Dependency Inversion Principle).
pub struct AppDeps {
    pub config: AppConfig,
    pub clock: Arc<dyn ClockPort>,
    pub ids: Arc<dyn IdGeneratorPort>,
    pub resources: Arc<dyn ResourceStorePort>,
    pub events: Arc<dyn AgentEventStorePort>,
    pub blobs: Arc<dyn BlobStorePort>,
    pub memory_files: Arc<dyn MemoryFileStorePort>,
    pub audit_log: Arc<dyn AuditLogPort>,
    pub health: Arc<dyn ClusterHealthPort>,
    pub event_bus: Arc<dyn EventBusPort>,
    pub rate_limiter: Arc<dyn RateLimiterPort>,
    pub pqc_signer: Arc<dyn PqcSignerPort>,
    pub pqc_kem: Arc<dyn PqcKemPort>,
    pub secret_crypto: Arc<dyn SecretEnvelopePort>,
    pub password_hasher: Arc<dyn PasswordHasherPort>,
    pub identity_provider: Option<Arc<dyn IdentityProviderPort>>,
    pub model_provider: Arc<dyn ModelProviderPort>,
    pub machine_provider: Arc<dyn MachinePoolProviderPort>,
    pub local_exec: Arc<dyn LocalExecPort>,
    pub mcp_client: Arc<dyn McpClientPort>,
    pub mcp_registry: Arc<dyn McpRegistryPort>,
    pub web_access: Arc<dyn WebAccessPort>,
    pub metrics: Arc<dyn MetricsPort>,
    pub email: Arc<dyn EmailPort>,
    pub webhook_delivery: Arc<dyn WebhookDeliveryPort>,
    pub otel_delivery: Arc<dyn OtelDeliveryPort>,
}

impl std::fmt::Debug for AppDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppDeps")
            .field("config", &self.config)
            .finish()
    }
}
