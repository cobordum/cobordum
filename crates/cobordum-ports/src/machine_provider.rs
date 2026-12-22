use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::machine::SandboxProviderKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
pub struct ProvisionRequest {
    pub installation_id: Uuid,
    pub machine_id: Uuid,
    pub allocation_name: String,
    pub provider: SandboxProviderKind,
    pub provider_config: serde_json::Value,
    pub credentials: Option<serde_json::Value>,
    pub cpu: u32,
    pub memory_mb: u32,
    pub daemon_token: String,
    pub control_plane_url: String,
    pub env: Vec<(String, String)>,
}

// Credentials, endpoint configuration and environment variables may all
// carry secrets. Keep them out of provider diagnostics, including Debug.
impl std::fmt::Debug for ProvisionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionRequest")
            .field("installation_id", &self.installation_id)
            .field("machine_id", &self.machine_id)
            .field("provider", &self.provider)
            .field("cpu", &self.cpu)
            .field("memory_mb", &self.memory_mb)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionOutcome {
    pub provider_resource_id: String,
    pub sandbox_url: Option<String>,
}

/// Failed allocations can still own a confirmed provider resource. The
/// caller must retain that exact identifier for cleanup if rollback failed.
#[derive(Debug)]
pub struct ProvisionError {
    pub error: DomainError,
    pub pending_cleanup: Option<String>,
}

impl From<DomainError> for ProvisionError {
    fn from(error: DomainError) -> Self {
        Self {
            error,
            pending_cleanup: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderRuntimeState {
    Running,
    Inactive,
    Transitional,
    Terminated,
    Unknown,
}

#[async_trait]
pub trait MachinePoolProviderPort: Send + Sync {
    async fn check_connection(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
    ) -> DomainResult<()>;

    async fn provision(&self, req: ProvisionRequest) -> Result<ProvisionOutcome, ProvisionError>;

    async fn delete(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
    ) -> DomainResult<()>;

    async fn wake(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
        sandbox_url: Option<&str>,
    ) -> DomainResult<()>;

    async fn observe_runtime(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
    ) -> DomainResult<ProviderRuntimeState>;
}

/// Driven port for optional isolated local shell execution (dev/single-node fallback when gated).
/// Keeps `cobordum-app` 100% free of direct OS process/filesystem/env calls.
#[async_trait]
pub trait LocalExecPort: Send + Sync {
    async fn run_command(
        &self,
        agent_id: cobordum_domain::public_id::PublicId,
        shell: &str,
        command: &str,
        timeout_secs: u64,
    ) -> DomainResult<(i32, String)>;

    async fn run_command_with_cwd(
        &self,
        agent_id: cobordum_domain::public_id::PublicId,
        shell: &str,
        command: &str,
        _cwd: Option<&str>,
        timeout_seconds: u64,
    ) -> DomainResult<(i32, String)> {
        self.run_command(agent_id, shell, command, timeout_seconds)
            .await
    }
}

/// Driven port for dispatching real-time WebSocket wire messages to connected machine daemons.
#[async_trait]
pub trait DaemonDispatchPort: Send + Sync {
    /// Queue a message only for the exact session that owns this process.
    /// A disconnected or replaced session must fail without rerouting.
    async fn dispatch_message(
        &self,
        machine_id: cobordum_domain::public_id::PublicId,
        runtime_id: cobordum_domain::public_id::PublicId,
        msg: cobordum_domain::machine::DaemonWsMessage,
    ) -> DomainResult<()>;
}
