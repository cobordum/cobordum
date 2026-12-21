use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_domain::machine::SandboxProviderKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionOutcome {
    pub provider_resource_id: String,
    pub sandbox_url: Option<String>,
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

    async fn provision(&self, req: ProvisionRequest) -> DomainResult<ProvisionOutcome>;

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
    async fn is_machine_connected(
        &self,
        machine_id: cobordum_domain::public_id::PublicId,
    ) -> bool;

    async fn dispatch_message(
        &self,
        machine_id: cobordum_domain::public_id::PublicId,
        msg: cobordum_domain::machine::DaemonWsMessage,
    ) -> DomainResult<()>;
}
