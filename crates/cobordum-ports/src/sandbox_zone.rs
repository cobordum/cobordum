use crate::model_provider::{ModelInvokeRequest, ModelInvokeResponse};
use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_domain::permission::ToolPermissionMode;
use cobordum_domain::sandbox_contract::{
    ExecutionGrant, ExecutionIntent, ExecutionResultReceipt, SandboxContract,
};

/// Zone A: Isolated LLM Reasoning Sandbox.
/// Has access ONLY to configured model providers; zero machine/shell/exec-secret access.
#[async_trait]
pub trait LlmSandboxPort: Send + Sync {
    async fn reason(&self, req: ModelInvokeRequest) -> DomainResult<ModelInvokeResponse>;
}

/// Contract Broker / Policy Gate sitting between LLM Sandbox and Execution Sandbox.
/// Evaluates SandboxContract + Guardrails + Permission Lattice, mints PQC-signed ExecutionGrant.
#[async_trait]
pub trait ContractBrokerPort: Send + Sync {
    async fn authorize_intent(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        permission_mode: ToolPermissionMode,
        human_approved: bool,
    ) -> DomainResult<BrokerDecision>;

    /// Evaluates an `ExecutionIntent` with live per-turn loop-breaker counters
    /// (`tool_calls_in_turn`, `consecutive_errors`).
    async fn authorize_intent_with_counters(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        permission_mode: ToolPermissionMode,
        human_approved: bool,
        _tool_calls_in_turn: u32,
        _consecutive_errors: u32,
    ) -> DomainResult<BrokerDecision> {
        self.authorize_intent(contract, intent, permission_mode, human_approved)
            .await
    }

    async fn verify_receipt(
        &self,
        grant: &ExecutionGrant,
        receipt: &ExecutionResultReceipt,
    ) -> DomainResult<()>;
}

#[derive(Debug, Clone)]
pub enum BrokerDecision {
    Granted(ExecutionGrant),
    RequireHumanApproval { reason: String },
    Denied { reason: String },
}

/// Zone B: Isolated Tool Execution Sandbox.
/// Verifies PQC-signed ExecutionGrant before executing any tool/command/file action.
#[async_trait]
pub trait ExecSandboxPort: Send + Sync {
    async fn execute_with_grant(
        &self,
        contract: &SandboxContract,
        intent: &ExecutionIntent,
        grant: &ExecutionGrant,
    ) -> DomainResult<ExecutionResultReceipt>;
}
