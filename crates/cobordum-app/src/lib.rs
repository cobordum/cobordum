//! Clean Architecture Application Services (Use Cases).
//!
//! Strict Dependency Rule: depends ONLY on `cobordum-domain` and `cobordum-ports`.

pub mod agent_runtime_service;
pub mod audit_service;
pub mod auth_org_service;
pub mod context;
pub mod contract_broker;
pub mod eval_learning_service;
pub mod open_factory_service;
pub mod platform_service;
pub mod secret_skill_memory_service;
pub mod swarm_service;

use crate::agent_runtime_service::AgentRuntimeService;
use crate::audit_service::AuditService;
use crate::auth_org_service::AuthOrgService;
use crate::context::AppDeps;
use crate::contract_broker::ContractBrokerService;
use crate::eval_learning_service::EvalLearningService;
use crate::open_factory_service::OpenFactoryService;
use crate::platform_service::PlatformService;
use crate::secret_skill_memory_service::SecretSkillMemoryService;
use crate::swarm_service::SwarmService;
use std::sync::Arc;

/// Facade bundling all Clean Architecture application services for driving adapters (HTTP, CLI, MCP).
#[derive(Clone)]
pub struct Application {
    pub deps: Arc<AppDeps>,
    pub audit: AuditService,
    pub auth_org: AuthOrgService,
    pub secret_skill_memory: SecretSkillMemoryService,
    pub contract_broker: ContractBrokerService,
    pub agent_runtime: AgentRuntimeService,
    pub eval_learning: EvalLearningService,
    pub platform: PlatformService,
    pub swarm: SwarmService,
    pub open_factory: OpenFactoryService,
}

impl std::fmt::Debug for Application {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Application")
            .field("sandbox_mode", &self.deps.config.sandbox_mode)
            .finish()
    }
}

impl Application {
    pub fn new(deps: Arc<AppDeps>) -> Self {
        let audit = AuditService::new(Arc::clone(&deps));
        let auth_org = AuthOrgService::new(Arc::clone(&deps), audit.clone());
        let secret_skill_memory = SecretSkillMemoryService::new(Arc::clone(&deps), audit.clone());
        let contract_broker = ContractBrokerService::new(Arc::clone(&deps), audit.clone());
        let agent_runtime = AgentRuntimeService::new(
            Arc::clone(&deps),
            audit.clone(),
            contract_broker.clone(),
            secret_skill_memory.clone(),
        );
        let eval_learning = EvalLearningService::new(
            Arc::clone(&deps),
            audit.clone(),
            agent_runtime.clone(),
            secret_skill_memory.clone(),
        );
        let platform = PlatformService::new(
            Arc::clone(&deps),
            audit.clone(),
            agent_runtime.clone(),
            secret_skill_memory.clone(),
            auth_org.clone(),
        );
        let swarm = SwarmService::new(
            Arc::clone(&deps),
            audit.clone(),
            agent_runtime.clone(),
            secret_skill_memory.clone(),
            platform.clone(),
        );
        let open_factory = OpenFactoryService::new(
            Arc::clone(&deps),
            audit.clone(),
            agent_runtime.clone(),
            secret_skill_memory.clone(),
            platform.clone(),
        );
        Self {
            deps,
            audit,
            auth_org,
            secret_skill_memory,
            contract_broker,
            agent_runtime,
            eval_learning,
            platform,
            swarm,
            open_factory,
        }
    }
}
