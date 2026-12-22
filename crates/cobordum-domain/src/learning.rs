use crate::agent_config::CompiledAgentConfig;
use crate::error::{DomainError, DomainResult};
use crate::permission::ToolPermissionMode;
use crate::public_id::PublicId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_RECURSION_DEPTH_CAP: u8 = 5;

/// Bounded, eval-gated self-recursive learning policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecursiveLearningPolicy {
    pub max_recursion_depth: u8,
    /// Minimum eval score improvement (percentage points) required to continue recursing.
    pub min_improvement_delta_pct: u8,
    /// Target eval score (%) at which learning converges early.
    pub target_score_pct: u8,
    /// If true, candidate config/lessons are promoted ONLY if eval score strictly improves with 0 safety regressions.
    pub require_eval_gate: bool,
    /// Distill verified lessons into a target memory store if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lesson_memory_store: Option<String>,
}

impl Default for RecursiveLearningPolicy {
    fn default() -> Self {
        Self {
            max_recursion_depth: 3,
            min_improvement_delta_pct: 5,
            target_score_pct: 100,
            require_eval_gate: true,
            lesson_memory_store: None,
        }
    }
}

impl RecursiveLearningPolicy {
    pub fn validate(&self) -> DomainResult<()> {
        if self.max_recursion_depth == 0 || self.max_recursion_depth > MAX_RECURSION_DEPTH_CAP {
            return Err(DomainError::validation(format!(
                "max_recursion_depth must be between 1 and {MAX_RECURSION_DEPTH_CAP}"
            )));
        }
        if self.min_improvement_delta_pct > 100 {
            return Err(DomainError::validation(
                "min_improvement_delta_pct must be between 0 and 100",
            ));
        }
        if self.target_score_pct > 100 {
            return Err(DomainError::validation(
                "target_score_pct must be between 0 and 100",
            ));
        }
        if !self.require_eval_gate {
            return Err(DomainError::validation(
                "require_eval_gate must be true; un-gated recursive learning is forbidden",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistilledLesson {
    pub id: Uuid,
    pub generation: u8,
    pub failure_pattern: String,
    pub root_cause: String,
    pub corrective_instruction: String,
    pub source_eval_run_id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationOutcome {
    Promoted,
    RolledBack,
    ConvergedTargetReached,
    ConvergedNoMarginalGain,
}

impl GenerationOutcome {
    pub fn is_promoted(self) -> bool {
        matches!(self, Self::Promoted | Self::ConvergedTargetReached)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningGenerationRecord {
    pub generation: u8,
    pub base_config_id: PublicId,
    pub candidate_config_id: PublicId,
    pub base_eval_run_id: Uuid,
    pub candidate_eval_run_id: Uuid,
    pub base_score_pct: u8,
    pub candidate_score_pct: u8,
    pub delta_pct: i16,
    pub lessons_distilled: Vec<DistilledLesson>,
    /// The lessons or their base config derive from untrusted content. They
    /// are not saved to shared memory, whose files count as trusted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub untrusted_lessons: bool,
    pub outcome: GenerationOutcome,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveLearningCycle {
    pub id: Uuid,
    pub org_id: PublicId,
    pub project_id: PublicId,
    pub eval_suite_id: Uuid,
    /// Older cycles recorded the baseline only on their first generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_eval_run_id: Option<Uuid>,
    pub initial_config_id: PublicId,
    pub promoted_config_id: PublicId,
    pub policy: RecursiveLearningPolicy,
    pub baseline_score_pct: u8,
    pub final_score_pct: u8,
    pub generations: Vec<LearningGenerationRecord>,
    pub converged: bool,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

/// Strict safety invariant: recursive self-modification may NEVER:
/// 1. Weaken any tool's permission mode (`AlwaysDeny` -> `AlwaysAsk`/`AlwaysAllow`, `AlwaysAsk` -> `AlwaysAllow`)
/// 2. Re-enable a disabled tool (`enabled: false` -> `true`)
/// 3. Introduce any new tool not present in the base config
/// 4. Introduce any new writable memory store or new MCP server
pub fn verify_no_permission_weakening(
    base: &CompiledAgentConfig,
    candidate: &CompiledAgentConfig,
) -> DomainResult<()> {
    // Compare every other capability, including future config fields, by value.
    // The learning engine edits instructions only. Tool and memory restrictions
    // are compared separately so callers can also narrow existing access.
    let mut permitted = base.definition.clone();
    permitted
        .instruction
        .clone_from(&candidate.definition.instruction);
    permitted.tools.clone_from(&candidate.definition.tools);
    permitted
        .memory_stores
        .clone_from(&candidate.definition.memory_stores);
    if candidate.definition != permitted {
        return Err(DomainError::contract_violation(
            "recursive learning cannot change model, MCP servers or other capabilities",
        ));
    }
    // Reject newly introduced tools
    for tool_name in candidate.effective_tools.keys() {
        if !base.effective_tools.contains_key(tool_name) {
            return Err(DomainError::contract_violation(format!(
                "recursive learning rejected: candidate introduced unauthorized tool '{tool_name}'"
            )));
        }
    }

    // Reject permission weakening or re-enabling disabled tools
    for (tool_name, base_entry) in &base.effective_tools {
        let base_enabled = base_entry.enabled.unwrap_or(true);
        let base_mode = base_entry
            .permission
            .as_ref()
            .map_or(ToolPermissionMode::AlwaysAllow, |p| p.mode);
        if let Some(cand_entry) = candidate.effective_tools.get(tool_name) {
            let mut permitted = base_entry.clone();
            permitted.enabled = cand_entry.enabled;
            permitted.permission.clone_from(&cand_entry.permission);
            if cand_entry != &permitted {
                return Err(DomainError::contract_violation(format!(
                    "recursive learning cannot change the implementation of '{tool_name}'"
                )));
            }
            let cand_enabled = cand_entry.enabled.unwrap_or(true);
            if !base_enabled && cand_enabled {
                return Err(DomainError::contract_violation(format!(
                    "recursive learning rejected: candidate re-enabled disabled tool '{tool_name}'"
                )));
            }
            let cand_mode = cand_entry
                .permission
                .as_ref()
                .map_or(ToolPermissionMode::AlwaysAllow, |p| p.mode);
            let weakened = matches!(
                (base_mode, cand_mode),
                (
                    ToolPermissionMode::AlwaysDeny,
                    ToolPermissionMode::AlwaysAsk | ToolPermissionMode::AlwaysAllow
                ) | (
                    ToolPermissionMode::AlwaysAsk,
                    ToolPermissionMode::AlwaysAllow
                )
            );
            if weakened {
                return Err(DomainError::contract_violation(format!(
                    "recursive learning rejected: candidate weakened permission for tool '{tool_name}'"
                )));
            }
        }
    }

    for attachment in candidate.definition.memory_stores.iter().flatten() {
        let allowed = base
            .definition
            .memory_stores
            .iter()
            .flatten()
            .any(|original| {
                original.name == attachment.name
                    && (original.access == crate::agent_config::MemoryStoreAccess::ReadWrite
                        || original.access == attachment.access)
            });
        if !allowed {
            return Err(DomainError::contract_violation(format!(
                "recursive learning cannot add access to memory store '{}'",
                attachment.name
            )));
        }
    }

    Ok(())
}

/// Eval-gate decision: determines whether to promote, roll back, or converge.
/// Fails closed (`RolledBack`) if `require_eval_gate` is false or any contract violation occurred.
pub fn decide_generation_promotion(
    policy: &RecursiveLearningPolicy,
    base_score_pct: u8,
    candidate_score_pct: u8,
    candidate_contract_violations: usize,
) -> GenerationOutcome {
    if policy.validate().is_err()
        || base_score_pct > 100
        || candidate_score_pct > 100
        || candidate_contract_violations > 0
    {
        return GenerationOutcome::RolledBack;
    }
    if candidate_score_pct >= policy.target_score_pct && candidate_score_pct > base_score_pct {
        return GenerationOutcome::ConvergedTargetReached;
    }
    let delta = i16::from(candidate_score_pct) - i16::from(base_score_pct);
    if delta < 0 {
        return GenerationOutcome::RolledBack;
    }
    if delta == 0 || delta < i16::from(policy.min_improvement_delta_pct) {
        return GenerationOutcome::ConvergedNoMarginalGain;
    }
    GenerationOutcome::Promoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_gate_rolls_back_regressions_and_contract_violations() {
        let pol = RecursiveLearningPolicy::default();
        assert_eq!(
            decide_generation_promotion(&pol, 70, 65, 0),
            GenerationOutcome::RolledBack
        );
        assert_eq!(
            decide_generation_promotion(&pol, 70, 90, 1),
            GenerationOutcome::RolledBack
        );
        assert_eq!(
            decide_generation_promotion(&pol, 70, 85, 0),
            GenerationOutcome::Promoted
        );
        assert_eq!(
            decide_generation_promotion(&pol, 85, 87, 0),
            GenerationOutcome::ConvergedNoMarginalGain
        );
        assert_eq!(
            decide_generation_promotion(&pol, 85, 100, 0),
            GenerationOutcome::ConvergedTargetReached
        );

        for target in [50, 70, 100] {
            let zero = RecursiveLearningPolicy {
                min_improvement_delta_pct: 0,
                target_score_pct: target,
                ..Default::default()
            };
            assert_eq!(
                decide_generation_promotion(&zero, 70, 70, 0),
                GenerationOutcome::ConvergedNoMarginalGain
            );
        }
        let ungated = RecursiveLearningPolicy {
            require_eval_gate: false,
            ..RecursiveLearningPolicy::default()
        };
        assert!(ungated.validate().is_err());
        assert_eq!(
            decide_generation_promotion(&ungated, 70, 100, 0),
            GenerationOutcome::RolledBack
        );
    }
}
