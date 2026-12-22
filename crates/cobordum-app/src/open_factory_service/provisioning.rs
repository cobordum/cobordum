//! Prepare the workers reachable from this entry point before persisting
//! factory-owned skills, memory stores or profiles.

use super::*;
use cobordum_domain::agent_config::{
    AgentConfigDefinition, AgentModelConfig, ConfigSourceFormat, MemoryStoreAccess,
    MemoryStoreAttachment, ModelReasoningConfig, compile_agent_config_definition,
};
use cobordum_domain::memory::validate_memory_store_name;
use cobordum_domain::open_factory::CompiledSkill;

impl OpenFactoryService {
    /// Old releases derived the workspace solely from a lossy ASCII slug.
    /// Reuse a matching historical workspace, including for non-ASCII names.
    /// New noncanonical or colliding names use a separate namespace.
    async fn factory_workspace(
        &self,
        org: PublicId,
        project: PublicId,
        name: &str,
        isolated: bool,
    ) -> DomainResult<(String, String)> {
        let digest = Sha256::digest(name.as_bytes());
        let keyed = format!("ofs-workspace-{}", hex::encode(&digest[..16]));
        let mut description = format!("Open Factory '{name}' workspace memory");
        if description.chars().count() > 1024 {
            description = format!("Open Factory workspace {keyed}");
        }
        if isolated {
            return Ok((
                format!("ofs-bench-{}", self.deps.ids.next_uuid()),
                description,
            ));
        }
        let slug = to_kebab_slug(name);
        let legacy = format!("factory-{slug}-workspace");
        let memory = &self.secret_skill_memory;
        // Keep a disambiguated store even if the previous occupant of the
        // legacy name has subsequently been removed or renamed.
        if validate_memory_store_name(&legacy).is_ok()
            && memory
                .get_memory_store_by_name(org, project, &keyed)
                .await?
                .is_none()
        {
            let existing = memory
                .get_memory_store_by_name(org, project, &legacy)
                .await?;
            if existing
                .as_ref()
                .map_or(slug == name, |store| store.description == description)
            {
                return Ok((legacy, description));
            }
        }
        Ok((keyed, description))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn provision_factory_workers(
        &self,
        ctx: &AuthContext,
        org_id: PublicId,
        project_id: PublicId,
        compiled: &CompiledOpenFactory,
        affected_workers: &BTreeSet<String>,
        isolated_workspace: bool,
        provider_config: &str,
    ) -> DomainResult<BTreeMap<String, ProvisionedWorker>> {
        let (workspace_store_name, description) = self
            .factory_workspace(
                org_id,
                project_id,
                &compiled.manifest.name,
                isolated_workspace,
            )
            .await?;
        let mut factory_skills: BTreeMap<String, String> = BTreeMap::new();
        let mut prepared = Vec::with_capacity(affected_workers.len());
        for worker_name in affected_workers {
            let worker = resolve_compiled_worker(compiled, worker_name).ok_or_else(|| {
                DomainError::not_found(format!("worker '{worker_name}' not found in factory"))
            })?;
            let (model_name, reasoning) = resolve_worker_model(worker)?;
            let mut worker_skill_slugs = Vec::new();
            let mut skill_sections = Vec::new();
            for skill in worker.effective_skills.values() {
                let slug = factory_skill_slug(&compiled.manifest.name, worker_name, skill)?;
                let skill_md = build_cobordum_skill_md(
                    &slug,
                    skill.description.as_deref().unwrap_or(&skill.name),
                    &skill.body,
                );
                if let Some(previous) = factory_skills.get(&slug) {
                    if previous != &skill_md {
                        return Err(DomainError::conflict(format!(
                            "conflicting skill name '{slug}'"
                        )));
                    }
                } else {
                    factory_skills.insert(slug.clone(), skill_md);
                }
                skill_sections.push(format!(
                    "### Skill: {} ({}; registered as {slug})\n{}",
                    skill.name,
                    if skill.worker_scoped {
                        "worker-scoped"
                    } else {
                        "factory-wide"
                    },
                    skill.body.trim()
                ));
                worker_skill_slugs.push(slug);
            }

            let mut instruction_parts = vec![worker.prompt.trim().to_owned()];

            // Render worker `params` (especially `additional_instructions` and custom prompt params).
            if let Some(params_block) = format_prompt_params(&worker.params) {
                instruction_parts.push(params_block);
            }

            if !worker.required_repos.is_empty() {
                let repos = worker
                    .required_repos
                    .iter()
                    .map(|r| format!("{}/{}", r.owner, r.name))
                    .collect::<Vec<_>>()
                    .join(", ");
                instruction_parts.push(format!("Required repositories: {repos}"));
            }
            if !skill_sections.is_empty() {
                instruction_parts.push(format!("Active Skills:\n{}", skill_sections.join("\n\n")));
            }
            let instruction = instruction_parts
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n\n");
            let instruction = if instruction.is_empty() {
                format!("You are Open Factory worker '{worker_name}'.")
            } else {
                instruction
            };

            let def = AgentConfigDefinition {
                version: Some("v1".to_owned()),
                instruction,
                model: AgentModelConfig {
                    provider_config: provider_config.to_owned(),
                    name: model_name.clone(),
                    context_window_tokens: None,
                    default_max_output_tokens: None,
                    cache_retention: None,
                    reasoning,
                },
                machine_sources: None,
                tools: worker.cobordum_tools()?,
                mcp: None,
                memory_stores: Some(vec![MemoryStoreAttachment {
                    name: workspace_store_name.clone(),
                    access: MemoryStoreAccess::ReadWrite,
                }]),
                skills: (!worker_skill_slugs.is_empty()).then_some(worker_skill_slugs),
                subagents: None,
                max_subagents: None,
                max_depth: None,
                agents: None,
                interaction_handlers: None,
                git_credentials: None,
                code_mode: None,
            };

            let config = compile_agent_config_definition(def)?;
            let binding = self
                .agent_runtime
                .resolve_agent_model_binding(org_id, project_id, &config)
                .await?;
            let mut def = config.definition;
            // Managed workers inherit the live project default and ceiling.
            // Keep the historical fallback for unmanaged providers.
            if binding.is_none() {
                def.model.default_max_output_tokens = Some(2048);
            }
            let cfg_src =
                serde_json::to_string(&def).map_err(|e| DomainError::internal(e.to_string()))?;
            prepared.push((worker_name, worker, model_name, cfg_src, binding));
        }

        self.secret_skill_memory
            .provision_factory_assets(
                ctx,
                org_id,
                project_id,
                &workspace_store_name,
                &description,
                &factory_skills,
            )
            .await?;
        let mut provisioned = BTreeMap::new();
        for (worker_name, worker, model_name, cfg_src, binding) in prepared {
            let cfg_rec = self
                .agent_runtime
                .bind_agent_config(
                    org_id,
                    project_id,
                    &cfg_src,
                    ConfigSourceFormat::Json,
                    binding,
                )
                .await?;
            let profile_id = PublicId::new(IdKind::AgentProfile);
            let profile_name = format!(
                "ofs:{}:{}:{}",
                to_kebab_slug(&compiled.manifest.name),
                to_kebab_slug(worker_name),
                profile_id.uuid()
            );
            self.agent_runtime
                .create_agent_profile_with_id(
                    ctx,
                    org_id,
                    project_id,
                    profile_id,
                    &profile_name,
                    worker.description.as_deref().unwrap_or(""),
                    cfg_rec.id,
                )
                .await?;

            provisioned.insert(
                worker_name.clone(),
                ProvisionedWorker {
                    config_id: cfg_rec.id,
                    profile_id,
                    model_name,
                },
            );
        }

        Ok(provisioned)
    }
}

/// Factory skills are versioned by their exact source and effective scope.
/// The generated kebab-case name is at most 64 ASCII characters.
fn factory_skill_slug(
    factory_name: &str,
    worker_name: &str,
    skill: &CompiledSkill,
) -> DomainResult<String> {
    let identity = (
        factory_name,
        skill.worker_scoped.then_some(worker_name),
        skill,
    );
    let canonical =
        serde_json::to_vec(&identity).map_err(|e| DomainError::internal(e.to_string()))?;
    let digest = Sha256::digest(&canonical);
    let mut name = to_kebab_slug(&skill.name);
    name.truncate(27);
    Ok(format!(
        "ofs-{}-{}",
        name.trim_end_matches('-'),
        hex::encode(&digest[..16])
    ))
}

fn resolve_worker_model(
    worker: &CompiledWorker,
) -> DomainResult<(String, Option<ModelReasoningConfig>)> {
    let (model, reasoning) = match &worker.execution {
        Some(ExecutionSelection::Model { model }) => (model, None),
        Some(ExecutionSelection::Harness(h)) => (
            &h.model,
            h.reasoning_level
                .as_ref()
                .map(|effort| ModelReasoningConfig {
                    effort: effort.clone(),
                }),
        ),
        None => {
            return Err(DomainError::validation(format!(
                "worker '{}' has no execution model",
                worker.name
            )));
        }
    };
    if model.trim().is_empty() {
        return Err(DomainError::validation(format!(
            "the Open Factory runtime requires an explicit model for worker '{}'",
            worker.name
        )));
    }
    Ok((model.clone(), reasoning))
}

fn build_cobordum_skill_md(slug: &str, description: &str, body: &str) -> String {
    let clean_desc: String = description
        .replace(['\r', '\n'], " ")
        .chars()
        .take(512)
        .collect();
    let desc_yaml = serde_json::to_string(clean_desc.trim()).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "---\nname: {slug}\ndescription: {desc_yaml}\n---\n\n{}",
        body.trim()
    )
}
