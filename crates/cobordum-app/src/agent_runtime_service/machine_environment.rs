//! Resolve names and values outside the write transaction. Confirm the
//! selected revisions and project access again before admitting any work.
use super::*;
use cobordum_domain::agent_config::MachineSourceConfig;
use cobordum_domain::machine::{MachineDefaults, apply_overlay};
use cobordum_domain::secret::{SecretKind, SecretMetadata};
use cobordum_ports::storage::ResourceWritePort;

// Never derive Debug or Serialize for these ephemeral secret values.
pub(super) struct MachineEnvironment {
    pub(super) values: BTreeMap<String, String>,
    pub(super) cwd: Option<String>,
    secrets: Vec<(String, SecretMetadata)>,
}

impl MachineEnvironment {
    pub(super) async fn validate(
        &self,
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
    ) -> DomainResult<()> {
        for (reference, expected) in &self.secrets {
            let current = SecretSkillMemoryService::config_secret(
                tx,
                agent.org_id,
                agent.project_id,
                reference,
            )
            .await?;
            if &current != expected {
                return Err(DomainError::conflict(
                    "machine environment secret changed during admission",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn contains_secrets(&self) -> bool {
        !self.secrets.is_empty()
    }
}

impl AgentRuntimeService {
    pub(super) async fn machine_environment(
        &self,
        agent: &AgentRecord,
        defaults: &MachineDefaults,
        source: Option<&MachineSourceConfig>,
        process_offer: bool,
    ) -> DomainResult<MachineEnvironment> {
        let mut defaults = defaults.clone();
        let mut references: BTreeMap<_, _> = defaults
            .secret_env
            .iter()
            .map(|(k, id)| (k.clone(), id.encode()))
            .collect();
        if let Some(source) = source {
            if let Some(cwd) = &source.cwd {
                defaults.cwd = cwd.clone();
            }
            apply_overlay(&mut defaults.env, &source.env_overlay);
            apply_overlay(&mut references, &source.secret_env_overlay);
        }
        let mut secrets = Vec::new();
        defaults.secret_env.clear();
        for (key, reference) in references {
            let id = match PublicId::parse(IdKind::Secret, &reference) {
                Ok(id) => id,
                Err(_) => {
                    self.secret_skill_memory
                        .find_project_accessible_secret_by_name(
                            agent.org_id,
                            agent.project_id,
                            &reference,
                        )
                        .await?
                        .ok_or_else(|| {
                            DomainError::not_found("machine environment secret unavailable")
                        })?
                        .id
                }
            };
            let meta = self
                .secret_skill_memory
                .verify_project_secret_access(agent.org_id, agent.project_id, id)
                .await?;
            if meta.kind != SecretKind::Generic {
                return Err(DomainError::validation(
                    "machine environments require generic secrets",
                ));
            }
            defaults.secret_env.insert(key, id);
            secrets.push((reference, meta));
        }
        defaults.validate()?;
        let mut values = defaults.env;
        for (key, id) in defaults.secret_env.into_iter().filter(|_| process_offer) {
            let value = self
                .secret_skill_memory
                .decrypt_project_accessible_secret(agent.org_id, agent.project_id, id)
                .await?
                .remove("value")
                .filter(|s| !s.contains('\0'))
                .ok_or_else(|| {
                    DomainError::validation("machine secret is not a valid environment value")
                })?;
            values.insert(key, value);
        }
        Ok(MachineEnvironment {
            values,
            cwd: (!defaults.cwd.is_empty()).then_some(defaults.cwd),
            secrets,
        })
    }
}
