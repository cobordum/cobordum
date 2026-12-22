//! Machine MCP tools use the same commands and field validation as HTTP.
use super::machine_pools::{LEGACY_POOL_KEYS, POOL_ALIASES, fields, required_pool_fields};
use super::*;
use serde_json::{Value, json};

fn limits(grant: bool, patch: bool) -> Value {
    let mut props = json!({
        "description":{"type":"string"},
        "metadata":{"type":"object","additionalProperties":{"type":"string"}},
        "default_cwd":{"type":"string"}
    });
    let overlay = if grant { "_overlay" } else { "" };
    for group in ["env", "secret_env", "provider_options"] {
        let entry = match (group, grant) {
            ("provider_options", _) => json!({}),
            ("secret_env", true) => json!({"type":"null"}),
            (_, true) => json!({"type":["string","null"]}),
            _ => json!({"type":"string"}),
        };
        props[format!("default_machine_{group}{overlay}")] =
            json!({"type":"object","additionalProperties":entry});
    }
    if !grant {
        props["default_machine_secret_env"]["maxProperties"] = json!(0);
    }
    for key in [
        "max_total_machines",
        "max_total_cpu",
        "max_total_memory_mb",
        "default_machine_cpu",
        "default_machine_memory_mb",
        "min_machine_cpu",
        "min_machine_memory_mb",
        "max_machine_cpu",
        "max_machine_memory_mb",
        "max_machines",
        "max_cpu",
        "max_memory_mb",
        "default_cpu",
        "default_memory_mb",
        "delete_after_idle_minutes",
    ] {
        let minimum = if key.starts_with("default_")
            || matches!(
                key,
                "max_machine_cpu" | "max_machine_memory_mb" | "max_cpu" | "max_memory_mb"
            ) {
            1
        } else {
            0
        };
        let ty = if patch && (grant || !matches!(key, "max_total_machines" | "max_machines")) {
            json!(["integer", "null"])
        } else {
            json!("integer")
        };
        props[key] = json!({"type":ty,"minimum":minimum,"maximum":i32::MAX});
    }
    if grant {
        props["delete_after_idle_minutes"]["not"] =
            json!({"type":"integer","minimum":1,"maximum":4});
        props["enabled"] = json!({"type":"boolean"});
    } else {
        props["delete_after_idle_minutes"]["minimum"] = json!(5);
        props["name"] = json!({"type":"string"});
        props["runtime_protection_enabled"] = json!({"type":"boolean"});
        props["provider_config"] = json!({"type":"object"});
        props["provider_auth_secret_id"] = json!({"type":"string"});
    }
    props
}

pub(super) fn schema(name: &str) -> Value {
    let grant = name.starts_with("grant_");
    let mut required = if grant {
        vec!["org_id", "project_id"]
    } else {
        vec!["org_id"]
    };
    let mut properties = match name {
        "grant_pools_add" => limits(true, false),
        "grant_pools_edit" => {
            json!({"settings":{"type":"object","minProperties":1,"additionalProperties":false,"properties":limits(true,true)}})
        }
        "grant_machines_add" => {
            json!({"description":{"type":"string"},"notes":{"type":"string"},"metadata":{"type":"object"}})
        }
        "pools_create" | "pools_update" => limits(false, name == "pools_update"),
        "machines_create" | "machines_update" => json!({
            "name":{"type":"string"},"description":{"type":"string"},"cwd":{"type":"string"},
            "env":{"type":"object","additionalProperties":{"type":"string"}},
            "secret_env":{"type":"object","additionalProperties":{"type":"string"}},
            "metadata":{"type":"object"}
        }),
        _ => json!({}),
    };
    match name {
        "machines_create" => {
            properties["display_name"] = json!({"type":"string"});
            properties["token_name"] = json!({"type":"string"});
            properties["project_ids"] =
                json!({"type":"array","maxItems":100,"uniqueItems":true,"items":{"type":"string"}});
        }
        "pools_create" => {
            required.extend(["name", "provider"]);
            properties["provider"] = json!({"type":"string","enum":SandboxProviderKind::ALL});
        }
        "machines_get" | "machines_update" | "machines_delete" | "grant_machines_add" => {
            required.push("machine_id")
        }
        "pools_get" | "pools_update" | "pools_delete" | "grant_pools_add" => {
            required.push("machine_pool_id")
        }
        "grant_machines_delete" | "grant_pools_get" | "grant_pools_delete" => {
            required.push("grant_id")
        }
        "grant_pools_edit" => required.extend(["grant_id", "settings"]),
        _ => {}
    }
    for key in required.iter().filter(|k| k.ends_with("_id")) {
        properties[*key] = json!({"type":"string"});
    }
    let mut schema = json!({"type":"object","required":required,"additionalProperties":false,"properties":properties});
    if name == "machines_create" {
        schema["oneOf"] = json!([{"required":["name"]},{"required":["display_name"]}]);
    }
    if name == "pools_create" {
        describe_pool_creation(&mut schema);
    }
    schema
}

fn describe_pool_creation(schema: &mut Value) {
    // Legacy minimal definitions get default limits. As soon as a caller
    // specifies pool settings, the provider determines the required limits.
    let mut minimal = json!({"org_id":{}, "provider":{}});
    for &key in LEGACY_POOL_KEYS {
        minimal[key] = json!({});
    }
    schema["if"] = json!({"not":{"properties":minimal,"additionalProperties":false}});
    let mut groups = BTreeMap::new();
    for provider in SandboxProviderKind::ALL {
        groups
            .entry(required_pool_fields(provider))
            .or_insert_with(Vec::new)
            .push(provider);
    }
    let mut choices = Vec::new();
    for (fields, providers) in groups {
        let mut required = Vec::new();
        let mut rules = Vec::new();
        for field in fields {
            if let Some((alias, _)) = POOL_ALIASES.iter().find(|(_, key)| *key == field) {
                rules.push(json!({"oneOf":[{"required":[field]},{"required":[alias]}]}));
            } else {
                required.push(field);
            }
        }
        if providers.contains(&SandboxProviderKind::Blaxel) {
            for key in [
                "max_total_cpu",
                "default_machine_cpu",
                "min_machine_cpu",
                "max_machine_cpu",
                "max_cpu",
                "default_cpu",
            ] {
                rules.push(json!({"not":{"required":[key]}}));
            }
        }
        choices.push(
            json!({"properties":{"provider":{"enum":providers}},"required":required,"allOf":rules}),
        );
    }
    schema["then"] = json!({"oneOf":choices});
}

impl PlatformService {
    pub(super) async fn machine_tool(
        &self,
        ctx: &AuthContext,
        name: &str,
        args: &Value,
    ) -> DomainResult<Value> {
        let mut body = fields(args)?;
        let schema = schema(name);
        if let Some(key) = body.keys().find(|k| schema["properties"].get(*k).is_none()) {
            return Err(DomainError::validation(format!(
                "unknown {name} field '{key}'"
            )));
        }
        let mut id = |key: &str, kind| {
            let value = body
                .remove(key)
                .ok_or_else(|| DomainError::validation(format!("{key} is required")))?;
            PublicId::parse(
                kind,
                value
                    .as_str()
                    .ok_or_else(|| DomainError::validation(format!("{key} must be a string")))?,
            )
        };
        let org = id("org_id", IdKind::Organization)?;
        match name {
            "machines_list" => {
                Ok(json!({"machines":self.visible_machines(ctx,org,None,None).await?}))
            }
            "machines_get" => Ok(machine_detail(
                &self
                    .machine_by_id(ctx, org, id("machine_id", IdKind::Machine)?)
                    .await?,
            )),
            "machines_create" => {
                let registration = self
                    .register_machine(ctx, org, &Value::Object(body), true)
                    .await?;
                let (raw, record) = registration
                    .token
                    .ok_or_else(|| DomainError::internal("daemon token was not issued"))?;
                Ok(
                    json!({"machine":machine_detail(&registration.machine),"daemon_token_id":record["id"],"daemon_token":raw,
                    "token_record":record,"project_grants":registration.project_grants}),
                )
            }
            "machines_update" => {
                let mid = id("machine_id", IdKind::Machine)?;
                Ok(machine_detail(
                    &self
                        .update_machine(ctx, org, mid, &Value::Object(body))
                        .await?,
                ))
            }
            "machines_delete" => {
                let mid = id("machine_id", IdKind::Machine)?;
                self.delete_machine(ctx, org, mid).await?;
                Ok(json!({"machine_id":mid,"deleted":true}))
            }
            "pools_list" => Ok(json!({"machine_pools":self.pool_views(ctx,org,None).await?})),
            "pools_get" => self
                .pool_views(ctx, org, Some(id("machine_pool_id", IdKind::MachinePool)?))
                .await?
                .pop()
                .ok_or_else(|| DomainError::not_found("machine pool not found")),
            "pools_create" | "pools_update" => {
                let target = if name == "pools_update" {
                    Some(id("machine_pool_id", IdKind::MachinePool)?)
                } else {
                    None
                };
                Ok(json!(
                    self.write_pool(ctx, org, target, &Value::Object(body))
                        .await?
                ))
            }
            "pools_delete" => {
                let pool = id("machine_pool_id", IdKind::MachinePool)?;
                self.delete_machine_pool(ctx, org, pool).await?;
                Ok(json!({"machine_pool_id":pool,"deleted":true}))
            }
            _ => {
                let project = id("project_id", IdKind::Project)?;
                let pool = name.starts_with("grant_pools_");
                let (kind, key, target, grant) = if pool {
                    (
                        KIND_POOL_GRANT,
                        "machine_pool_id",
                        IdKind::MachinePool,
                        IdKind::ProjectMachinePoolGrant,
                    )
                } else {
                    (
                        KIND_MACHINE_GRANT,
                        "machine_id",
                        IdKind::Machine,
                        IdKind::ProjectMachineGrant,
                    )
                };
                match name {
                    "grant_machines_add" | "grant_pools_add" => {
                        let target = id(key, target)?;
                        Ok(self
                            .grant_machine_access(ctx, org, project, target, Value::Object(body))
                            .await?
                            .0
                            .payload)
                    }
                    "grant_pools_edit" => {
                        let gid = id("grant_id", grant)?;
                        self.edit_pool_grant(ctx, org, project, &gid.encode(), &args["settings"])
                            .await
                    }
                    "grant_machines_delete" | "grant_pools_delete" => {
                        let gid = id("grant_id", grant)?;
                        self.revoke_machine_grant(ctx, org, project, kind, &gid.encode())
                            .await?;
                        Ok(json!({"grant_id":gid,"deleted":true}))
                    }
                    "grant_pools_get" | "grant_machines_list" | "grant_pools_list" => {
                        ctx.require_project(org, project, Action::ProjectRead)?;
                        let rows = self
                            .deps
                            .resources
                            .list(
                                kind,
                                Some(&org.encode()),
                                Some(&project.encode()),
                                None,
                                false,
                            )
                            .await?;
                        if name == "grant_pools_get" {
                            let gid = id("grant_id", grant)?.encode();
                            return rows
                                .into_iter()
                                .find(|r| r.id == gid)
                                .map(|r| r.payload)
                                .ok_or_else(|| {
                                    DomainError::not_found("machine pool grant not found")
                                });
                        }
                        Ok(
                            json!({"grants":rows.into_iter().filter(|r|r.payload["source_kind"]!="pool").map(|r|r.payload).collect::<Vec<_>>()}),
                        )
                    }
                    _ => Err(DomainError::validation("unknown machine tool")),
                }
            }
        }
    }
}
