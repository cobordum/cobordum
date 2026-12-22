//! Tool argument shapes for management clients.
use super::*;
use serde_json::json;

pub(super) fn mcp_tool_input_schema(name: &str) -> serde_json::Value {
    match name {
        "whoami" | "orgs_list" | "tools_catalog" => serde_json::json!({
            "type": "object",
            "properties": {}
        }),
        "orgs_create" => serde_json::json!({
            "type": "object",
            "required": ["name"],
            "properties": {"name": {"type": "string"}}
        }),
        "projects_list" | "model_providers_list" | "models_list" | "skills_list" => {
            serde_json::json!({
                "type": "object",
                "required": ["org_id"],
                "properties": {"org_id": {"type": "string"}}
            })
        }
        "projects_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "name"],
            "properties": {"org_id": {"type": "string"}, "name": {"type": "string"}}
        }),
        "agents_list" | "profiles_list" | "crons_list" | "grant_skills_list"
        | "grant_secrets_list" | "grant_models_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id"],
            "properties": {"org_id": {"type": "string"}, "project_id": {"type": "string"}}
        }),
        "agents_get" => serde_json::json!({
            "type": "object",
            "required": ["agent_id"],
            "properties": {"agent_id": {"type": "string"}}
        }),
        "agents_launch" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_config_id"],
            "not": {"required":["message","initial_message"]},
            "properties": {
                "initial_message": {"type":"string","description":"Compatibility alias for message"},
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_config_id": {"type": "string"},
                "agent_profile_id": {"type": "string"},
                "name": {"type": "string", "maxLength": 64,
                         "x-cobordum-unicode-normalization": "NFC",
                         "description": "Empty or 1–64 visible characters after NFC normalization, without surrounding whitespace."},
                "message": {"type": "string"},
                "sync": {"type": "boolean"}
            }
        }),
        "agents_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id", "source"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "source": {"type": "string"},
                "source_format": {"type": "string", "enum": ["yaml", "json"]},
                "expected_current_config_id": {"type": "string"}
            }
        }),
        "configs_get" => serde_json::json!({
            "type": "object",
            "required": ["agent_config_id"],
            "properties": {"agent_config_id": {"type": "string"}}
        }),
        "configs_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "source"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "source": {"type": "string"},
                "source_format": {"type": "string", "enum": ["yaml", "json"]}
            }
        }),
        "agents_input" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id", "message"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "message": {"type": "string"},
                "delivery_mode": {"type": "string", "enum": ["queued", "steering", "immediate"]},
                "idempotency_key": {
                    "type":"string", "maxLength":255, "pattern":"[!-~]",
                    "not":{"pattern":"[^\\t -~]"}
                },
                "sync": {"type": "boolean"}
            }
        }),
        "agents_cancel" | "agents_archive" | "agents_interactions_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"}
            }
        }),
        "agents_events_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "after_sequence": {"type": "integer", "minimum":0, "maximum": cobordum_domain::MAX_EXACT_SEQUENCE},
                "before_sequence": {"type": "integer", "minimum":0, "maximum": cobordum_domain::MAX_EXACT_SEQUENCE},
                "limit": {"type": "integer", "minimum":1, "maximum":500, "default":100}
            }
        }),
        "agents_interactions_resolve" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_id", "interaction_id", "resolution"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "interaction_id": {"type": "string"},
                "resolution": {"type": "object"}
            }
        }),
        "machines_list"
        | "machines_get"
        | "machines_create"
        | "machines_update"
        | "machines_delete"
        | "pools_list"
        | "pools_get"
        | "pools_create"
        | "pools_update"
        | "pools_delete"
        | "grant_machines_list"
        | "grant_machines_add"
        | "grant_machines_delete"
        | "grant_pools_list"
        | "grant_pools_get"
        | "grant_pools_add"
        | "grant_pools_edit"
        | "grant_pools_delete" => machine_tools::schema(name),
        "model_providers_get" | "model_providers_delete" | "model_providers_catalog" => {
            serde_json::json!({
                "type": "object",
                "required": ["org_id", "model_provider_id"],
                "properties": {"org_id": {"type": "string"}, "model_provider_id": {"type": "string"}}
            })
        }
        "model_providers_create" | "model_providers_update" => model_providers::mcp_schema(name),
        "models_create" | "models_update" | "grant_models_add" | "grant_models_edit" => {
            model_policy::mcp_schema(name)
        }
        "models_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "model_id"],
            "properties": {"org_id": {"type": "string"}, "model_id": {"type": "string"}}
        }),
        "secrets_list" => serde_json::json!({
            "type": "object",
            "required": ["org_id"],
            "properties": {"org_id": {"type": "string"}, "project_id": {"type": "string"}}
        }),
        "secrets_get" | "secrets_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "secret_id"],
            "properties": {"org_id": {"type": "string"}, "secret_id": {"type": "string"}}
        }),
        "secrets_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "name", "payload"],
            "properties": {
                "org_id": {"type": "string"},
                "name": {"type": "string"},
                "kind": {"type": "string", "enum":["generic","oauth_token_set","github_app_credentials","slack_app_credentials","aws_credentials"]},
                "owner_kind": {"type":"string","enum":["org","project","user"]},
                "project_id": {"type": "string"},
                "payload": {"type": "object", "additionalProperties":{"type":"string"}},
                "metadata": {"type": "object"}
            }
        }),
        "secrets_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "secret_id", "payload"],
            "properties": {
                "org_id": {"type": "string"},
                "secret_id": {"type": "string"},
                "payload": {"type": "object", "additionalProperties":{"type":"string"}}
            }
        }),
        "skills_get" | "skills_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "skill_id"],
            "properties": {"org_id": {"type": "string"}, "skill_id": {"type": "string"}}
        }),
        "profiles_get" | "profiles_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_profile_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_profile_id": {"type": "string"}
            }
        }),
        "profiles_create" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "name", "agent_config_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "agent_config_id": {"type": "string"}
            }
        }),
        "profiles_update" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_profile_id", "agent_config_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_profile_id": {"type": "string"},
                "agent_config_id": {"type": "string"},
                "expected_current_config_id": {"type": "string"}
            }
        }),
        "profiles_rename" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "agent_profile_id", "name"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "agent_profile_id": {"type": "string"},
                "name": {"type": "string"}
            }
        }),
        "crons_get" | "crons_delete" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "cron_trigger_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "cron_trigger_id": {"type": "string"}
            }
        }),
        "crons_create" | "crons_update" => cron_arguments(name == "crons_create"),
        "grant_skills_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "skill_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "skill_id": {"type": "string"}
            }
        }),
        "grant_secrets_add" => serde_json::json!({
            "type": "object",
            "required": ["org_id", "project_id", "secret_id"],
            "properties": {
                "org_id": {"type": "string"},
                "project_id": {"type": "string"},
                "secret_id": {"type": "string"}
            }
        }),
        "grant_skills_delete" | "grant_secrets_delete" | "grant_models_delete" => {
            serde_json::json!({
                "type": "object",
                "required": ["org_id", "project_id", "grant_id"],
                "properties": {
                    "org_id": {"type": "string"},
                    "project_id": {"type": "string"},
                    "grant_id": {"type": "string"}
                }
            })
        }
        _ => serde_json::json!({"type": "object", "properties": {}}),
    }
}

fn cron_arguments(create: bool) -> Value {
    let target = json!({
        "type":"object",
        "oneOf":[
            {"required":["type","agent_id"],"additionalProperties":false,
             "properties":{"type":{"const":"agent"},"agent_id":{"type":"string"},
                           "delivery_mode":{"enum":["queued","steering"]}}},
            {"required":["type","agent_profile_id"],"additionalProperties":false,
             "properties":{"type":{"const":"profile"},"agent_profile_id":{"type":"string"},
                           "agent_name":{"type":"string"}}},
            {"required":["type","integration_id","settings"],"additionalProperties":false,
             "properties":{"type":{"const":"integration"},"integration_id":{"type":"string"},
                           "agent_profile_id":{"type":"string"},"settings":{"type":"object"}}}
        ]
    });
    let mut schema = json!({
        "type":"object","additionalProperties":false,
        "properties":{
            "org_id":{"type":"string"}, "project_id":{"type":"string"},
            "name":{"type":"string"},"target":target,"enabled":{"type":"boolean"},
            "schedule":{"type":"string"},"cron":{"type":"string"},
            "timezone":{"type":"string"},"message_template":{"type":"string","pattern":"\\S"}
        }
    });
    if create {
        schema["required"] = json!(["org_id", "project_id", "name", "target"]);
        schema["oneOf"] = json!([{"required":["schedule"]},{"required":["cron"]}]);
        schema["if"] =
            json!({"properties":{"target":{"properties":{"type":{"enum":["agent","profile"]}}}}});
        schema["then"] = json!({"required":["message_template"]});
    } else {
        schema["properties"]["cron_trigger_id"] = json!({"type":"string"});
        schema["required"] = json!(["org_id", "project_id", "cron_trigger_id"]);
        schema["not"] = json!({"required":["schedule","cron"]});
    }
    schema
}
