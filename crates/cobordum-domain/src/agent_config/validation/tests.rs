use crate::agent_config::{ConfigSourceFormat, compile_agent_config};
use serde_json::{Value, json};

fn accepts(fields: Value) -> bool {
    let mut def = json!({"instruction":"Test","model":{"provider_config":"local","name":"model"}});
    if let (Value::Object(target), Value::Object(map)) = (&mut def, fields) {
        target.extend(map);
    }
    compile_agent_config(&def.to_string(), ConfigSourceFormat::Json).is_ok()
}

#[test]
fn tools_share_the_catalog_and_custom_schema_contract() {
    let custom = json!({"type":"custom","description":"Example","input_schema":{"type":"object"}});
    for tool in [
        json!({"run_command":{"timeout_seconds":2}}),
        json!({"get_current_time":{"description":"ignored"}}),
        json!({"storage_read":{"input_schema":{"type":"array"}}}),
        json!({"unknown":{}}),
        json!({"tool_search":{"permission":{"mode":"always_allow","typo":1}}}),
        json!({"run_command":{"code_mode":true}}),
        json!({"int__a__":{}}),
        json!({"int__a__post":custom}),
        json!({"get_current_time":custom}),
        json!({"call_deferred_tool":custom}),
        json!({"2nd":custom}),
        json!({"bad name":custom}),
        json!({("a".repeat(65)):custom}),
    ] {
        assert!(!accepts(json!({"tools":tool})), "{tool}");
    }
    for bad in [
        json!({"input_schema":{}}),
        json!({"input_schema":{"type":"array"}}),
        json!({"input_schema":{"type":"object","properties":{"a":1}}}),
        json!({"input_schema":{"type":"object","required":[""]}}),
        json!({"timeout_seconds":86401}),
    ] {
        let mut entry = custom.clone();
        for (field, val) in bad.as_object().into_iter().flatten() {
            entry[field] = val.clone();
        }
        assert!(!accepts(json!({"tools":{"lookup":entry}})), "{entry}");
    }
    for timeout in [0, 86400] {
        let mut entry = custom.clone();
        entry["timeout_seconds"] = json!(timeout);
        assert!(accepts(
            json!({"tools":{"_example":entry,"storage_read":{"code_mode":true},"int__test-app__read":{}}})
        ));
    }
}

#[test]
fn machine_sources_validate_pool_only_fields_limits_and_overlay_values() {
    for source in [
        json!({"machine_name":""}),
        json!({"machine_pool_name":" p"}),
        json!({"machine_name":"worker","machine_provider_options_overlay":{}}),
        json!({"machine_name":"worker","secret_env_overlay":{"AWS":" "}}),
        json!({"machine_pool_name":"p","machine_provider_options_overlay":[]}),
        json!({"machine_pool_name":"p","machine_cpu":0}),
        json!({"machine_pool_name":"p","machine_memory_mb":2147483648u32}),
        json!({"machine_pool_name":"p","delete_after_idle_minutes":4}),
        json!({"machine_pool_name":"p","cwd":"x".repeat(4097)}),
        json!({"machine_name":"worker","env_overlay":{"X":"\u{0}"}}),
    ] {
        assert!(!accepts(json!({"machine_sources":[source]})), "{source}");
    }
    for idle in [0, 5, i32::MAX] {
        assert!(accepts(
            json!({"machine_sources":[{"machine_pool_name":"pool","machine_cpu":1,
                "machine_memory_mb":128,"delete_after_idle_minutes":idle,"max_machines":0,"initial_num_machines":0,
                "secret_env_overlay":{"OPTIONAL":null},"machine_provider_options_overlay":{}}]})
        ));
    }
}

#[test]
fn permissions_and_quotas_have_a_single_unambiguous_target() {
    for fields in [
        json!({"subagents":{"self":{"type":"self","profile":"other"}}}),
        json!({"subagents":{"worker":{"type":"self","max_instances":0}}}),
        json!({"subagents":{"worker":{"type":"self","archive_after_idle_minutes":0}}}),
        json!({"subagents":{"worker":{"type":"self"}},"max_subagents":0}),
        json!({"agents":{"agent_ids":["other"]}}),
        json!({"skills":["same","same"]}),
        json!({"memory_stores":[{"name":"same","access":"read"},{"name":"same","access":"read_write"}]}),
        json!({"memory_stores":[{"name":"../s","access":"read"}]}),
        json!({"git_credentials":{"integration":"test","repository_ids":[-1]}}),
        json!({"interaction_handlers":{"other":{"unknown":true}}}),
    ] {
        assert!(!accepts(fields.clone()), "{fields}");
    }
}
