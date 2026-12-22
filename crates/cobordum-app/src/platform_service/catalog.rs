//! Both interfaces advertise the modes accepted by the configuration
//! compiler, including the narrower rule for tool_search.
use cobordum_domain::permission::{ToolPermission, ToolPermissionMode};
use cobordum_domain::tool_catalog::builtin_tools;
use serde_json::{Value, json};
use std::sync::LazyLock;

fn mode_view(mode: ToolPermissionMode) -> Value {
    let (label, description) = match mode {
        ToolPermissionMode::AlwaysAllow => (
            "Allow",
            "Run without a permission prompt when other policies allow.",
        ),
        ToolPermissionMode::AlwaysAsk => ("Ask", "Require approval before running."),
        ToolPermissionMode::AlwaysDeny => ("Deny", "Reject the call without running it."),
    };
    json!({"name":mode,"label":label,"description":description,
           "parameters_schema":{"type":"object","additionalProperties":false}})
}

fn profile(name: &str, mode: ToolPermissionMode) -> Value {
    let permissions: Vec<_> = ToolPermissionMode::ALL
        .into_iter()
        .filter(|&m| {
            ToolPermission {
                mode: m,
                ..Default::default()
            }
            .validate(name)
            .is_ok()
        })
        .map(mode_view)
        .collect();
    json!({"default_permission":ToolPermission{mode,..Default::default()},"permission_modes":permissions})
}

pub fn tool_catalog() -> &'static Value {
    static CATALOG: LazyLock<Value> = LazyLock::new(|| {
        let tools = builtin_tools();
        let public: Vec<_> = tools
            .iter()
            .map(|tool| {
                let mut item = profile(tool.name, tool.default_permission);
                item["name"] = tool.name.into();
                item["description"] = tool.description.into();
                item["implicit"] = tool.implicit.into();
                item
            })
            .collect();
        json!({
            "built_in_tools":public,
            "custom_tool_permissions":profile("custom",ToolPermissionMode::DEFAULT),
            "mcp_tool_permissions":profile("mcp__server__tool",ToolPermissionMode::MCP_DEFAULT),
            "tools":tools,
        })
    });
    &CATALOG
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    #[test]
    fn published_defaults_and_options_match_compiler() {
        let catalog = tool_catalog();
        let tools = catalog["built_in_tools"].as_array().unwrap();
        assert_eq!(tools.len(), builtin_tools().len());
        for (api, tool) in tools.iter().zip(builtin_tools()) {
            assert_eq!(api["name"], tool.name);
            let default = ToolPermission::deserialize(&api["default_permission"]).unwrap();
            assert!(default.validate(tool.name).is_ok());
            assert_eq!(default.mode, tool.default_permission);
            for mode in ToolPermissionMode::ALL {
                let allowed = (ToolPermission {
                    mode,
                    ..Default::default()
                })
                .validate(tool.name)
                .is_ok();
                let listed = api["permission_modes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["name"] == json!(mode));
                assert_eq!(listed, allowed);
            }
        }
        assert_eq!(
            catalog["mcp_tool_permissions"]["default_permission"]["mode"],
            "always_ask"
        );
        assert_eq!(
            catalog["custom_tool_permissions"]["default_permission"]["mode"],
            "always_allow"
        );
    }
}
