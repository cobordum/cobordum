//! Replay destination scope and event filtering separately. Wrong-kind IDs
//! are deliberately included even though the typed creation route rejects them.
use super::row;
use cobordum_domain::{
    events::AgentEventKind as Event,
    public_id::{IdKind, PublicId},
    webhook::{EventWebhook, WebhookEventType as Kind, WebhookScopeType as Scope},
};

pub(super) fn cases() {
    let agent = PublicId::new(IdKind::Agent);
    let profile = PublicId::new(IdKind::AgentProfile);
    let mut hook = EventWebhook {
        id: PublicId::new(IdKind::EventWebhook),
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        scope_type: Scope::Project,
        agent_profile_id: None,
        agent_id: None,
        url: "https://example.invalid".into(),
        event_types: vec![Kind::AgentInput],
        payload_format: Default::default(),
        signing_secret_id: None,
        enabled: true,
        created_at: Default::default(),
        updated_at: Default::default(),
    };

    let profiles = [
        None,
        Some(profile),
        Some(PublicId::new(IdKind::AgentProfile)),
    ];
    let agents = [None, Some(agent), Some(PublicId::new(IdKind::Agent))];
    let labels = ["0", "1", "2", "(- 1)"];
    for (s, scope) in [Scope::Project, Scope::Profile, Scope::Agent]
        .into_iter()
        .enumerate()
    {
        hook.scope_type = scope;
        for (a, id) in labels
            .into_iter()
            .zip(agents.into_iter().chain([Some(profile)]))
        {
            hook.agent_id = id;
            for (p, target) in labels
                .into_iter()
                .zip(profiles.into_iter().chain([Some(agent)]))
            {
                hook.agent_profile_id = target;
                let valid = scope.validate(target, id).is_ok();
                for (i, owner) in profiles.into_iter().enumerate() {
                    for enabled in [false, true] {
                        hook.enabled = enabled;
                        for (listed, kind) in [(true, Kind::AgentInput), (false, Kind::ToolResult)]
                        {
                            let selected = hook.matches(kind, owner, agent);
                            row(
                                16,
                                "webhook_scopes",
                                format!(
                                    "(and (= (target-valid {s} {a} {p}) {valid}) \
                                (= (event-matches {s} {a} {p} 1 {i} {enabled} {listed}) {selected}))"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    // Test every subset, including absence and matches after the first entry.
    hook.scope_type = Scope::Project;
    hook.agent_profile_id = None;
    hook.agent_id = None;
    let kinds = [
        Kind::AgentInput,
        Kind::ModelOutput,
        Kind::ToolResult,
        Kind::ContextCheckpoint,
        Kind::ToolCallUpdate,
    ];
    let observed = [
        Event::AgentInput.into(),
        Event::ModelOutput.into(),
        Event::ToolResult.into(),
        Event::ContextCheckpoint.into(),
        Kind::ToolCallUpdate,
    ];
    for mask in 0..(1 << kinds.len()) {
        hook.event_types = kinds
            .iter()
            .enumerate()
            .filter_map(|(i, &kind)| (mask & (1 << i) != 0).then_some(kind))
            .collect();
        for (i, kind) in observed.into_iter().enumerate() {
            let bit = 1 << i;
            for enabled in [false, true] {
                hook.enabled = enabled;
                let selected = hook.matches(kind, None, agent);
                row(
                    16,
                    "webhook_events",
                    format!(
                        "(= (event-matches 0 0 0 1 0 {enabled} (= (mod (div {mask} {bit}) 2) 1)) {selected})"
                    ),
                );
            }
        }
    }
}
