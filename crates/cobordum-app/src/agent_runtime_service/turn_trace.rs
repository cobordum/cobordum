//! Carry caller context across waits and worker boundaries without adding
//! request headers to agent-visible inputs, event streams or model history.
use super::*;
use cobordum_domain::webhook::{OtelExporterVariant, TraceParent, turn_trace};
use cobordum_ports::storage::ResourceWritePort;

const KIND_TURN_TRACE: &str = "agent_turn_trace";

fn opening_input(event: &AgentEvent) -> Option<PublicId> {
    match &event.payload {
        AgentEventPayload::AgentInput {
            agent_input_id,
            input_kind: AgentInputKind::Content,
            ..
        } if event.is_opening_event => Some(*agent_input_id),
        _ => None,
    }
}

impl AgentRuntimeService {
    /// Queue metadata expires. Preserve the parent with the opening event,
    /// never for a canceled message or steering inside another request's turn.
    pub(super) async fn stage_turn_trace(
        tx: &mut dyn ResourceWritePort,
        event: &AgentEvent,
    ) -> DomainResult<()> {
        let Some(input) = opening_input(event) else {
            return Ok(());
        };
        let parent = tx
            .lock(KIND_AGENT_INPUT, &input.encode())
            .await?
            .filter(|row| {
                configuration::in_project(row, event.org_id, event.project_id)
                    && row.parent_id.as_deref() == Some(&event.agent_id.encode())
                    && row.payload["agent_id"] == event.agent_id.encode()
            })
            .and_then(|row| {
                row.payload["traceparent"]
                    .as_str()
                    .and_then(TraceParent::parse)
            });
        let Some(parent) = parent else {
            return Ok(());
        };
        tx.insert(&StoredResource {
            kind: KIND_TURN_TRACE.into(),
            id: event.turn_id.encode(),
            org_id: Some(event.org_id.encode()),
            project_id: Some(event.project_id.encode()),
            parent_id: Some(event.agent_id.encode()),
            name: None,
            state: None,
            payload: serde_json::json!({"input_id":input,"traceparent":parent.to_string()}),
            created_at: event.created_at,
            updated_at: event.created_at,
            deleted_at: None,
        })
        .await
    }

    pub async fn get_turn_trace(
        &self,
        ctx: &AuthContext,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        turn: PublicId,
        variant: OtelExporterVariant,
    ) -> DomainResult<serde_json::Value> {
        self.get_agent(ctx, org, project, agent).await?;
        self.project_turn_trace(org, project, agent, turn, variant)
            .await
    }

    pub(super) async fn project_turn_trace(
        &self,
        org: PublicId,
        project: PublicId,
        agent: PublicId,
        turn: PublicId,
        variant: OtelExporterVariant,
    ) -> DomainResult<serde_json::Value> {
        let events = self.deps.events.list_turn_events(agent, turn).await?;
        let parent = if variant == OtelExporterVariant::Otel
            && let Some(input) = events.first().and_then(opening_input)
        {
            self.deps
                .resources
                .get(KIND_TURN_TRACE, &turn.encode())
                .await?
                .filter(|row| {
                    row.org_id.as_deref() == Some(&org.encode())
                        && row.project_id.as_deref() == Some(&project.encode())
                        && row.parent_id.as_deref() == Some(&agent.encode())
                        && row.payload["input_id"] == input.encode()
                })
                .and_then(|row| {
                    row.payload["traceparent"]
                        .as_str()
                        .and_then(TraceParent::parse)
                })
        } else {
            None
        };
        turn_trace(org, project, agent, turn, &events, parent)
    }
}
