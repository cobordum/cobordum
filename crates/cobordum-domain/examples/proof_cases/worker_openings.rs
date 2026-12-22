//! Compare every opening flag, owner, counter, input, turn and content
//! combination at the two ends of the worker range and just outside it.
use super::row;
use cobordum_domain::{
    events::{AgentEvent, AgentEventKind, AgentEventPayload, ContentBlock},
    execution::{AgentControlType, AgentInputKind},
    factory_checkpoint::WorkerWait,
    public_id::{IdKind, PublicId},
};

pub(super) fn cases() {
    let wait = WorkerWait {
        agent_id: PublicId::new(IdKind::Agent),
        config_id: PublicId::new(IdKind::AgentConfig),
        control_id: PublicId::new(IdKind::AgentInteraction),
        turn_id: PublicId::new(IdKind::AgentTurn),
        sequence: 13,
    };
    let receipt_id = PublicId::new(IdKind::AgentInput);
    let response_turn = PublicId::new(IdKind::AgentTurn);
    let mut event = AgentEvent {
        id: PublicId::new(IdKind::AgentEvent),
        org_id: PublicId::new(IdKind::Organization),
        project_id: PublicId::new(IdKind::Project),
        agent_id: wait.agent_id,
        agent_profile_id: None,
        parent_agent_id: None,
        root_agent_id: wait.agent_id,
        turn_id: wait.turn_id,
        turn_sequence: wait.sequence,
        is_opening_event: true,
        sequence: 1,
        event_kind: AgentEventKind::AgentInput,
        created_at: chrono::Utc::now(),
        payload: AgentEventPayload::AgentInput {
            agent_input_id: receipt_id,
            input_kind: AgentInputKind::Content,
            actor_id: None,
            input_idempotency_key: None,
            control_type: None,
            interaction_id: None,
            agent_config_id: None,
            content_blocks: vec![],
        },
    };
    for mask in 0..256 {
        let response = mask & 1 != 0;
        let original = mask & 2 != 0;
        let owner = mask & 4 != 0;
        let counter = mask & 8 != 0;
        let turn = mask & 16 != 0;
        let input = mask & 32 != 0;
        let opening = mask & 64 != 0;
        let empty = mask & 128 != 0;
        let expected = if original {
            wait.turn_id
        } else {
            response_turn
        };
        event.agent_id = if owner {
            wait.agent_id
        } else {
            PublicId::new(IdKind::Agent)
        };
        event.turn_id = if turn {
            expected
        } else {
            PublicId::new(IdKind::AgentTurn)
        };
        event.is_opening_event = opening;
        for offset in [0, 1, 7, 8] {
            let seq = wait.sequence + offset;
            event.turn_sequence = seq + i64::from(!counter);
            for (variant, label) in [
                (AgentInputKind::Content, "WContent"),
                (AgentInputKind::InteractionResponse, "WResponse"),
                (AgentInputKind::Control, "WControl"),
                (AgentInputKind::ConfigChange, "WConfig"),
            ] {
                let AgentEventPayload::AgentInput {
                    agent_input_id,
                    input_kind,
                    content_blocks,
                    ..
                } = &mut event.payload
                else {
                    unreachable!()
                };
                *agent_input_id = if input {
                    receipt_id
                } else {
                    PublicId::new(IdKind::AgentInput)
                };
                *input_kind = variant;
                *content_blocks = if empty {
                    vec![]
                } else {
                    vec![ContentBlock::Text {
                        text: "prompt".into(),
                        metadata: None,
                    }]
                };
                // The input kind alone is insufficient. Vary the event tag
                // and each incompatible field independently on the same row.
                let mut checks = Vec::new();
                for (input_event, control, config) in [
                    (true, false, false),
                    (false, false, false),
                    (true, true, false),
                    (true, false, true),
                ] {
                    let AgentEventPayload::AgentInput {
                        control_type,
                        agent_config_id,
                        ..
                    } = &mut event.payload
                    else {
                        unreachable!()
                    };
                    *control_type = control.then_some(AgentControlType::CancelCurrent);
                    *agent_config_id = config.then_some(wait.config_id);
                    event.event_kind = if input_event {
                        AgentEventKind::AgentInput
                    } else {
                        AgentEventKind::ToolResult
                    };
                    let actual =
                        wait.matches_opening(seq, expected, response.then_some(receipt_id), &event);
                    checks.push(format!(
                        "(= (matches-opening {offset} {response} {original} {owner} {counter} {turn} {input} {opening} {empty} {label} {input_event} {control} {config}) {actual})"
                    ));
                }
                row(11, "worker_opening", format!("(and {})", checks.join(" ")));
            }
        }
    }
}
