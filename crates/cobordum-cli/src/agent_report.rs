//! A synchronous root launch can still leave child turns running. Follow
//! the launched tree through the normal project API, never retry the launch.
use super::parse_remote_json_response;
use cobordum_app::agent_runtime_service::{AgentRecord, TurnRunSummary, turn_output};
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::events::{AgentEvent, ModelOutputStopReason};
use cobordum_domain::execution::{AgentActivityState, AgentState};
use cobordum_domain::public_id::{IdKind, PublicId};
use reqwest::{Client, RequestBuilder};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

pub(super) const SETTLE_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) fn child(
    agent: &AgentRecord,
    (response, reason): (String, Option<ModelOutputStopReason>),
) -> Value {
    let paused = agent.activity_state == AgentActivityState::WaitingOnInteraction;
    json!({
        "id":agent.id,"name":agent.name,"subagent_key":agent.subagent_key,
        "depth":agent.depth,"state":agent.state,"activity_state":agent.activity_state,
        "stop_reason":if paused {None} else {reason},
        "latest_response":(!paused && !response.is_empty()).then_some(response),
    })
}

pub(super) fn print(
    agent: &AgentRecord,
    summary: &TurnRunSummary,
    subagents: Vec<Value>,
    json_out: bool,
    ephemeral: bool,
) {
    if json_out {
        let report = json!({"agent":agent,"turn_summary":summary,"subagents":subagents});
        println!("{report:#}");
        return;
    }
    println!("{}", summary.final_response);
    if let Some(id) = summary.paused_on_interaction {
        eprintln!("note: agent paused awaiting human interaction '{id}'");
    }
    if let Some(id) = summary.paused_on_custom_tool {
        eprintln!("note: agent paused awaiting custom tool call result '{id}'");
    }
    let mut paused =
        summary.paused_on_interaction.is_some() || summary.paused_on_custom_tool.is_some();
    for agent in &subagents {
        if agent["activity_state"] == "waiting_on_interaction" {
            paused = true;
            eprintln!("note: subagent {} is waiting for interaction", agent["id"]);
        }
    }
    if paused && ephemeral {
        eprintln!("note: ephemeral mode discards pending interactions on exit");
    }
    eprintln!(
        "\n--- summary: agent={} tools=[{}] subagents={} tokens={}in/{}out latency={}ms ---",
        agent.id,
        summary.invoked_tools.join(", "),
        subagents.len(),
        summary.total_input_tokens,
        summary.total_output_tokens,
        summary.latency_ms,
    );
}

#[derive(Deserialize)]
struct Launch {
    agent: AgentRecord,
    turn_summary: TurnRunSummary,
}

fn incomplete(root: PublicId, error: DomainError) -> DomainError {
    DomainError::new(
        error.code,
        format!(
            "remote agent {root} launched, but its report is incomplete: {error}. Inspect that agent before launching again."
        ),
    )
}

pub(super) async fn remote(
    client: &Client,
    token: &str,
    endpoint: &str,
    launch: Value,
    json_out: bool,
) -> DomainResult<()> {
    let root = launch
        .pointer("/agent/id")
        .and_then(Value::as_str)
        .and_then(|id| PublicId::parse(IdKind::Agent, id).ok())
        .ok_or_else(|| {
            DomainError::internal(
                "remote launch returned no valid agent ID. Inspect the project before launching again.",
            )
        })?;
    let Launch {
        agent,
        turn_summary,
    } = serde_json::from_value(launch).map_err(|e| {
        incomplete(
            root,
            DomainError::internal(format!("invalid agent or turn summary: {e}")),
        )
    })?;
    if agent.root_agent_id != root || agent.parent_agent_id.is_some() {
        return Err(incomplete(
            root,
            DomainError::internal("remote launch did not return a root agent"),
        ));
    }
    let tree = RemoteTree {
        client,
        token,
        endpoint,
        root: &agent,
    };
    let children = tokio::time::timeout(SETTLE_TIMEOUT, tree.collect())
        .await
        .unwrap_or_else(|_| {
            Err(DomainError::new(
                ErrorCode::ServiceUnavailable,
                "timed out after 120 seconds waiting for the remote agent tree",
            ))
        })
        .map_err(|e| incomplete(root, e))?;
    print(&agent, &turn_summary, children, json_out, false);
    Ok(())
}

struct RemoteTree<'a> {
    client: &'a Client,
    token: &'a str,
    endpoint: &'a str,
    root: &'a AgentRecord,
}

impl RemoteTree<'_> {
    async fn get(&self, request: RequestBuilder, label: &str) -> DomainResult<Value> {
        let response = request
            .bearer_auth(self.token)
            .send()
            .await
            .map_err(|e| DomainError::internal(format!("{label} request failed: {e}")))?;
        parse_remote_json_response(response, label).await
    }

    async fn collect(&self) -> DomainResult<Vec<Value>> {
        const FIRST_POLL: Duration = Duration::from_millis(100);
        let mut previous = None;
        let mut delay = FIRST_POLL;
        loop {
            let children = self.descendants().await?;
            if children.is_empty() {
                return Ok(Vec::new());
            }
            let mut settled = !children.values().any(|a| {
                a.state == AgentState::Active && a.activity_state == AgentActivityState::Running
            });
            if settled {
                for agent in children.values() {
                    if agent.state == AgentState::Active
                        && agent.activity_state == AgentActivityState::Idle
                        && self.received(agent.id).await?
                    {
                        settled = false;
                        break;
                    }
                }
            }
            // A new child can appear while its parent transitions to idle,
            // or a worker can consume a queued input between the two reads.
            let snapshot = children
                .values()
                .map(|a| (a.id, a.turn_counter, a.activity_state, a.state))
                .collect::<Vec<_>>();
            if settled && previous.as_ref() == Some(&snapshot) {
                let mut out = Vec::with_capacity(children.len());
                for agent in children.values() {
                    let events = self.latest_events(agent).await?;
                    out.push(child(agent, turn_output(&events, agent.turn_counter)));
                }
                return Ok(out);
            }
            previous = settled.then_some(snapshot);
            // Each scan reads every parent. Back off while work is still in
            // flight, but confirm a settled snapshot promptly.
            if settled {
                delay = FIRST_POLL;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(2));
        }
    }

    async fn descendants(&self) -> DomainResult<BTreeMap<PublicId, AgentRecord>> {
        let mut parents = VecDeque::from([self.root.id]);
        let mut children = BTreeMap::new();
        while let Some(parent) = parents.pop_front() {
            let mut seen = BTreeSet::new();
            let mut cursor = None;
            loop {
                let mut request = self.client.get(self.endpoint).query(&[
                    ("parent_agent_id", parent.encode().as_str()),
                    ("include_archived", "true"),
                    ("include_subagents", "true"),
                    ("limit", "100"),
                ]);
                if let Some(next) = cursor {
                    request = request.query(&[("cursor", next)]);
                }
                let mut body = self.get(request, "remote list agents").await?;
                let key = if body.get("data").is_some() {
                    "data"
                } else {
                    "agents"
                };
                let items = body
                    .get_mut(key)
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| DomainError::internal("remote list agents missing rows"))?;
                for item in items {
                    let agent: AgentRecord = serde_json::from_value(item.take()).map_err(|e| {
                        DomainError::internal(format!("invalid remote subagent: {e}"))
                    })?;
                    if agent.parent_agent_id != Some(parent)
                        || agent.root_agent_id != self.root.id
                        || agent.org_id != self.root.org_id
                        || agent.project_id != self.root.project_id
                        || agent.id.kind() != IdKind::Agent
                        || agent.id == self.root.id
                        || children.contains_key(&agent.id)
                    {
                        return Err(DomainError::internal("inconsistent remote subagent page"));
                    }
                    parents.push_back(agent.id);
                    children.insert(agent.id, agent);
                }
                if body["next_cursor"].is_null() {
                    break;
                }
                let next = body["next_cursor"]
                    .as_str()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| DomainError::internal("invalid remote agent cursor"))?;
                if !seen.insert(next.to_owned()) {
                    return Err(DomainError::internal("repeated remote agent cursor"));
                }
                cursor = Some(next.to_owned());
            }
        }
        Ok(children)
    }

    async fn received(&self, id: PublicId) -> DomainResult<bool> {
        // The API orders received work before future scheduled inputs.
        let request = self
            .client
            .get(format!("{}/{id}/inputs/backlog", self.endpoint))
            .query(&[("limit", 1)]);
        let body = self.get(request, "remote input backlog").await?;
        let inputs = body
            .get("data")
            .or_else(|| body.get("inputs"))
            .and_then(Value::as_array)
            .ok_or_else(|| DomainError::internal("invalid remote input backlog"))?;
        match inputs.first().map(|item| item["state"].as_str()) {
            None | Some(Some("scheduled")) => Ok(false),
            Some(Some("received")) => Ok(true),
            _ => Err(DomainError::internal("invalid remote backlog state")),
        }
    }

    async fn latest_events(&self, agent: &AgentRecord) -> DomainResult<Vec<AgentEvent>> {
        const PAGE: i64 = 500;
        let mut after = 0;
        let mut events = Vec::new();
        loop {
            let request = self
                .client
                .get(format!("{}/{}/events", self.endpoint, agent.id))
                .query(&[("after_sequence", after), ("limit", PAGE)]);
            let mut response = self.get(request, "remote agent events").await?;
            let page: Vec<AgentEvent> = serde_json::from_value(
                response
                    .get_mut("events")
                    .ok_or_else(|| DomainError::internal("missing remote event page"))?
                    .take(),
            )
            .map_err(|e| DomainError::internal(format!("invalid remote event page: {e}")))?;
            let len = page.len();
            for event in page {
                if event.agent_id != agent.id
                    || event.root_agent_id != self.root.id
                    || event.org_id != agent.org_id
                    || event.project_id != agent.project_id
                    || event.sequence <= after
                {
                    return Err(DomainError::internal(
                        "invalid remote event owner or sequence",
                    ));
                }
                after = event.sequence;
                if event.turn_sequence > agent.turn_counter {
                    return Err(DomainError::internal(
                        "remote subagent advanced after its status was read",
                    ));
                }
                if event.turn_sequence == agent.turn_counter {
                    events.push(event);
                }
            }
            if len < PAGE as usize {
                return Ok(events);
            }
        }
    }
}
