//! Resolve a control for the local CLI principal, without a running API.
use super::{Cli, factory_runs::open_local};
use clap::{Args, ValueEnum};
use cobordum_app::open_factory_service::{
    FactoryWorkerAction, FactoryWorkerView, WorkerControl, WorkerState,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::events::ContentBlock;
use cobordum_domain::execution::ToolCallOutcome;
use cobordum_domain::interaction::{
    AgentInteractionKind, InteractionAnswer, InteractionResolution,
};
use cobordum_domain::public_id::{IdKind, PublicId};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Args)]
pub(super) struct WorkerOptions {
    /// Saved factory run ID. With no action flags, show its pending controls.
    run_id: String,
    /// Answer a question from this worker turn (int_...).
    #[arg(long, requires = "resolution", group = "action")]
    question: Option<String>,
    /// JSON with answers and zero-based option_indices. Use - for stdin.
    #[arg(long, requires = "question", value_name = "JSON")]
    resolution: Option<String>,
    /// Decide a permission request from this worker turn (int_...).
    #[arg(long, requires = "decision", group = "action")]
    permission: Option<String>,
    #[arg(long, requires = "permission", value_enum)]
    decision: Option<Decision>,
    /// Submit the actual result of a ready custom tool (tcl_...).
    #[arg(long, requires = "result", group = "action")]
    tool_call: Option<String>,
    /// JSON with outcome (succeeded or failed) and content_blocks. Use - for stdin.
    #[arg(long, requires = "tool_call", value_name = "JSON")]
    result: Option<String>,
    /// Record a timeout for a custom call whose deadline has already passed.
    #[arg(long, group = "action", value_name = "TOOL_CALL_ID")]
    expire_tool: Option<String>,
    /// Run only the indicated queued worker response after an interrupted handoff.
    #[arg(long, group = "action", value_name = "INPUT_ID")]
    continue_response: Option<String>,
    /// Allow host command execution during this worker action in local dev mode.
    #[arg(long, requires = "action")]
    allow_local_exec: bool,
    /// Emit the current worker state and any remaining controls as JSON.
    #[arg(long)]
    json: bool,
    #[arg(long, env = "COBORDUM_URL", hide = true)]
    url: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolResult {
    outcome: ToolCallOutcome,
    content_blocks: Vec<ContentBlock>,
}

fn parse_json<T: serde::de::DeserializeOwned>(arg: &str, flag: &str) -> DomainResult<T> {
    serde_json::from_str(arg).map_err(|e| {
        DomainError::validation(format!(
            "invalid {flag} JSON at line {}, column {}",
            e.line(),
            e.column()
        ))
    })
}

impl WorkerOptions {
    /// Replace `-` with the text on stdin. The runtime waits for its own
    /// blocked threads, so Ctrl-C needs a separate one to end at once.
    async fn read_stdin(&mut self) -> DomainResult<()> {
        for arg in [&mut self.resolution, &mut self.result] {
            if arg.as_deref() == Some("-") {
                let (send, text) = tokio::sync::oneshot::channel();
                std::thread::spawn(move || {
                    let _ = send.send(std::io::read_to_string(std::io::stdin().lock()));
                });
                let text = text
                    .await
                    .map_err(|e| DomainError::internal(e.to_string()))?
                    .map_err(|e| DomainError::validation(format!("cannot read stdin: {e}")))?;
                *arg = Some(text);
            }
        }
        Ok(())
    }

    fn action(&self) -> DomainResult<Option<FactoryWorkerAction>> {
        let action = if let (Some(id), Some(raw)) = (&self.question, &self.resolution) {
            FactoryWorkerAction::Answer {
                interaction_id: PublicId::parse(IdKind::AgentInteraction, id)?,
                kind: AgentInteractionKind::Question,
                resolution: parse_json(raw, "--resolution")?,
            }
        } else if let (Some(id), Some(decision)) = (&self.permission, self.decision) {
            FactoryWorkerAction::Answer {
                interaction_id: PublicId::parse(IdKind::AgentInteraction, id)?,
                kind: AgentInteractionKind::Permission,
                resolution: InteractionResolution {
                    answers: vec![InteractionAnswer {
                        option_indices: vec![usize::from(matches!(decision, Decision::Deny))],
                        text: None,
                    }],
                },
            }
        } else if let (Some(id), Some(raw)) = (&self.tool_call, &self.result) {
            let result: ToolResult = parse_json(raw, "--result")?;
            FactoryWorkerAction::Result {
                tool_call_id: PublicId::parse(IdKind::ToolCall, id)?,
                outcome: result.outcome,
                content_blocks: result.content_blocks,
            }
        } else if let Some(id) = &self.expire_tool {
            FactoryWorkerAction::ExpireTool {
                tool_call_id: PublicId::parse(IdKind::ToolCall, id)?,
            }
        } else if let Some(id) = &self.continue_response {
            FactoryWorkerAction::Continue {
                input_id: PublicId::parse(IdKind::AgentInput, id)?,
            }
        } else {
            return Ok(None);
        };
        Ok(Some(action))
    }

    pub(super) async fn execute(&self, cli: &Cli) -> DomainResult<()> {
        if self.url.is_some() {
            return Err(DomainError::validation(
                "factory worker is local only. Use the remote agent interaction or tool result API when --url or COBORDUM_URL is set.",
            ));
        }
        let run = PublicId::parse(IdKind::OpenFactoryRun, &self.run_id)?;
        let mut options = self.clone();
        options.read_stdin().await?;
        let action = options.action()?;
        let (app, ctx, org, project) =
            open_local(cli, run, action.is_some(), self.allow_local_exec).await?;
        let view = match action {
            Some(action) => {
                app.open_factory
                    .answer_factory_worker(&ctx, org, project, run, action)
                    .await?
            }
            None => {
                app.open_factory
                    .inspect_factory_worker(&ctx, org, project, run)
                    .await?
            }
        };
        if self.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&view)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        } else {
            print_worker(&view);
        }
        Ok(())
    }
}

fn print_worker(view: &FactoryWorkerView) {
    let run = view.run_id;
    println!("Worker {} on factory run {run}", view.agent_id);
    match &view.state {
        WorkerState::Pending { controls } => {
            for control in controls {
                match control {
                    WorkerControl::Interaction {
                        interaction_id,
                        interaction_kind,
                        request,
                    } => {
                        println!("{} ({interaction_id})", request.title);
                        for field in &request.context {
                            println!("  {}: {}", field.label, field.value);
                        }
                        for question in &request.questions {
                            println!("  {}", question.prompt);
                            for (index, option) in question.options.iter().enumerate() {
                                println!("    [{index}] {}", option.label);
                            }
                        }
                        match interaction_kind {
                            AgentInteractionKind::Permission => println!(
                                "  cobordum factory worker {run} --permission {interaction_id} --decision <allow|deny>"
                            ),
                            AgentInteractionKind::Question => println!(
                                "  cobordum factory worker {run} --question {interaction_id} --resolution <JSON>"
                            ),
                        }
                    }
                    WorkerControl::CustomTool {
                        tool_call_id,
                        name,
                        input,
                        timeout_at,
                    } => {
                        println!("Ready custom tool {name} ({tool_call_id}) with input {input}");
                        if let Some(deadline) = timeout_at {
                            println!("  Result due by {deadline}");
                        }
                        println!(
                            "  cobordum factory worker {run} --tool-call {tool_call_id} --result <JSON>"
                        );
                    }
                    WorkerControl::ExpiredCustomTool {
                        tool_call_id,
                        name,
                        timeout_at,
                    } => {
                        println!("Custom tool {name} ({tool_call_id}) timed out at {timeout_at}.");
                        println!("  cobordum factory worker {run} --expire-tool {tool_call_id}");
                    }
                }
            }
        }
        WorkerState::Queued { input_id } => println!(
            "Response queued. Run cobordum factory worker {run} --continue-response {input_id}"
        ),
        WorkerState::Finished => println!(
            "Worker finished. Run cobordum factory resume {run} --after-tool {}",
            view.after_tool
        ),
    }
}
