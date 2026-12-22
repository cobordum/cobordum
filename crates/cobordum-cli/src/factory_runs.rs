//! Inspect and continue a saved blueprint without reloading files, recreating
//! the local workspace, or changing the provider selected by the original run.
use super::{
    Cli, LOCAL_CLI_EMAIL, LocalComposeOverrides, RemoteServerArgs, RuntimeRole,
    compose_application, find_local_cli_workspace, parse_remote_json_response,
    print_factory_run_report, reject_local_only_flags_in_remote_mode, require_remote_coords,
};
use clap::Args;
use cobordum_adapters::storage_sql::DatabaseAccess;
use cobordum_app::auth_org_service::KIND_USER;
use cobordum_app::open_factory_service::{
    FactoryProgress, FactoryResumeRequest, FactoryRunPage, FactoryRunQuery, FactoryRunView,
    KIND_FACTORY_RUN,
};
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::factory_checkpoint::FactoryRunPhase;
use cobordum_domain::public_id::{IdKind, PublicId};
use cobordum_domain::rbac::PrincipalKind;
use std::time::Duration;

#[derive(Debug, Args)]
pub(super) struct ListOptions {
    /// Filter by running, paused_on_gate, paused_on_tool_approval, completed or failed.
    #[arg(long)]
    status: Option<FactoryRunPhase>,
    /// Number of runs per page (1..=100).
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u8).range(1..=100))]
    limit: u8,
    /// Continue with next_cursor from the previous page, using the same filter.
    #[arg(long)]
    cursor: Option<String>,
    /// Emit data and next_cursor as JSON.
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    remote: RemoteServerArgs,
}

impl ListOptions {
    pub(super) async fn execute(&self, cli: &Cli) -> DomainResult<()> {
        let query = FactoryRunQuery {
            status: self.status,
            limit: Some(self.limit),
            cursor: self.cursor.clone(),
        };
        let page: FactoryRunPage = if self.remote.url.is_some() {
            let (base, token, org, project) = require_remote_coords(&self.remote)?;
            let url = format!("{base}/api/v1/orgs/{org}/projects/{project}/open-factory/runs");
            let request = remote_client()?.get(url).query(&query);
            serde_json::from_value(send(request, token).await?)
                .map_err(|e| DomainError::internal(format!("invalid factory list: {e}")))?
        } else {
            let (app, ctx) = local_context(cli, false, false).await?;
            let Some((org, Some(project))) = find_local_cli_workspace(&app, &ctx).await? else {
                return Err(DomainError::not_found("local CLI workspace not found"));
            };
            app.open_factory
                .list_factory_runs(&ctx, org, project, query)
                .await?
        };
        if self.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&page)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        } else {
            if page.data.is_empty() {
                println!("No matching factory runs.");
            }
            for row in page.data {
                let name = row.factory_name.as_deref().unwrap_or("").escape_debug();
                println!(
                    "{}  {}  {}  {name}",
                    row.run_id,
                    row.status.as_str(),
                    row.created_at.to_rfc3339()
                );
            }
            if let Some(cursor) = page.next_cursor {
                println!("Next page with the same filters and --cursor {cursor}");
            }
        }
        Ok(())
    }
}

fn remote_client() -> DomainResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| DomainError::internal(e.to_string()))
}

async fn send(request: reqwest::RequestBuilder, token: &str) -> DomainResult<serde_json::Value> {
    let response = request
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| DomainError::internal(format!("factory request failed: {e}")))?;
    parse_remote_json_response(response, "factory request").await
}

#[derive(Debug, Args)]
pub(super) struct RunRef {
    /// Saved factory run ID (frun_...) in the same database or remote project.
    run_id: String,
    /// Emit the saved report as JSON.
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    remote: RemoteServerArgs,
}

#[derive(Debug, Args)]
pub(super) struct ResumeOptions {
    /// Interaction ID (int_...) from the pending blueprint gate of this visit.
    #[arg(
        long,
        alias = "interaction-id",
        required_unless_present = "after_tool",
        requires = "answer"
    )]
    interaction: Option<String>,
    /// One answer for this visit, for example approved.
    #[arg(long, requires = "interaction")]
    answer: Option<String>,
    /// Original paused_tool_interaction ID, after the agent has finished.
    #[arg(long, conflicts_with_all=["interaction","answer"])]
    after_tool: Option<String>,
}

impl ResumeOptions {
    fn request(&self) -> DomainResult<FactoryResumeRequest> {
        let request = match (&self.interaction, &self.answer, &self.after_tool) {
            (Some(id), Some(answer), None) => FactoryResumeRequest::Gate {
                interaction_id: PublicId::parse(IdKind::AgentInteraction, id)?,
                answer: answer.clone(),
            },
            (None, None, Some(id)) => FactoryResumeRequest::Worker {
                after_tool: PublicId::parse_any(id)?,
            },
            _ => {
                return Err(DomainError::validation(
                    "missing or ambiguous factory resume options",
                ));
            }
        };
        request.validate()?;
        Ok(request)
    }
}

impl RunRef {
    pub(super) async fn execute(
        &self,
        cli: &Cli,
        options: Option<&ResumeOptions>,
        allow_local_exec: bool,
    ) -> DomainResult<()> {
        let run_id = PublicId::parse(IdKind::OpenFactoryRun, &self.run_id)?;
        let decision = options.map(ResumeOptions::request).transpose()?;
        let report: FactoryRunView = if self.remote.url.is_some() {
            reject_local_only_flags_in_remote_mode(false, allow_local_exec, None, None, None, &[])?;
            let (base, token, org, project) = require_remote_coords(&self.remote)?;
            let endpoint =
                format!("{base}/api/v1/orgs/{org}/projects/{project}/open-factory/runs/{run_id}");
            let client = remote_client()?;
            let request = match decision {
                Some(action) => client.post(format!("{endpoint}/resume")).json(&action),
                None => client.get(&endpoint),
            };
            let body = send(request, token).await?;
            serde_json::from_value(body.get("report").cloned().unwrap_or(body))
                .map_err(|e| DomainError::internal(format!("invalid factory report: {e}")))?
        } else {
            let (app, ctx, org, project) =
                open_local(cli, run_id, decision.is_some(), allow_local_exec).await?;
            match decision {
                Some(action) => FactoryRunView::Report(Box::new(
                    app.open_factory
                        .resume_saved_run(&ctx, org, project, run_id, action)
                        .await?,
                )),
                None => {
                    app.open_factory
                        .inspect_factory_run(&ctx, org, project, run_id)
                        .await?
                }
            }
        };
        if report.run_id() != run_id {
            return Err(DomainError::internal(
                "factory report does not match the requested run",
            ));
        }
        if self.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| DomainError::internal(e.to_string()))?
            );
        } else {
            match &report {
                FactoryRunView::Report(saved) => print_factory_run_report(saved, true),
                FactoryRunView::Progress {
                    state,
                    revision,
                    updated_at,
                    ..
                } => {
                    let status = match state {
                        FactoryProgress::Running => "running".to_owned(),
                        FactoryProgress::Failed { error_code } => {
                            format!("failed ({error_code:?})")
                        }
                    };
                    println!(
                        "Factory run {run_id} is {status} at revision {revision}, last updated {updated_at}."
                    );
                }
            }
        }
        Ok(())
    }
}

async fn local_context(
    cli: &Cli,
    write: bool,
    allow_local_exec: bool,
) -> DomainResult<(
    cobordum_app::Application,
    cobordum_domain::rbac::AuthContext,
)> {
    let options = LocalComposeOverrides {
        allow_local_exec,
        database_access: if write {
            DatabaseAccess::Existing
        } else {
            DatabaseAccess::ReadOnly
        },
        ..Default::default()
    };
    let app = compose_application(cli, RuntimeRole::DevAllInOne, &options).await?;
    let user = app
        .deps
        .resources
        .find_by_name(KIND_USER, None, None, LOCAL_CLI_EMAIL)
        .await?
        .ok_or_else(|| DomainError::not_found("local CLI workspace not found"))?;
    let uid = PublicId::parse(IdKind::User, &user.id)?;
    let ctx = app
        .auth_org
        .build_auth_context(PrincipalKind::User, uid, true)
        .await?;
    Ok((app, ctx))
}

pub(super) async fn open_local(
    cli: &Cli,
    run_id: PublicId,
    write: bool,
    allow_local_exec: bool,
) -> DomainResult<(
    cobordum_app::Application,
    cobordum_domain::rbac::AuthContext,
    PublicId,
    PublicId,
)> {
    let (app, ctx) = local_context(cli, write, allow_local_exec).await?;
    let missing = || DomainError::not_found("saved factory run not found in this database");
    let row = app
        .deps
        .resources
        .get(KIND_FACTORY_RUN, &run_id.encode())
        .await?
        .ok_or_else(missing)?;
    let org = PublicId::parse(
        IdKind::Organization,
        row.org_id.as_deref().ok_or_else(missing)?,
    )?;
    let project = PublicId::parse(
        IdKind::Project,
        row.project_id.as_deref().ok_or_else(missing)?,
    )?;
    Ok((app, ctx, org, project))
}
