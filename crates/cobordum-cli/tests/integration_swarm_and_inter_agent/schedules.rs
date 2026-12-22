use super::*;
use cobordum_app::platform_service::KIND_CRON_TRIGGER;
use cobordum_domain::cron::CronTriggerTarget;
use cobordum_domain::public_id::IdKind;
use serde_json::Value;
use std::sync::Mutex;

const TOOLS: &str = "tools:
  list_scheduled_messages: {permission: {mode: always_allow}}
  create_scheduled_message: {permission: {mode: always_allow}}
  delete_scheduled_message: {permission: {mode: always_allow}}";
const CREATE: &str = "create_scheduled_message";
const DELETE: &str = "delete_scheduled_message";
const LIST: &str = "list_scheduled_messages";

struct Fixture {
    app: Application,
    ctx: AuthContext,
    agent: AgentRecord,
    requested: Arc<Mutex<Option<(&'static str, Value)>>>,
}

impl Fixture {
    async fn new() -> Self {
        let requested = Arc::new(Mutex::new(None));
        let next = requested.clone();
        let app = scripted_app(move |_| {
            if let Some((name, body)) = next.lock().unwrap().take() {
                tool_call_resp(&PublicId::new(IdKind::ToolCall).encode(), name, body)
            } else {
                text_resp("done")
            }
        })
        .await;
        let (ctx, _, org, pid) = setup_user_org_project(&app).await;
        let (agent, _) = launch(&app, &ctx, org, pid, TOOLS, None).await;
        Self {
            app,
            ctx,
            agent,
            requested,
        }
    }

    async fn invoke(&self, name: &'static str, input: Value) -> ToolCallRecord {
        *self.requested.lock().unwrap() = Some((name, input));
        let (_, summary) = self
            .app
            .agent_runtime
            .enqueue_and_run_agent_turn(
                self.agent.id,
                new_msg("Update my reminders"),
                None,
                TaintLevel::Internal,
                true,
            )
            .await
            .unwrap();
        let turn = summary.unwrap().turn_id;
        let row = self
            .app
            .deps
            .resources
            .list(KIND_TOOL_CALL, None, None, None, false)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.payload["turn_id"] == turn.encode())
            .unwrap();
        serde_json::from_value(row.payload).unwrap()
    }
    async fn success(&self, name: &'static str, input: Value) -> Value {
        let call = self.invoke(name, input).await;
        assert_eq!(call.outcome, Some(ToolCallOutcome::Succeeded), "{call:?}");
        call.structured_data.unwrap()
    }
}

#[tokio::test]
async fn self_schedules_do_not_control_operator_work() {
    let f = Fixture::new().await;
    let a = &f.agent;
    let operator = f
        .app
        .platform
        .create_cron_trigger(
            &f.ctx,
            a.org_id,
            a.project_id,
            "Managed",
            "0 8 * * *",
            "UTC",
            "Operator",
            CronTriggerTarget::Agent {
                agent_id: a.id,
                delivery_mode: "queued".into(),
            },
        )
        .await
        .unwrap();
    let (scheduled, _, _) = f
        .app
        .agent_runtime
        .send_input_with_options(
            &f.ctx,
            a.org_id,
            a.project_id,
            a.id,
            new_msg("External"),
            AgentInputDeliveryMode::Queued,
            None,
            false,
            Some(f.app.deps.clock.now() + std::time::Duration::from_secs(86400)),
            false,
        )
        .await
        .unwrap();
    let mine = f
        .success(CREATE, json!({"message":"My cron","cron":"0 9 * * *"}))
        .await;
    let once = f
        .success(CREATE, json!({"message":"Mine","delay_seconds":600}))
        .await;
    let listed = f.success(LIST, json!({})).await;
    assert_eq!(listed["cron_schedules"].as_array().unwrap().len(), 1);
    assert_eq!(listed["scheduled_messages"].as_array().unwrap().len(), 1);
    assert_eq!(listed["cron_schedules"][0]["id"], mine["id"]);
    assert_eq!(listed["scheduled_messages"][0]["id"], once["id"]);
    for id in [operator.id, scheduled.id] {
        let call = f.invoke(DELETE, json!({"id":id})).await;
        assert_ne!(call.outcome, Some(ToolCallOutcome::Succeeded));
    }
    for id in [&mine["id"], &once["id"]] {
        assert_eq!(f.success(DELETE, json!({"id":id})).await["deleted"], true);
        assert_ne!(
            f.invoke(DELETE, json!({"id":id})).await.outcome,
            Some(ToolCallOutcome::Succeeded)
        );
    }
    assert_eq!(inputs(&f.app, "scheduled").await[0].id, scheduled.id);
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_CRON_TRIGGER, &operator.id.encode())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn self_schedules_reject_conflicting_or_mistyped_timing_before_writes() {
    let f = Fixture::new().await;
    for args in [
        json!({"cron":"* * * * *","delay_seconds":1}),
        json!({"timestamp":"2035-09-11T00:00:00Z","delay_seconds":2}),
        json!({"timezone":"UTC","delay_seconds":2}),
        json!({"timestamp":123,"delay_seconds":3}),
        json!({"cron":"0 9 * * *","timezone":123}),
        json!({"delay_seconds":i64::MAX}),
        json!({"delay_seconds":1,"foo":"bar"}),
    ] {
        let mut req = args.clone();
        req["message"] = json!("Hello");
        let call = f.invoke(CREATE, req).await;
        assert_ne!(call.outcome, Some(ToolCallOutcome::Succeeded), "{args}");
    }
    assert!(inputs(&f.app, "scheduled").await.is_empty());
    assert!(
        f.app
            .deps
            .resources
            .list(KIND_CRON_TRIGGER, None, None, None, false)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn recurring_self_schedule_retains_provenance_after_an_edit_and_two_firings() {
    let f = Fixture::new().await;
    let mine = f
        .success(CREATE, json!({"message":"My cron","cron":"0 9 * * *"}))
        .await;
    let id = PublicId::parse(IdKind::CronTrigger, mine["id"].as_str().unwrap()).unwrap();
    let a = &f.agent;
    f.app
        .platform
        .update_cron(
            &f.ctx,
            a.org_id,
            a.project_id,
            id,
            cobordum_app::platform_service::CronPatch {
                name: Some("Renamed".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for _ in 0..2 {
        let run = f
            .app
            .platform
            .run_cron(&f.ctx, a.org_id, a.project_id, id, None)
            .await
            .unwrap();
        let input = f
            .app
            .deps
            .resources
            .get(KIND_AGENT_INPUT, &run.agent_input_id.unwrap().encode())
            .await
            .unwrap()
            .unwrap();
        let input: AgentInputRecord = serde_json::from_value(input.payload).unwrap();
        assert_eq!(input.initial_taint, TaintLevel::Internal);
        run_next(&f.app, a.id).await;
    }
    assert_eq!(
        f.success(LIST, json!({})).await["cron_schedules"][0]["id"],
        mine["id"]
    );
    f.success(DELETE, json!({"id":id})).await;
}
