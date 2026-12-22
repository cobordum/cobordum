//! Exercise the real CLI against a scripted control plane. No model or
//! project at the user's configured URL participates in these tests.
#![allow(clippy::unwrap_used)]
use cobordum_domain::public_id::{IdKind, PublicId};
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

struct Remote {
    server: MockServer,
    org: PublicId,
    project: PublicId,
    root: PublicId,
    child: PublicId,
}

impl Remote {
    async fn start() -> Self {
        let api = Self {
            server: MockServer::start().await,
            org: PublicId::new(IdKind::Organization),
            project: PublicId::new(IdKind::Project),
            root: PublicId::new(IdKind::Agent),
            child: PublicId::new(IdKind::Agent),
        };
        let config = PublicId::new(IdKind::AgentConfig);
        let agent = json!({
            "id":api.root,"org_id":api.org,"project_id":api.project,"root_agent_id":api.root,
            "name":"Root","depth":0,"state":"active","activity_state":"idle","turn_counter":1,
            "current_config_id":config,
            "created_at":"2026-03-01T10:00:00Z","updated_at":"2026-03-01T10:00:00Z"
        });
        Mock::given(method("POST"))
            .and(path(api.path("agent-configs")))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id":config})))
            .mount(&api.server)
            .await;
        Mock::given(method("POST")).and(path(api.path("agents"))).respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "agent":agent,"turn_summary":{
                "turn_id":PublicId::new(IdKind::AgentTurn),"final_response":"Root complete","invoked_tools":["spawn_agent"],
                "triggered_guardrails":[],"contract_violations":0,"total_input_tokens":3,"total_output_tokens":4,"latency_ms":10
            }
        }))).mount(&api.server).await;
        api
    }

    fn path(&self, suffix: &str) -> String {
        format!(
            "/api/v1/orgs/{}/projects/{}/{suffix}",
            self.org, self.project
        )
    }

    async fn invoke(&self, swarm: bool, json: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cobordum"));
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        let work = tempfile::tempdir().unwrap();
        command.current_dir(work.path());
        if swarm {
            command
                .args(["swarm", "run"])
                .arg(examples.join("swarm-research-review.yaml"));
        } else {
            command
                .arg("run")
                .arg(examples.join("agent-assistant.yaml"))
                .args(["-m", "Test"]);
        }
        command
            .env("COBORDUM_URL", self.server.uri())
            .env("COBORDUM_TOKEN", "synthetic")
            .env("COBORDUM_ORG", self.org.encode())
            .env("COBORDUM_PROJECT", self.project.encode())
            .env_remove("COBORDUM_SANDBOX_MODE")
            .env_remove("COBORDUM_DATABASE_URL")
            .env_remove("RUST_LOG");
        if json {
            command.arg("--json");
        }
        let out = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 0);
        out
    }

    async fn tree(&self) {
        let parent = self.root;
        let child = json!({
            "id":self.child,"org_id":self.org,"project_id":self.project,"root_agent_id":parent,
            "name":"Child","depth":1,"parent_agent_id":parent,"state":"active","activity_state":"idle","turn_counter":2,
            "current_config_id":PublicId::new(IdKind::AgentConfig),"subagent_key":"reviewer",
            "created_at":"2026-03-01T10:00:00Z","updated_at":"2026-03-01T10:00:00Z"
        });
        let calls = AtomicUsize::new(0);
        Mock::given(method("GET"))
            .and(path(self.path("agents")))
            .and(query_param("parent_agent_id", parent.encode()))
            .respond_with(move |r: &Request| {
                let mut item = child.clone();
                if r.url
                    .query_pairs()
                    .any(|(k, v)| k == "cursor" && v == "page2")
                {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        item["activity_state"] = "running".into();
                    }
                    ResponseTemplate::new(200).set_body_json(json!({"data":[item]}))
                } else {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"data":[],"next_cursor":"page2"}))
                }
            })
            .expect(8..)
            .mount(&self.server)
            .await;
        Mock::given(method("GET"))
            .and(path(self.path("agents")))
            .and(query_param("parent_agent_id", self.child.encode()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"agents":[]})))
            .mount(&self.server)
            .await;
        let checks = AtomicUsize::new(0);
        Mock::given(method("GET"))
            .and(path(
                self.path(&format!("agents/{}/inputs/backlog", self.child)),
            ))
            .respond_with(move |_: &Request| {
                let inputs = if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                    json!([{"state":"received"}])
                } else {
                    json!([])
                };
                ResponseTemplate::new(200).set_body_json(json!({"inputs":inputs}))
            })
            .expect(3..)
            .mount(&self.server)
            .await;
    }

    fn events(&self) -> Vec<Value> {
        let turn = PublicId::new(IdKind::AgentTurn);
        (1..=501).map(|seq| {
            let mut event=json!({
                "id":PublicId::new(IdKind::AgentEvent),"org_id":self.org,"project_id":self.project,
                "agent_id":self.child,"root_agent_id":self.root,"turn_id":turn,"turn_sequence":2,
                "is_opening_event":seq==1,"sequence":seq,"created_at":"2026-03-01T10:00:00Z"
            });
            let fields=match seq {
                1=>json!({"event_kind":"agent_input","agent_input_id":PublicId::new(IdKind::AgentInput),"input_kind":"content","content_blocks":[]}),
                2|500|501=>json!({
                    "event_kind":"model_output","model_call_context_id":PublicId::new(IdKind::ModelCallContext),
                    "stop_reason":if seq==500{"max_tokens"}else{"end_turn"},
                    "content_blocks":[{"type":"text","text":match seq {2=>"stale",500=>"completed ",_=>"answer"}}]
                }),
                _=>json!({"event_kind":"context_checkpoint","context_checkpoint_id":PublicId::new(IdKind::ContextCheckpoint),"summarized_through_event_sequence":1,"summary":"earlier"}),
            };
            event.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
            event
        }).collect()
    }
}

#[tokio::test]
async fn settled_children_include_the_terminal_response_across_event_pages() {
    let api = Remote::start().await;
    api.tree().await;
    let events = api.events();
    for (after, page) in [("0", &events[..500]), ("500", &events[500..])] {
        Mock::given(method("GET"))
            .and(path(api.path(&format!("agents/{}/events", api.child))))
            .and(query_param("after_sequence", after))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"events":page})))
            .expect(1)
            .mount(&api.server)
            .await;
    }
    let out = api.invoke(false, true).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["subagents"][0]["id"], json!(api.child));
    assert_eq!(
        report["subagents"][0]["latest_response"],
        "completed answer"
    );
    assert_eq!(report["subagents"][0]["stop_reason"], "end_turn");
}

#[tokio::test]
async fn incomplete_reports_tell_the_user_which_agent_already_launched() {
    for failing_event in [false, true] {
        let api = Remote::start().await;
        let suffix = if failing_event {
            api.tree().await;
            format!("agents/{}/events", api.child)
        } else {
            "agents".to_string()
        };
        Mock::given(method("GET"))
            .and(path(api.path(&suffix)))
            .respond_with(ResponseTemplate::new(503))
            .mount(&api.server)
            .await;
        let out = api.invoke(false, true).await;
        let message = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && out.stdout.is_empty());
        assert!(
            message.contains(&api.root.encode()) && message.contains("503"),
            "{message}"
        );
        assert_eq!(
            api.server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .count(),
            2
        );
    }
}

#[tokio::test]
async fn malformed_launch_and_changed_turn_do_not_invite_a_second_launch() {
    for changed in [false, true] {
        let api = Remote::start().await;
        if changed {
            api.tree().await;
            let mut opening = api.events().remove(0);
            opening["turn_sequence"] = json!(3);
            Mock::given(method("GET"))
                .and(path(api.path(&format!("agents/{}/events", api.child))))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"events":[opening]})))
                .expect(1)
                .mount(&api.server)
                .await;
        } else {
            Mock::given(method("POST"))
                .and(path(api.path("agents")))
                .respond_with(
                    ResponseTemplate::new(201).set_body_json(json!({"agent":{"id":api.root}})),
                )
                .with_priority(1)
                .expect(1)
                .mount(&api.server)
                .await;
        }
        let out = api.invoke(false, true).await;
        assert!(!out.status.success() && out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&api.root.encode()) && err.contains("before launching again"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn remote_swarm_surfaces_paused_and_incomplete_in_text_and_json() {
    for outcome in ["paused", "incomplete"] {
        let api = Remote::start().await;
        Mock::given(method("POST")).and(path(api.path("swarms/run")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"report":{
                "outcome":outcome,"swarm_name":"test","effective_hash":"abc","entrypoint":"review","execution_order":["review"],"agents":[],
                "spawned_subagents":[{"id":api.child,"parent_agent_id":api.root,"name":"child","depth":1,"state":"active","activity_state":"waiting_on_interaction"}],
                "entrypoint_response":"","total_input_tokens":0,"total_output_tokens":0,"total_latency_ms":10
            }}))).mount(&api.server).await;
        let text = api.invoke(true, false).await;
        let summary = String::from_utf8_lossy(&text.stderr);
        assert_eq!(text.status.success(), outcome == "paused", "{summary}");
        assert!(
            summary.contains(&format!("outcome={outcome}"))
                && summary.contains("activity=waiting_on_interaction"),
            "{summary}"
        );
        let json = api.invoke(true, true).await;
        assert_eq!(json.status.success(), outcome == "paused");
        let report: Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(report["outcome"], outcome);
    }
}
