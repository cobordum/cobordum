//! Exercise the real HTTP entry points and the collector with distinct turns.
use super::*;

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const CALLER: &str = "00f067aa0ba902b7";
const OTHER: &str = "1234567890abcdef";

async fn submit(
    f: &Fixture,
    path: &str,
    key: &str,
    parent: &str,
    body: &Value,
    status: u16,
) -> Value {
    let response = f
        .client
        .post(f.url(path))
        .bearer_auth(&f.token)
        .json(body)
        .header("traceparent", parent)
        .header("idempotency-key", key)
        .send()
        .await
        .unwrap();
    let code = response.status();
    let data: Value = response.json().await.unwrap();
    assert_eq!(code, status, "{data}");
    data
}

async fn get_trace(f: &Fixture, agent: &str, turn: &str, query: &str) -> Value {
    f.client
        .get(f.url(&format!("agents/{agent}/turns/{turn}/trace{query}")))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn validate(trace: &Value, trace_id: &str, parent: Option<&str>) -> Vec<String> {
    let spans = trace["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans[0]["name"], "invoke_agent");
    assert_eq!(spans[0]["parentSpanId"].as_str(), parent);
    for span in spans {
        assert_eq!(span["traceId"], trace_id);
        assert_ne!(span["spanId"].as_str(), parent);
    }
    for event in &spans[1..] {
        assert_eq!(event["parentSpanId"], spans[0]["spanId"]);
    }
    spans
        .iter()
        .map(|span| span["spanId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn trace_context_survives_queue_replay_and_input_retirement() {
    let (f, model, collector, exporter) = trace_fixture(3, 3).await;
    let parent = format!("00-{TRACE}-{CALLER}-01");
    let other = format!("00-{TRACE}-{OTHER}-00");
    let launch = json!({
        "config_source":{"source_format":"json","source":{"instruction":"fixture","model":{"provider_config":"scripted","name":"demo"}}},
        "initial_input":{"content_blocks":[{"type":"text","text":"launch"}]},
        "sync":true
    });
    let launched = submit(&f, "agents", "launch", &parent, &launch, 201).await;
    assert!(!launched.to_string().contains(TRACE));
    let agent = launched["agent"]["id"].as_str().unwrap();
    let first = launched["turn_summary"]["turn_id"].as_str().unwrap();
    let retry = submit(&f, "agents", "launch", &other, &launch, 200).await;
    assert_eq!(retry["agent"]["id"], agent);
    let a = get_trace(&f, agent, first, "").await;
    let ids = validate(&a, TRACE, Some(CALLER));
    let native = get_trace(&f, agent, first, "?variant=langfuse").await;
    let local_id = |turn: &str| {
        hex::encode(
            PublicId::parse(IdKind::AgentTurn, turn)
                .unwrap()
                .uuid()
                .as_bytes(),
        )
    };
    validate(&native, &local_id(first), None);

    let path = format!("agents/{agent}/inputs");
    let due = chrono::Utc::now() + chrono::Duration::minutes(1);
    let queued = json!({"message":"scheduled", "scheduled_for":due});
    let created = submit(&f, &path, "queue", &other, &queued, 201).await;
    let retry = submit(&f, &path, "queue", &parent, &queued, 200).await;
    assert_eq!(created["agent_input"], retry["agent_input"]);
    let id = created["agent_input"]["id"].as_str().unwrap();
    let agent_id = PublicId::parse(IdKind::Agent, agent).unwrap();
    f.app
        .deps
        .resources
        .release_scheduled_input(id, agent, due, 50)
        .await
        .unwrap()
        .unwrap();
    let runtime = &f.app.agent_runtime;
    let row = runtime
        .next_runnable_input(agent_id)
        .await
        .unwrap()
        .unwrap();
    let (_, shutdown) = tokio::sync::watch::channel(false);
    let summary = runtime
        .run_worker_turn(agent_id, row, &shutdown)
        .await
        .unwrap();
    let second = summary.turn_id.encode();
    let resources = &f.app.deps.resources;
    let terminal = resources.get("agent_input", id).await.unwrap().unwrap();
    assert!(
        resources
            .retire_input(&terminal, chrono::Utc::now())
            .await
            .unwrap()
    );
    assert!(resources.get("agent_input", id).await.unwrap().is_none());
    submit(&f, &path, "queue", &parent, &queued, 409).await;
    let b = get_trace(&f, agent, &second, "?variant=otel").await;
    let ids2 = validate(&b, TRACE, Some(OTHER));
    assert!(ids2.iter().all(|id| !ids.contains(id)));

    let malformed = format!("00-{TRACE}-{CALLER}-01-suffix");
    let invalid = submit(
        &f,
        &path,
        "invalid",
        &malformed,
        &json!({"message":"bad header","sync":true}),
        201,
    )
    .await;
    let third = invalid["turn_summary"]["turn_id"].as_str().unwrap();
    let c = get_trace(&f, agent, third, "").await;
    validate(&c, &local_id(third), None);
    for turn in [first, &second, third] {
        f.await_job(
            TRACE_JOB,
            &format!("otd_{}_{turn}", exporter["id"].as_str().unwrap()),
            "delivered",
            1,
        )
        .await;
    }
    for call in model.received_requests().await.unwrap() {
        assert!(!String::from_utf8_lossy(&call.body).contains(TRACE));
        assert!(!call.headers.contains_key("traceparent"));
    }
    let delivered = collector.received_requests().await.unwrap();
    for trace in [a, b, c] {
        assert_eq!(
            delivered
                .iter()
                .filter(|r| r.body_json::<Value>().unwrap() == trace)
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn trace_context_ignores_invalid_and_duplicate_headers() {
    let f = Fixture::new().await;
    let valid = format!("00-{TRACE}-{CALLER}-01");
    for invalid in [
        format!("{valid}-suffix"),
        format!("00-{TRACE}-0000000000000000-01"),
        format!("00-{}-{CALLER}-01", "0".repeat(32)),
        format!("00-{TRACE}-{CALLER}-zz"),
        format!("00-{}-{CALLER}-01", TRACE.to_uppercase()),
    ] {
        let response = f
            .client
            .get(format!("{}/healthz", f.base))
            .header("traceparent", &invalid)
            .send()
            .await
            .unwrap();
        assert_ne!(response.headers()["traceparent"], invalid);
    }
    let response = f
        .client
        .get(format!("{}/healthz", f.base))
        .header("traceparent", &valid)
        .header("traceparent", &valid)
        .send()
        .await
        .unwrap();
    assert_ne!(response.headers()["traceparent"], valid);
}

/// The model first asks the user something, so the first turn pauses.
async fn paused_turn(
    f: Fixture,
    resumed: u64,
    exports: u64,
) -> (Fixture, [MockServer; 2], String, String, String) {
    let (f, model, collector, exporter) = trace_fixture_in(f, resumed, exports).await;
    let input =
        json!({"questions":[{"prompt":"Continue?","options":[{"label":"Yes"}]}]}).to_string();
    let chunk = json!({
        "id":"call","object":"chat.completion.chunk","model":"provider-slug",
        "choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{
            "index":0,"id":"call_1","type":"function",
            "function":{"name":"ask_question","arguments":input}
        }]},"finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}
    });
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
            "text/event-stream",
        ))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&model)
        .await;
    let launch = json!({
        "config_source":{"source_format":"json","source":{
            "instruction":"fixture","model":{"provider_config":"scripted","name":"demo"},
            "tools":{"ask_question":{"enabled":true}}
        }},
        "initial_input":{"content_blocks":[{"type":"text","text":"launch"}]},
        "sync":true
    });
    let parent = format!("00-{TRACE}-{CALLER}-01");
    let launched = submit(&f, "agents", "launch", &parent, &launch, 201).await;
    let summary = &launched["turn_summary"];
    assert!(summary["paused_on_interaction"].is_string(), "{launched}");
    let agent = launched["agent"]["id"].as_str().unwrap().to_owned();
    let turn = summary["turn_id"].as_str().unwrap().to_owned();
    let form = summary["paused_on_interaction"]
        .as_str()
        .unwrap()
        .to_owned();
    let job = format!("otd_{}_{turn}", exporter["id"].as_str().unwrap());
    let resources = &f.app.deps.resources;
    assert!(resources.get(TRACE_JOB, &job).await.unwrap().is_none());
    (f, [model, collector], agent, form, job)
}

/// The trace of the paused turn, with the result of its tool.
fn exported(trace: &Value) {
    validate(trace, TRACE, Some(CALLER));
    let spans = trace["resourceSpans"][0]["scopeSpans"][0]["spans"].to_string();
    assert!(spans.contains("ask_question"), "{spans}");
}

#[tokio::test]
async fn a_paused_turn_is_exported_once_its_question_is_answered() {
    let (f, [_model, collector], agent, form, job) = paused_turn(Fixture::new().await, 1, 2).await;
    let answer = json!({"answers":[{"option_indices":[0]}]});
    let path = format!("agents/{agent}/interactions/{form}/resolve");
    f.post(&path, answer, 200).await;
    f.await_job(TRACE_JOB, &job, "delivered", 1).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while collector.received_requests().await.unwrap().len() < 2 {
        assert!(tokio::time::Instant::now() < deadline, "the answer's turn");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let sent = collector.received_requests().await.unwrap();
    let traces: Vec<Value> = sent.iter().map(|r| r.body_json().unwrap()).collect();
    exported(
        traces
            .iter()
            .find(|t| t.to_string().contains(TRACE))
            .unwrap(),
    );
}

#[tokio::test]
async fn a_paused_turn_is_exported_when_it_is_canceled_or_its_agent_archived() {
    for action in ["cancel", "archive"] {
        let (f, [_model, collector], agent, _, job) = paused_turn(Fixture::new().await, 0, 1).await;
        f.post(&format!("agents/{agent}/{action}"), json!({}), 200)
            .await;
        f.await_job(TRACE_JOB, &job, "delivered", 1).await;
        let sent = collector.received_requests().await.unwrap();
        exported(&sent[0].body_json().unwrap());
    }
}

/// The model calls a tool. Its next answer is an error, or never arrives.
#[tokio::test]
async fn a_turn_without_an_outcome_is_exported_once() {
    for canceled in [false, true] {
        let (f, model, collector, _) = trace_fixture_in(Fixture::new().await, 0, 1).await;
        let chunk = json!({
            "id":"call","object":"chat.completion.chunk","model":"provider-slug",
            "choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{
                "index":0,"id":"call_1","type":"function",
                "function":{"name":"get_current_time","arguments":"{}"}
            }]},"finish_reason":"tool_calls"}],
            "usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}
        });
        let tool = ResponseTemplate::new(200).set_body_raw(
            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
            "text/event-stream",
        );
        let end = if canceled {
            ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(60))
        } else {
            ResponseTemplate::new(400)
        };
        for (priority, times, reply) in [(1, 1, tool), (2, 9, end)] {
            Mock::given(method("POST"))
                .respond_with(reply)
                .up_to_n_times(times)
                .with_priority(priority)
                .mount(&model)
                .await;
        }
        let launch = json!({
            "config_source":{"source_format":"json","source":{
                "instruction":"fixture","model":{"provider_config":"scripted","name":"demo"},
                "tools":{"get_current_time":{"enabled":true}}
            }},
            "initial_input":{"content_blocks":[{"type":"text","text":"launch"}]}
        });
        let parent = format!("00-{TRACE}-{CALLER}-01");
        let launched = submit(&f, "agents", "launch", &parent, &launch, 201).await;
        let agent = launched["agent"]["id"].as_str().unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let wait = async |server: &MockServer, count: usize| {
            while server.received_requests().await.unwrap().len() < count {
                assert!(tokio::time::Instant::now() < deadline, "{canceled} {count}");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        wait(&model, 2).await;
        if canceled {
            f.post(&format!("agents/{agent}/cancel"), json!({}), 200)
                .await;
        }
        wait(&collector, 1).await;
        let sent = collector.received_requests().await.unwrap();
        let trace: Value = sent[0].body_json().unwrap();
        validate(&trace, TRACE, Some(CALLER));
        assert!(trace.to_string().contains("get_current_time"), "{trace}");
    }
}

#[tokio::test]
async fn a_failed_export_does_not_undo_an_answer_or_a_cancellation() {
    for answered in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("trace.db").display());
        let store = Arc::new(UnifiedSqlStore::connect(&url).await.unwrap());
        let (addr, app) = spawn_server_with_store(true, store).await;
        let f = Fixture::at(addr, app).await;
        let (f, _servers, agent, form, job) = paused_turn(f, u64::from(answered), 0).await;
        let db = sqlx::SqlitePool::connect(&url).await.unwrap();
        sqlx::query(
            "CREATE TRIGGER reject_export BEFORE INSERT ON resources
             WHEN NEW.kind = 'otel_export_delivery'
             BEGIN SELECT RAISE(ABORT, 'export unavailable'); END",
        )
        .execute(&db)
        .await
        .unwrap();
        if answered {
            let path = format!("agents/{agent}/interactions/{form}/resolve");
            f.post(&path, json!({"answers":[{"option_indices":[0]}]}), 200)
                .await;
        } else {
            f.post(&format!("agents/{agent}/cancel"), json!({}), 200)
                .await;
        }
        let resources = &f.app.deps.resources;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let row = resources.get("agent", &agent).await.unwrap().unwrap();
            if row.payload["activity_state"] == "idle" {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "{}", row.payload);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(resources.get(TRACE_JOB, &job).await.unwrap().is_none());
    }
}
