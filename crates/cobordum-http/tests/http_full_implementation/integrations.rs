//! Exercise real HTTP handlers and SQLite transactions using loopback only.
//! Hold each agent's runtime lease so no model or provider can be reached.
use super::*;
use cobordum_app::platform_service::{KIND_INTEGRATION, KIND_INTEGRATION_SUB};
use cobordum_domain::agent_config::ConfigSourceFormat;
use cobordum_domain::error::DomainResult;
use cobordum_domain::sandbox_contract::TaintLevel;
use cobordum_domain::secret::{EncryptedSecretEnvelope, SecretEnvelopeAad};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tokio::time::{Duration, sleep, timeout};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct Fixture {
    app: Application,
    base: String,
    org: String,
    project: String,
    agent: String,
    user: PublicId,
    token: String,
    client: reqwest::Client,
}

impl Fixture {
    async fn new() -> Self {
        let (addr, app) = spawn_server(true).await;
        Self::at(addr, app).await
    }
    async fn at(addr: SocketAddr, app: Application) -> Self {
        let email = format!("{}@example.org", Uuid::new_v4());
        let (user, token, org, project, _) = setup_user_org_project(&app, &email).await;
        let mut f = Self {
            app,
            base: format!("http://{addr}"),
            org,
            project,
            agent: String::new(),
            user,
            token,
            client: reqwest::Client::new(),
        };
        f.agent = f.create_agent(&f.project).await;
        f
    }
    fn org_url(&self) -> String {
        format!("{}/api/v1/orgs/{}", self.base, self.org)
    }
    fn url(&self, path: &str) -> String {
        format!("{}/projects/{}/{}", self.org_url(), self.project, path)
    }
    async fn post(&self, path: &str, body: Value, status: u16) -> Value {
        let response = self
            .client
            .post(self.url(path))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let actual = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(actual, status, "{path} response: {text}");
        serde_json::from_str(&text).unwrap()
    }
    async fn create_agent(&self, project: &str) -> String {
        let response: Value = self
            .client
            .post(format!("{}/assistant-agents", self.org_url()))
            .bearer_auth(&self.token)
            .json(&json!({"project_id":project,"name":"Delivery fixture"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let agent = response["agent"]["id"].as_str().unwrap();
        self.app
            .deps
            .events
            .try_acquire_runtime_lock(
                PublicId::parse(IdKind::Agent, agent).unwrap(),
                "delivery-fixture",
                120,
            )
            .await
            .unwrap()
            .unwrap();
        agent.to_owned()
    }
    async fn integration(&self, kind: &str, settings: Value) -> String {
        let created = self
            .post(
                "integrations",
                json!({"name":format!("f{:.24}", Uuid::new_v4().simple().to_string()),"kind":kind}),
                201,
            )
            .await;
        let id = created["integration"]["id"].as_str().unwrap();
        self.post(
            &format!("integrations/{id}/setup"),
            json!({"settings":settings,"credentials":{"signing_secret":"test-key"}}),
            200,
        )
        .await;
        id.to_owned()
    }
    async fn attach(&self, id: &str, agent: &str, status: u16) -> Value {
        self.post(&format!("integrations/{id}/subscriptions"),json!({"agent_id":agent,"event_kinds":["message"],"conversation_kind":"channel","conversation_key":"C100"}),status).await
    }
    async fn slack(&self, id: &str, team: &str) -> usize {
        self.slack_event(json!({"team_id":team,"event_id":id,"event":{"type":"message","channel":"C100","text":"fixture"}})).await
    }
    async fn slack_event(&self, body: Value) -> usize {
        let body = body.to_string();
        let ts = self.app.deps.clock.now().timestamp();
        let mut mac = HmacSha256::new_from_slice(b"test-key").unwrap();
        mac.update(format!("v0:{ts}:{body}").as_bytes());
        let sig = format!("v0={}", hex::encode(mac.finalize().into_bytes()));
        let result: Value = self
            .client
            .post(format!("{}/api/integrations/slack/events", self.base))
            .header("content-type", "application/json")
            .header("x-slack-request-timestamp", ts)
            .header("x-slack-signature", sig)
            .body(body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        result["dispatched"].as_u64().unwrap() as usize
    }
    async fn inputs(&self, agent: &str) -> Vec<StoredResource> {
        self.app
            .deps
            .resources
            .list(KIND_AGENT_INPUT, Some(&self.org), None, Some(agent), false)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn one_slack_message_starts_one_turn() {
    let f = Fixture::new().await;
    let itg = f.integration("slack_thread", json!({})).await;
    f.attach(&itg, &f.agent, 201).await;
    let send = async |id: &str, event: Value| {
        let mut full = json!({"channel":"C100","type":"message","text":"deploy","user":"U1"});
        full.as_object_mut()
            .unwrap()
            .extend(event.as_object().unwrap().clone());
        f.slack_event(json!({"team_id":"T1","api_app_id":"A1","event_id":id,"event":full}))
            .await
    };
    // One mention arrives as two events with different IDs.
    assert_eq!(
        send("E1", json!({"type":"app_mention","ts":"1.1"})).await,
        1
    );
    assert_eq!(send("E2", json!({"ts":"1.1"})).await, 0);
    for (id, ignored) in [
        (
            "E3",
            json!({"ts":"1.2","subtype":"message_changed","text":null}),
        ),
        ("E4", json!({"ts":"1.3","subtype":"message_deleted"})),
        ("E5", json!({"ts":"1.4","subtype":"channel_join"})),
        ("E6", json!({"ts":"1.5","text":" "})),
        ("E7", json!({"ts":"1.6","bot_id":"B1","app_id":"A1"})),
        (
            "E8",
            json!({"ts":"1.7","bot_id":"B1","bot_profile":{"app_id":"A1"}}),
        ),
    ] {
        assert_eq!(send(id, ignored).await, 0, "{id}");
    }
    for (id, accepted) in [
        ("E9", json!({"ts":"1.8"})),
        ("E10", json!({"ts":"1.9","subtype":"thread_broadcast"})),
        (
            "E11",
            json!({"ts":"2.0","subtype":"bot_message","bot_id":"B2","app_id":"A2"}),
        ),
    ] {
        assert_eq!(send(id, accepted).await, 1, "{id}");
    }
    assert_eq!(f.inputs(&f.agent).await.len(), 4);
}

#[tokio::test]
async fn only_new_github_content_starts_a_turn() {
    let f = Fixture::new().await;
    let created = f
        .post(
            "integrations",
            json!({"name":"hub","kind":"github_pr"}),
            201,
        )
        .await;
    let prefix = format!("integrations/{}", created["id"].as_str().unwrap());
    let credentials = json!({"app_id":"98765","private_key":"unused","webhook_secret":"test-key"});
    f.post(
        &format!("{prefix}/setup"),
        json!({"credentials":credentials}),
        200,
    )
    .await;
    let settings = json!({"settings":{"app_slug":"pay-bot"}});
    f.post(&format!("{prefix}/setup"), settings, 200).await;
    let subscription = json!({
        "agent_id":f.agent,"event_kinds":["discussion_comment","review_comment","commit"],
        "conversation_kind":"repository","conversation_key":"acme/pay"
    });
    f.post(&format!("{prefix}/subscriptions"), subscription, 201)
        .await;
    let comment = |action: &str, app: Value| {
        json!({"action":action,"issue":{"number":7},
            "comment":{"body":"please check","performed_via_github_app":app}})
    };
    let review = |login: &str| {
        json!({"action":"created","pull_request":{"number":7},
            "comment":{"body":"see here","user":{"login":login,"type":"Bot"}}})
    };
    let pull = |action: &str| json!({"action":action,"pull_request":{"number":7,"title":"Pay"}});
    for (index, (event, mut body, expected)) in [
        ("issue_comment", comment("created", Value::Null), 1),
        ("issue_comment", comment("edited", Value::Null), 0),
        ("issue_comment", comment("deleted", Value::Null), 0),
        ("issue_comment", comment("created", json!({"id":98765})), 0),
        ("issue_comment", comment("created", json!({"id":5})), 1),
        (
            "pull_request_review_comment",
            comment("deleted", Value::Null),
            0,
        ),
        ("pull_request_review_comment", review("pay-bot[bot]"), 0),
        ("pull_request_review_comment", review("lint-bot[bot]"), 1),
        ("pull_request", pull("opened"), 1),
        ("pull_request", pull("synchronize"), 1),
        ("pull_request", pull("labeled"), 0),
        ("push", json!({"head_commit":{"message":"fix"}}), 1),
        ("push", json!({"deleted":true,"head_commit":null}), 0),
    ]
    .into_iter()
    .enumerate()
    {
        body["repository"] = json!({"id":42,"full_name":"acme/pay"});
        let raw = body.to_string();
        let mut mac = HmacSha256::new_from_slice(b"test-key").unwrap();
        mac.update(raw.as_bytes());
        let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let request = f
            .client
            .post(format!("{}/api/integrations/github/events", f.base))
            .header("x-github-delivery", format!("delivery-{index}"))
            .header("x-github-event", event)
            .header("x-hub-signature-256", signature)
            .body(raw);
        let response = request.send().await.unwrap().error_for_status().unwrap();
        let result: Value = response.json().await.unwrap();
        assert_eq!(result["dispatched"], expected, "{event} {body}");
    }
}

#[tokio::test]
async fn a_button_in_a_slack_thread_reaches_the_agent_of_that_thread() {
    let f = Fixture::new().await;
    let itg = f.integration("slack_thread", json!({})).await;
    let thread = json!({"channel_id":"C1","thread_ts":"1700000000.000100"});
    f.post(
        &format!("integrations/{itg}/subscriptions"),
        json!({"agent_id":f.agent,"conversation":thread}),
        201,
    )
    .await;
    for (index, (place, expected)) in [
        (
            json!({"message":{"ts":"1700000001.1","thread_ts":"1700000000.000100"}}),
            1,
        ),
        (json!({"container":{"thread_ts":"1700000000.000100"}}), 1),
        (json!({"message":{"ts":"1700000000.000100"}}), 1),
        (json!({"message":{"ts":"1700000002.1"}}), 0),
        (
            json!({"message":{"ts":"1700000000.000100"},"actions":[{"action_id":"env",
                "selected_option":{"text":{"type":"plain_text","text":"Production"},"value":"prod"}}]}),
            1,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body = json!({"channel":{"id":"C1"},"trigger_id":format!("T{index}"),
            "actions":[{"action_id":"retry","value":"retry build"}]});
        body.as_object_mut()
            .unwrap()
            .extend(place.as_object().unwrap().clone());
        let raw = body.to_string();
        let ts = f.app.deps.clock.now().timestamp();
        let mut mac = HmacSha256::new_from_slice(b"test-key").unwrap();
        mac.update(format!("v0:{ts}:{raw}").as_bytes());
        let request = f
            .client
            .post(format!("{}/api/integrations/slack/actions", f.base))
            .header("content-type", "application/json")
            .header("x-slack-request-timestamp", ts)
            .header(
                "x-slack-signature",
                format!("v0={}", hex::encode(mac.finalize().into_bytes())),
            )
            .body(raw);
        let response = request.send().await.unwrap().error_for_status().unwrap();
        let result: Value = response.json().await.unwrap();
        assert_eq!(result["dispatched"], expected, "{body}");
    }
    let inputs = f.inputs(&f.agent).await;
    for text in [
        "[Slack action retry]: retry build",
        "[Slack action env]: prod",
    ] {
        let found = |row: &StoredResource| row.payload.to_string().contains(text);
        assert!(inputs.iter().any(found), "{text}");
    }
}

#[tokio::test]
async fn canceling_the_backlog_keeps_an_answer_to_a_paused_turn() {
    let f = Fixture::new().await;
    let itg = f.integration("slack_thread", json!({})).await;
    f.attach(&itg, &f.agent, 201).await;
    assert_eq!(f.slack("E1", "T1").await, 1);
    let resources = &f.app.deps.resources;
    let mut row = f.inputs(&f.agent).await.pop().unwrap();
    for (kind, status) in [("interaction_response", 409), ("content", 200)] {
        row.payload["input_kind"] = json!(kind);
        resources.upsert(row.clone()).await.unwrap();
        let path = format!("agents/{}/inputs/{}/cancel", f.agent, row.id);
        f.post(&path, json!({}), status).await;
    }
}

#[tokio::test]
async fn subscriptions_verify_target_tenant_and_revalidate_stored_rows() {
    let f = Fixture::new().await;
    let other: Value = f
        .client
        .post(format!("{}/projects", f.org_url()))
        .bearer_auth(&f.token)
        .json(&json!({"name":"Second"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let foreign = f
        .create_agent(other["project"]["id"].as_str().unwrap())
        .await;
    let itg = f.integration("slack_thread", json!({})).await;
    f.attach(&itg, &foreign, 404).await;
    let response = f.attach(&itg, &f.agent, 201).await;
    let sid = response["subscription"]["id"].as_str().unwrap();
    // Simulate an existing record created before project validation was introduced.
    let mut row = f
        .app
        .deps
        .resources
        .get(KIND_INTEGRATION_SUB, sid)
        .await
        .unwrap()
        .unwrap();
    row.payload["agent_id"] = json!(foreign);
    f.app.deps.resources.upsert(row).await.unwrap();
    assert_eq!(f.slack("first", "T1").await, 0);
    assert!(f.inputs(&foreign).await.is_empty());
}

#[tokio::test]
async fn concurrent_retries_queue_one_untrusted_input_per_delivery() {
    let f = Fixture::new().await;
    let itg = f.integration("slack_thread", json!({})).await;
    f.attach(&itg, &f.agent, 201).await;
    let counts = futures::future::join_all((0..8).map(|_| f.slack("same", "T1"))).await;
    assert_eq!(counts.iter().sum::<usize>(), 1, "dispatches: {counts:?}");
    assert_eq!(f.slack("same", "T1").await, 0);
    assert_eq!(f.slack("different", "T1").await, 1);
    let inputs = f.inputs(&f.agent).await;
    assert_eq!(inputs.len(), 2);
    assert!(
        inputs
            .iter()
            .all(|i| i.payload["initial_taint"] == json!(TaintLevel::Untrusted))
    );
}

#[tokio::test]
async fn subscription_replay_and_provider_tenant_routing() {
    let f = Fixture::new().await;
    let itg = f.integration("slack_thread", json!({"team_id":"T1"})).await;
    let first = f.attach(&itg, &f.agent, 201).await;
    let again = f.attach(&itg, &f.agent, 201).await;
    assert_eq!(first["subscription"]["id"], again["subscription"]["id"]);
    assert_eq!(f.slack("one", "T2").await, 0);
    assert_eq!(f.slack("one", "T1").await, 1);
    let canonical = f
        .post(
            &format!("integrations/{itg}/subscriptions"),
            json!({"agent_id":f.agent,"conversation":{"channel_id":"C100"}}),
            201,
        )
        .await;
    assert_eq!(canonical["id"], first["subscription"]["id"]);
    assert_eq!(canonical["conversation"], json!({"channel_id":"C100"}));
    let deleted = f
        .client
        .delete(f.url(&format!("integrations/{itg}")))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 204);
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_INTEGRATION, &itg)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.app
            .deps
            .resources
            .list(KIND_INTEGRATION_SUB, None, None, Some(&itg), false)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn both_destinations_recheck_the_manager_before_removal() {
    use cobordum_domain::error::ErrorCode;
    use cobordum_domain::rbac::{OrgRole, ProjectRole};

    let f = Fixture::new().await;
    let auth = &f.app.auth_org;
    let org = PublicId::parse(IdKind::Organization, &f.org).unwrap();
    let project = PublicId::parse(IdKind::Project, &f.project).unwrap();
    let owner = auth
        .build_auth_context(PrincipalKind::User, f.user, true)
        .await
        .unwrap();
    let (writer, _, _, _, _) = setup_user_org_project(&f.app, "editor@example.org").await;
    let writer_context = || auth.build_auth_context(PrincipalKind::User, writer, true);
    let invitation = auth
        .create_invitation(&owner, org, "editor@example.org", OrgRole::Member)
        .await
        .unwrap();
    auth.respond_invitation(&writer_context().await.unwrap(), invitation.id, true)
        .await
        .unwrap();
    auth.set_project_role(&owner, org, project, writer, ProjectRole::Developer)
        .await
        .unwrap();
    let prior = writer_context().await.unwrap();
    let hook = f
        .post(
            "event-webhooks",
            json!({
                "scope":{"type":"project"},"url":f.base,"event_types":["agent_input"]
            }),
            201,
        )
        .await;
    let exporter = f
        .post("otel-exporters", json!({"endpoint": f.base}), 201)
        .await;
    auth.set_project_role(&owner, org, project, writer, ProjectRole::Viewer)
        .await
        .unwrap();
    for (kind, row) in [
        (IdKind::EventWebhook, hook),
        (IdKind::OtelExporter, exporter),
    ] {
        let id = PublicId::parse(kind, row["id"].as_str().unwrap()).unwrap();
        let stale = f
            .app
            .platform
            .delete_delivery_destination(&prior, org, project, id)
            .await;
        assert_eq!(stale.unwrap_err().code, ErrorCode::Forbidden);
        f.app
            .platform
            .delete_delivery_destination(&owner, org, project, id)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn exporter_rejects_missing_credentials_and_preserves_endpoint_settings() {
    let f = Fixture::new().await;
    f.post(
        "otel-exporters",
        json!({"name":"private","endpoint_url":f.base,"auth_kind":"bearer_token"}),
        400,
    )
    .await;
    let created = f
        .post(
            "otel-exporters",
            json!({"endpoint":f.base,"encoding":"json"}),
            201,
        )
        .await;
    assert_eq!(created["endpoint"], f.base);
    assert_eq!(created["encoding"], "json");
    assert_eq!(created["auth_options"], json!({}));
    assert_eq!(created["secret_headers"], json!({}));
}

/// Earlier versions saved header values that no request can carry.
#[tokio::test]
async fn a_saved_exporter_that_breaks_a_newer_rule_can_be_corrected() {
    let f = Fixture::new().await;
    let created = f
        .post(
            "otel-exporters",
            json!({"endpoint":f.base,"headers":{"x-team":"design"}}),
            201,
        )
        .await;
    let id = created["id"].as_str().unwrap();
    let resources = &f.app.deps.resources;
    let mut tx = resources.begin_resource_write().await.unwrap();
    let prior = tx.lock("otel_exporter", id).await.unwrap().unwrap();
    let mut old = prior.clone();
    old.payload["headers"]["x-team"] = json!("diseño");
    tx.replace(&prior, &old).await.unwrap();
    tx.commit().await.unwrap();
    let path = f.url(&format!("otel-exporters/{id}"));
    let edit = async |change: Value| {
        let edit = f.client.patch(&path).bearer_auth(&f.token).json(&change);
        edit.send().await.unwrap().status()
    };
    assert_eq!(edit(json!({"name":"unchanged header"})).await, 400);
    let correction = json!({"enabled":false,"headers":{"x-team":"design"}});
    assert_eq!(edit(correction).await, 200);
}

#[tokio::test]
async fn webhook_scope_and_duplicate_selection_are_enforced() {
    let f = Fixture::new().await;
    let request = json!({"scope":{"type":"agent","agent_id":f.agent},"url":f.base,"event_types":["agent_input"]});
    let created = f.post("event-webhooks", request.clone(), 201).await;
    assert_eq!(created["scope"], request["scope"]);
    f.post("event-webhooks", request.clone(), 409).await;
    let path = f.url(&format!(
        "event-webhooks/{}",
        created["id"].as_str().unwrap()
    ));
    let edit = |enabled: bool| {
        f.client
            .patch(&path)
            .bearer_auth(&f.token)
            .json(&json!({"enabled":enabled}))
            .send()
    };
    assert_eq!(edit(false).await.unwrap().status(), 200);
    f.post("event-webhooks", request, 201).await;
    assert_eq!(edit(true).await.unwrap().status(), 409);
    f.post("event-webhooks",json!({"scope_type":"project","agent_id":f.agent,"url":f.base,"event_types":["agent_input"]}),400).await;
}

/// Agents of a deleted profile keep running, so its webhook still delivers.
#[tokio::test]
async fn a_webhook_can_be_changed_after_its_profile_was_deleted() {
    let f = Fixture::new().await;
    let post = async |path: String, body: Value| -> Value {
        let url = format!("{}/{path}", f.org_url());
        let sent = f.client.post(url).bearer_auth(&f.token).json(&body).send();
        let response = sent.await.unwrap().error_for_status().unwrap();
        response.json().await.unwrap()
    };
    let secret = json!({"name":"signing","kind":"generic","owner_kind":"org","payload":{"value":"local-only"}});
    let secret = post("secrets".into(), secret).await["secret"]["id"].clone();
    let grants = format!("secrets/{}/grants", secret.as_str().unwrap());
    let grant = post(grants.clone(), json!({"target_project_id":f.project})).await;
    let agent = f.app.deps.resources.get("agent", &f.agent).await;
    let config = agent.unwrap().unwrap().payload["current_config_id"].clone();
    let profile = f
        .post(
            "agent-profiles",
            json!({"name":"temporary","config":config}),
            201,
        )
        .await;
    let profile = profile["id"].as_str().unwrap();
    let hook = f
        .post("event-webhooks", json!({"scope":{"type":"profile","agent_profile_id":profile},"url":f.base,"event_types":["agent_input"],"signing_secret_id":secret}), 201)
        .await;
    let delete = |path: String| f.client.delete(path).bearer_auth(&f.token).send();
    let deleted = delete(f.url(&format!("agent-profiles/{profile}"))).await;
    assert!(deleted.unwrap().status().is_success());
    let path = f.url(&format!("event-webhooks/{}", hook["id"].as_str().unwrap()));
    let edit = async |change: Value| {
        let edit = f.client.patch(&path).bearer_auth(&f.token).json(&change);
        edit.send().await.unwrap().status()
    };
    for change in [
        json!({"url":format!("{}/moved", f.base)}),
        json!({"enabled":false}),
        json!({"enabled":true}),
    ] {
        assert_eq!(edit(change.clone()).await, 200, "{change}");
    }
    // Without its secret grant the webhook can still be switched off, but not on.
    let deleted = delete(format!(
        "{}/{grants}/{}",
        f.org_url(),
        grant["id"].as_str().unwrap()
    ))
    .await;
    assert!(deleted.unwrap().status().is_success());
    assert_eq!(edit(json!({"enabled":false})).await, 200);
    assert_eq!(edit(json!({"enabled":true})).await, 404);
}

impl Fixture {
    async fn secret(&self, name: &str, value: &str) -> String {
        let response:Value=self.client.post(format!("{}/secrets",self.org_url())).bearer_auth(&self.token)
            .json(&json!({"name":name,"kind":"generic","owner_kind":"project","owner_project_id":self.project,"payload":{"value":value}}))
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        response["secret"]["id"].as_str().unwrap().to_owned()
    }

    // A real committed event without dispatching a model request.
    async fn config_change(&self) -> AgentEvent {
        let ctx = self
            .app
            .auth_org
            .build_auth_context(PrincipalKind::User, self.user, true)
            .await
            .unwrap();
        let (_, event) = self
            .app
            .agent_runtime
            .update_agent_config_live(
                &ctx,
                PublicId::parse(IdKind::Organization, &self.org).unwrap(),
                PublicId::parse(IdKind::Project, &self.project).unwrap(),
                PublicId::parse(IdKind::Agent, &self.agent).unwrap(),
                "instruction: fixture\nmodel: {provider_config: local-ollama, name: test}\n",
                ConfigSourceFormat::Yaml,
                None,
            )
            .await
            .unwrap();
        event
    }

    async fn await_job(&self, kind: &str, id: &str, state: &str, attempts: u64) -> StoredResource {
        timeout(Duration::from_secs(8), async {
            loop {
                let row = self.app.deps.resources.get(kind, id).await.unwrap();
                if let Some(row) = row
                    && row.state.as_deref() == Some(state)
                    && row.payload["attempts"] == attempts
                {
                    return row;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("waiting for {id} to reach {state} in {attempts} attempts"))
    }

    async fn make_due(&self, mut job: StoredResource) {
        job.updated_at -= chrono::Duration::minutes(10);
        self.app.deps.resources.upsert(job).await.unwrap();
    }

    async fn race_recovery(&self) {
        let peer = Application::new(self.app.deps.clone());
        let (a, b) = tokio::join!(
            self.app.platform.run_maintenance_cycle(),
            peer.platform.run_maintenance_cycle()
        );
        a.unwrap();
        b.unwrap();
    }
}

const WEBHOOK_JOB: &str = "webhook_delivery";
const TRACE_JOB: &str = "otel_export_delivery";

#[tokio::test]
async fn retry_is_durable_signed_and_deduplicated_across_workers() {
    use base64::engine::general_purpose::STANDARD;
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let sid = f.secret("webhook-key", "value-to-sign").await;
    let hook = f
        .post(
            "event-webhooks",
            json!({
        "scope":{"type":"agent","agent_id":f.agent},"url":server.uri(),
        "event_types":["agent_input"],"signing_secret_id":sid}),
            201,
        )
        .await;
    let event = f.config_change().await;
    let key = format!("whd_{}_{}", hook["id"].as_str().unwrap(), event.id);
    let pending = f.await_job(WEBHOOK_JOB, &key, "pending", 1).await;
    assert_eq!(pending.payload["status"], 503);
    assert!(!pending.payload.to_string().contains("value-to-sign"));
    f.race_recovery().await; // not due yet
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    f.make_due(pending).await;
    f.race_recovery().await;
    let terminal = f.await_job(WEBHOOK_JOB, &key, "delivered", 2).await;
    assert_eq!(terminal.payload["status"], 204);
    assert!(terminal.payload.get("source").is_none());
    f.race_recovery().await;
    let observed = server.received_requests().await.unwrap();
    assert_eq!(observed.len(), 2);
    for req in observed {
        assert_eq!(req.headers["webhook-id"], key);
        let ts = req.headers["webhook-timestamp"].to_str().unwrap();
        let mut signature = HmacSha256::new_from_slice(b"value-to-sign").unwrap();
        signature.update(format!("{key}.{ts}.").as_bytes());
        signature.update(&req.body);
        assert_eq!(
            req.headers["webhook-signature"],
            format!("v1,{}", STANDARD.encode(signature.finalize().into_bytes()))
        );
        let mut data = json!(event);
        data["agent_profile_id"] = json!(event.agent_profile_id);
        data["parent_agent_id"] = json!(event.parent_agent_id);
        assert_eq!(
            req.body_json::<Value>().unwrap(),
            json!({"event":"agent_input","data":data})
        );
    }
}

#[tokio::test]
async fn ambiguous_completion_reuses_identity_and_never_issues_a_fourth_attempt() {
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;
    let hook = f
        .post(
            "event-webhooks",
            json!({"scope":{"type":"project"},"url":server.uri(),"event_types":["agent_input"]}),
            201,
        )
        .await;
    let event = f.config_change().await;
    let key = format!("whd_{}_{}", hook["id"].as_str().unwrap(), event.id);
    let mut pending = f.await_job(WEBHOOK_JOB, &key, "pending", 1).await;
    // Simulate process loss after a receiver saw the request but before
    // settlement was committed. Each replacement lease keeps the same key.
    pending.state = Some("sending".into());
    f.race_recovery().await;
    for attempts in 2..=3 {
        f.make_due(pending.clone()).await;
        f.race_recovery().await;
        let expected = if attempts == 3 { "failed" } else { "pending" };
        f.await_job(WEBHOOK_JOB, &key, expected, attempts).await;
        pending.payload["attempts"] = json!(attempts);
    }
    f.make_due(pending).await;
    f.race_recovery().await;
    let final_row = f.await_job(WEBHOOK_JOB, &key, "failed", 3).await;
    assert_eq!(final_row.payload["error_code"], "lease_expired");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|r| r.headers["webhook-id"] == key));
}

#[tokio::test]
async fn permanent_rejection_deleted_destination_and_missing_key_do_not_retry() {
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bad"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let sid = f.secret("hook-key", "must-be-present").await;
    let mut hooks = vec![];
    for suffix in ["bad", "retired", "requires-key"] {
        let hook=f.post("event-webhooks",json!({"scope":{"type":"project"},"url":format!("{}/{suffix}",server.uri()),
            "signing_secret_id":if suffix=="requires-key"{Some(&sid)}else{None},"event_types":["agent_input"]}),201).await;
        hooks.push(hook["id"].as_str().unwrap().to_owned());
    }
    let event = f.config_change().await;
    let key = |i: usize| format!("whd_{}_{}", hooks[i], event.id);
    f.await_job(WEBHOOK_JOB, &key(0), "failed", 1).await;
    for i in [1, 2] {
        let pending = f.await_job(WEBHOOK_JOB, &key(i), "pending", 1).await;
        f.make_due(pending).await;
    }
    let deleted = f
        .client
        .delete(f.url(&format!("event-webhooks/{}", hooks[1])))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 204);
    assert!(
        f.app
            .deps
            .resources
            .hard_delete("secret", &sid)
            .await
            .unwrap()
    );
    f.race_recovery().await;
    f.await_job(WEBHOOK_JOB, &key(1), "canceled", 2).await;
    f.await_job(WEBHOOK_JOB, &key(2), "failed", 2).await;
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn recovered_trace_uses_saved_events_and_encrypted_headers() {
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let sid = f.secret("token", "test-private-token").await;
    let header = f.secret("key", "sensitive-header").await;
    let event = f.config_change().await;
    for encoding in ["protobuf", "json"] {
        let destination=f.post("otel-exporters",json!({
            "endpoint":format!("{}/{encoding}",server.uri()),"encoding":encoding,
            "auth_kind":"api_key_header","auth_options":{"header_name":"x-api-key"},"credential_secret_id":sid,
            "headers":{"x-visible":"public"},"secret_headers":{"x-private":header}
        }),201).await;
        let exporter = destination["id"].as_str().unwrap();
        let id = format!("otd_{exporter}_{}", event.turn_id);
        let job = StoredResource {
            id: id.clone(),
            org_id: Some(f.org.clone()),
            project_id: Some(f.project.clone()),
            parent_id: Some(exporter.into()),
            kind: TRACE_JOB.into(),
            name: None,
            state: Some("pending".into()),
            payload: json!({"attempts":0,"source":{"type":"trace","agent_id":event.agent_id,"turn_id":event.turn_id}}),
            created_at: event.created_at,
            updated_at: event.created_at,
            deleted_at: None,
        };
        f.app.deps.resources.upsert(job).await.unwrap();
        f.race_recovery().await;
        let terminal = f.await_job(TRACE_JOB, &id, "delivered", 1).await;
        assert!(!terminal.payload.to_string().contains("private"));
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for req in requests {
        assert_eq!(req.headers["x-private"], "sensitive-header");
        assert_eq!(req.headers["x-visible"], "public");
        assert_eq!(req.headers["x-api-key"], "test-private-token");
        if req.url.path() == "/json" {
            assert_eq!(req.headers["content-type"], "application/json");
            let trace = req.body_json::<Value>().unwrap();
            let spans = trace["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .unwrap();
            assert_eq!(spans.len(), 2);
            assert_eq!(
                spans[0]["traceId"],
                hex::encode(event.turn_id.uuid().as_bytes())
            );
            assert_eq!(spans[1]["parentSpanId"], spans[0]["spanId"]);
            assert_ne!(spans[1]["spanId"], spans[0]["spanId"]);
        } else {
            assert_eq!(req.headers["content-type"], "application/x-protobuf");
            assert!(
                req.body
                    .windows(16)
                    .any(|s| s == event.turn_id.uuid().as_bytes())
            );
        }
    }
}

#[tokio::test]
async fn setup_reports_unavailable_provider_work_and_rejects_stale_confirmation() {
    let f = Fixture::new().await;
    let gh = f
        .post(
            "integrations",
            json!({"name":"github","integration_kind":"github_pr","settings":{}}),
            201,
        )
        .await;
    let id = gh["id"].as_str().unwrap();
    let prefix = format!("integrations/{id}");
    let rev = gh["setup_revision"].as_u64().unwrap();
    assert_eq!(gh["state"], "disconnected");
    for suffix in ["oauth/setup", "github-setup", "github-setup/installations"] {
        let path = format!("{prefix}/{suffix}");
        f.post(&path, json!({"expected_setup_revision":rev}), 503)
            .await;
    }
    let setup = format!("{prefix}/setup");
    f.post(&setup, json!({}), 400).await;
    let saved = f
        .app
        .deps
        .resources
        .get(KIND_INTEGRATION, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.payload["connected"], false);
    assert_eq!(saved.payload["setup_revision"], rev);
    let linked = f
        .post(
            &setup,
            json!({"expected_setup_revision":rev,"repositories":[{"id":42}]}),
            200,
        )
        .await;
    assert_eq!(linked["setup_revision"], rev + 1);
    f.post(
        &setup,
        json!({"expected_setup_revision":rev,"credentials":{"webhook_secret":"must-not-be-saved"}}),
        409,
    )
    .await;
    assert!(
        f.app
            .deps
            .resources
            .list("secret", Some(&f.org), Some(&f.project), None, false)
            .await
            .unwrap()
            .is_empty()
    );
    let slack = f
        .post(
            "integrations",
            json!({"name":"slack","kind":"slack_thread"}),
            201,
        )
        .await;
    let sid = slack["id"].as_str().unwrap();
    f.post(
        &format!("integrations/{sid}/slack-setup"),
        json!({"app_configuration_token":"placeholder","app_name":"fixture"}),
        503,
    )
    .await;
    let mut row = f
        .app
        .deps
        .resources
        .get(KIND_INTEGRATION, sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.payload["connected"], false);
    // Historical records may contain inline credentials and an untrusted
    // configured_by_user_id. Never surface either in the API projection.
    row.payload["settings"] =
        json!({"signing_secret":"legacy-sensitive","configured_by_user_id":f.user});
    f.app.deps.resources.upsert(row).await.unwrap();
    for url in [
        f.url("integrations"),
        f.url(&format!("integrations/{sid}")),
        format!("{}/integrations", f.org_url()),
    ] {
        let response = f
            .client
            .get(url)
            .bearer_auth(&f.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!response.contains("legacy-sensitive"));
        assert!(!response.contains("configured_by_user_id"));
    }
}

#[tokio::test]
async fn github_authenticates_repository_discovery_and_filters_inbound_installation() {
    use wiremock::matchers::header;
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/installation/repositories"))
        .and(header("authorization", "Bearer local-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"repositories":[{"id":42,"full_name":"local/fixture"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let gh = f
        .post(
            "integrations",
            json!({"name":"github","kind":"github_pr"}),
            201,
        )
        .await;
    let id = gh["id"].as_str().unwrap();
    let prefix = format!("integrations/{id}");
    f.post(
        &format!("{prefix}/setup"),
        json!({
            "credentials":{"installation_token":"local-token","webhook_secret":"local-signing"},
            "installation_id":101,"settings":{"api_base_url":server.uri(),"repository_id":"42"}
        }),
        200,
    )
    .await;
    let repos: Value = f
        .client
        .get(f.url(&format!("{prefix}/github-repositories")))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(repos["repositories"][0]["id"], 42);
    f.post(
        &format!("{prefix}/subscriptions"),
        json!({
            "agent_id":f.agent,"conversation":{"repository_id":"42","pull_request":7}
        }),
        201,
    )
    .await;
    for (installation, repo, number, expected) in [
        (102, 42, 7, 0),
        (101, 41, 7, 0),
        (101, 42, 6, 0),
        (101, 42, 7, 1),
        (101, 42, 7, 0),
    ] {
        let body=json!({"installation":{"id":installation},"repository":{"id":repo,"full_name":"local/fixture"},
            "action":"opened","pull_request":{"number":number,"title":"hello"}}).to_string();
        let mut mac = HmacSha256::new_from_slice(b"local-signing").unwrap();
        mac.update(body.as_bytes());
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let resp: Value = f
            .client
            .post(format!("{}/api/integrations/github/events", f.base))
            .header("x-github-delivery", "test-delivery")
            .header("x-github-event", "pull_request")
            .header("x-hub-signature-256", sig)
            .body(body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["dispatched"], expected);
    }
    assert_eq!(f.inputs(&f.agent).await.len(), 1);
}

#[tokio::test]
async fn discord_validates_signed_application_and_routes_only_the_selected_channel() {
    use ed25519_dalek::{Signer, SigningKey};
    let f = Fixture::new().await;
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let public = hex::encode(key.verifying_key().to_bytes());
    let integration = f
        .post(
            "integrations",
            json!({"name":"discord","kind":"discord_thread"}),
            201,
        )
        .await;
    let prefix = format!("integrations/{}", integration["id"].as_str().unwrap());
    f.post(&format!("{prefix}/setup"),json!({
        "credentials":{"bot_token":"local-token"},"provider_tenant_id":"12","provider_config":{"public_key":public}
    }),200).await;
    f.post(
        &format!("{prefix}/subscriptions"),
        json!({"agent_id":f.agent,"conversation":{"channel_id":"321"}}),
        201,
    )
    .await;
    let send = async |body: Value, status: u16| {
        let ts = f.app.deps.clock.now().timestamp().to_string();
        let body = body.to_string();
        let sig = hex::encode(key.sign(format!("{ts}{body}").as_bytes()).to_bytes());
        let res = f
            .client
            .post(format!(
                "{}/api/integrations/discord/12/interactions",
                f.base
            ))
            .header("x-signature-ed25519", sig)
            .header("x-signature-timestamp", ts)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), status);
    };
    for (application, channel, status, expected) in [
        ("13", "321", 401, 0),
        ("12", "322", 200, 0),
        ("12", "321", 200, 1),
        ("12", "321", 200, 1),
    ] {
        let body = json!({"application_id":application,"channel_id":channel,"id":"1","type":2,"data":{"name":"ping"}});
        send(body, status).await;
        assert_eq!(f.inputs(&f.agent).await.len(), expected);
    }
    // A completion request comes before the user submits anything.
    let body = json!({"application_id":"12","channel_id":"321","id":"2","type":4,
        "data":{"name":"deploy","options":[{"name":"env","value":"pr","focused":true}]}});
    send(body, 200).await;
    assert_eq!(f.inputs(&f.agent).await.len(), 1);
    // The agent sees the command, every option and the button.
    for (index, (kind, data, text)) in [
        (2, json!({"name":"review","options":[{"name":"pr","type":4,"value":42}]}), "review pr=42"),
        (2, json!({"name":"deploy","options":[{"name":"env","value":"prod"},{"name":"dry","value":true}]}), "deploy env=prod dry=true"),
        (2, json!({"name":"ask","options":[{"name":"question","options":[{"name":"text","value":"why?"}]}]}), "ask question text=why?"),
        (2, json!({"name":"Fix this","type":3,"target_id":"55","resolved":{"messages":{"55":{"content":"Login fails"}}}}), "Fix this message=55: Login fails"),
        (2, json!({"name":"Greet","type":2,"target_id":"77"}), "Greet user=77"),
        (3, json!({"custom_id":"abort","component_type":2}), "abort"),
        (3, json!({"custom_id":"env","values":["prod","eu"]}), "env=prod,eu"),
        (5, json!({"custom_id":"form","components":[{"components":[{"custom_id":"name","value":"Ada"}]}]}), "form name=Ada"),
    ]
    .into_iter()
    .enumerate()
    {
        let body = json!({"application_id":"12","channel_id":"321","id":format!("i{index}"),
            "type":kind,"data":data,"message":{"content":"Next step?"}});
        send(body, 200).await;
        let inputs = f.inputs(&f.agent).await;
        assert_eq!(inputs.len(), index + 2, "{text}");
        let expected = format!("[Discord 321]: {text}\"");
        assert!(
            inputs.iter().any(|row| row.payload.to_string().contains(&expected)),
            "{expected}"
        );
    }
}

#[tokio::test]
async fn legacy_authority_fields_do_not_delegate_permission_decisions() {
    let f = Fixture::new().await;
    f.post(
        "integrations",
        json!({"name":"slack","kind":"slack_thread","settings":{"configured_by_user_id":f.user}}),
        400,
    )
    .await;
    let id = f.integration("slack_thread", json!({})).await;
    let mut row = f
        .app
        .deps
        .resources
        .get(KIND_INTEGRATION, &id)
        .await
        .unwrap()
        .unwrap();
    row.payload["settings"] = json!({"allowed_approver_ids":["U1"],"configured_by_user_id":f.user});
    f.app.deps.resources.upsert(row).await.unwrap();
    let now = f.app.deps.clock.now();
    let interaction = AgentInteraction {
        id: PublicId::new(IdKind::AgentInteraction),
        project_id: PublicId::parse(IdKind::Project, &f.project).unwrap(),
        agent_id: PublicId::parse(IdKind::Agent, &f.agent).unwrap(),
        turn_id: PublicId::new(IdKind::AgentTurn),
        tool_call_id: PublicId::new(IdKind::ToolCall),
        interaction_kind: AgentInteractionKind::Permission,
        state: AgentInteractionState::Open,
        request: InteractionForm::permission_form("fixture", "test", None),
        resolution: None,
        resolved_by_actor_id: None,
        destination: None,
        created_at: now,
        resolved_at: None,
    };
    let pending = StoredResource {
        id: interaction.id.encode(),
        org_id: Some(f.org.clone()),
        project_id: Some(f.project.clone()),
        parent_id: Some(f.agent.clone()),
        kind: KIND_INTERACTION.to_owned(),
        name: None,
        state: Some("open".into()),
        payload: json!(interaction),
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };
    f.app.deps.resources.upsert(pending.clone()).await.unwrap();
    let send = async |channel: &str| {
        let ts = now.timestamp().to_string();
        let body=json!({"channel":{"id":channel},"user":{"id":"U1"},"actions":[{"action_id":format!("approve:{}",interaction.id)}]}).to_string();
        let mut mac = HmacSha256::new_from_slice(b"test-key").unwrap();
        mac.update(format!("v0:{ts}:{body}").as_bytes());
        let signature = format!("v0={}", hex::encode(mac.finalize().into_bytes()));
        f.client
            .post(format!("{}/api/integrations/slack/actions", f.base))
            .header("x-slack-request-timestamp", ts)
            .header("x-slack-signature", signature)
            .body(body)
            .send()
            .await
            .unwrap()
    };
    assert_eq!(send("C1").await.status(), 403);
    assert_eq!(
        f.app
            .deps
            .resources
            .get(KIND_INTERACTION, &pending.id)
            .await
            .unwrap(),
        Some(pending.clone())
    );

    // A real manager reauthorizes the list. A click in another channel must
    // not resolve a presentation that was bound to this conversation.
    f.client
        .put(f.url(&format!("integrations/{id}")))
        .bearer_auth(&f.token)
        .json(&json!({"settings":{"allowed_approver_ids":["U1"]}}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let mut scoped = pending;
    scoped.payload["destination"] = json!({"integration_kind":"slack_thread","integration_id":id,"conversation":{"channel_id":"C1"}});
    f.app.deps.resources.upsert(scoped.clone()).await.unwrap();
    let other: Value = send("C2")
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other["interaction_resolved"], false);
    assert_eq!(
        f.app
            .deps
            .resources
            .get(KIND_INTERACTION, &scoped.id)
            .await
            .unwrap(),
        Some(scoped)
    );
    let correct: Value = send("C1")
        .await
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(correct["interaction_resolved"], true);
}

#[tokio::test]
async fn queued_raw_event_adopts_the_new_url_and_key_but_keeps_its_original_selection() {
    let f = Fixture::new().await;
    let original = MockServer::start().await;
    let replacement = MockServer::start().await;
    let signing_id = f.secret("replacement-key", "new-signing-key").await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&replacement)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&original)
        .await;
    let hook = f
        .post(
            "event-webhooks",
            json!({
                "scope_type":"project","url":original.uri(),"event_types":["agent_input"]
            }),
            201,
        )
        .await;
    assert_eq!(hook["payload_format"], "raw");
    let id = hook["id"].as_str().unwrap();
    let event = f.config_change().await;
    let key = format!("whd_{id}_{}", event.id);
    let pending = f.await_job(WEBHOOK_JOB, &key, "pending", 1).await;
    let requests = original.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body_json::<Value>().unwrap(), json!(event));
    f.client
        .patch(f.url(&format!("event-webhooks/{id}")))
        .bearer_auth(&f.token)
        .json(&json!({"url":replacement.uri(),"signing_secret_id":signing_id,"event_types":["model_output"]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    f.make_due(pending).await;
    f.race_recovery().await;
    f.await_job(WEBHOOK_JOB, &key, "delivered", 2).await;
    let retried = replacement.received_requests().await.unwrap();
    assert_eq!(retried.len(), 1);
    let req = &retried[0];
    assert_eq!(req.body, requests[0].body);
    assert_eq!(req.headers["webhook-id"], key);
    let ts = req.headers["webhook-timestamp"].to_str().unwrap();
    let mut mac = HmacSha256::new_from_slice(b"new-signing-key").unwrap();
    mac.update(format!("{key}.{ts}.").as_bytes());
    mac.update(&req.body);
    let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    assert_eq!(req.headers["webhook-signature"], format!("v1,{signature}"));
    f.config_change().await;
    assert_eq!(
        f.app
            .deps
            .resources
            .list(WEBHOOK_JOB, Some(&f.org), Some(&f.project), None, false)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn invalid_manual_settings_never_advance_the_revision_or_store_a_secret() {
    let f = Fixture::new().await;
    let github = f
        .post(
            "integrations",
            json!({"kind":"github_pr","name":"Github"}),
            201,
        )
        .await;
    let prefix = format!("integrations/{}", github["id"].as_str().unwrap());
    for mut body in [
        json!({"repositories":[{"id":-3,"name":"bad"}]}),
        json!({"settings":{"repositories":[{"id":42,"name":"valid"},{"id":42,"name":"again"}]}}),
        json!({"settings":{"provider_agent_display_name":"é".repeat(257)}}),
        json!({"settings":{"public_key":"invalid"}}),
        json!({"installation_id":0}),
        json!({"installation_id":3,"settings":{"installation_id":4}}),
        json!({"provider_agent_display_name":"a","settings":{"provider_agent_display_name":"b"}}),
        json!({"provider_account_ref":"not-an-installation"}),
    ] {
        body["credentials"] = json!({"webhook_secret":"local-test"});
        f.post(&format!("{prefix}/setup"), body, 400).await;
    }
    let current = f
        .app
        .deps
        .resources
        .get(KIND_INTEGRATION, github["id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.payload["setup_revision"], github["setup_revision"]);
    assert_eq!(current.payload["connected"], false);
    assert!(
        f.app
            .deps
            .resources
            .list("secret", None, None, None, false)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ordinary_access_token_lists_user_repositories_across_short_pages() {
    use wiremock::matchers::{header, query_param};
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    let page = |number: &str| {
        Mock::given(method("GET"))
            .and(path("/user/repos"))
            .and(query_param("page", number))
            .and(header("authorization", "Bearer personal"))
    };
    page("1")
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", "<http://forge/user/repos?page=2>; rel=\"next\"")
                .set_body_json(json!([{"id":1,"name":"one","full_name":"ada/one"}])),
        )
        .expect(1)
        .mount(&server)
        .await;
    page("2")
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", "<http://forge/user/repos?page=1>; rel=\"prev\"")
                .set_body_json(json!([{"id":2,"name":"two","full_name":"ada/two"}])),
        )
        .expect(1)
        .mount(&server)
        .await;
    let row = f
        .post(
            "integrations",
            json!({"name":"forge","kind":"github_pr"}),
            201,
        )
        .await;
    let prefix = format!("integrations/{}", row["id"].as_str().unwrap());
    f.post(
        &format!("{prefix}/setup"),
        json!({"credentials":{"access_token":"personal"},"settings":{"api_base_url":server.uri()}}),
        200,
    )
    .await;
    let url = f.url(&format!("{prefix}/github-repositories"));
    let get = |url: String| f.client.get(url).bearer_auth(&f.token).send();
    let first: Value = get(url.clone()).await.unwrap().json().await.unwrap();
    assert_eq!(first["data"], json!([{"id":1,"name":"one"}]), "{first}");
    let next = first["next_cursor"].as_str().unwrap();
    let second: Value = get(format!("{url}?cursor={next}"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["data"], json!([{"id":2,"name":"two"}]));
    assert_eq!(second["next_cursor"], Value::Null);
}

#[tokio::test]
async fn repository_cursor_is_scoped_to_the_integration_and_setup_revision() {
    let f = Fixture::new().await;
    let integration = f
        .post(
            "integrations",
            json!({"kind":"github_pr","name":"Github"}),
            201,
        )
        .await;
    let prefix = format!("integrations/{}", integration["id"].as_str().unwrap());
    let repos: Vec<_> = (1..=101)
        .map(|id| json!({"id":id,"full_name":format!("org/repo-{id}")}))
        .collect();
    let setup = format!("{prefix}/setup");
    f.post(&setup, json!({"repositories":repos}), 200).await;
    let url = f.url(&format!("{prefix}/github-repositories"));
    let first: Value = f
        .client
        .get(&url)
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["data"].as_array().unwrap().len(), 100);
    let next = format!("{url}?cursor={}", first["next_cursor"].as_str().unwrap());
    let second: Value = f
        .client
        .get(&next)
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["data"], json!([{"id":101,"name":"repo-101"}]));
    assert_eq!(second["next_cursor"], Value::Null);
    // Every representable successor is readable. A local page after the
    // end stays empty even at the last u32 page.
    let tail = B64URL.encode(
        serde_json::to_vec(&(
            &integration["id"],
            integration["setup_revision"].as_u64().unwrap() + 1,
            u32::MAX,
        ))
        .unwrap(),
    );
    let tail: Value = f
        .client
        .get(format!("{url}?cursor={tail}"))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tail["data"], json!([]));
    assert_eq!(tail["next_cursor"], Value::Null);
    f.post(&setup, json!({"repositories":[]}), 200).await;
    assert_eq!(
        f.client
            .get(&next)
            .bearer_auth(&f.token)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let listed: Value = f
        .client
        .get(f.url("integrations?name=g%2Aub"))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["data"][0]["id"], integration["id"]);
}

#[tokio::test]
async fn racing_inline_setup_commits_only_the_winning_secret_and_version() {
    let f = Fixture::new().await;
    let integration = f
        .post(
            "integrations",
            json!({"kind":"slack_thread","name":"team"}),
            201,
        )
        .await;
    let path = f.url(&format!(
        "integrations/{}/setup",
        integration["id"].as_str().unwrap()
    ));
    let setup = |key: &str| {
        f.client.post(&path).bearer_auth(&f.token)
            .json(&json!({"credentials":{"signing_secret":key},"expected_setup_revision":integration["setup_revision"]})).send()
    };
    let (a, b) = tokio::join!(setup("first-key"), setup("second-key"));
    let (a, b) = (a.unwrap(), b.unwrap());
    let (winner, other) = if a.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(winner.status(), 200);
    assert_eq!(other.status(), 409);
    let response: Value = winner.json().await.unwrap();
    let id = response["credential_secret_id"].as_str().unwrap();
    let rows = f
        .app
        .deps
        .resources
        .list("secret", Some(&f.org), Some(&f.project), None, false)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id);
    let versions = f
        .app
        .deps
        .resources
        .list(
            "secret_version",
            Some(&f.org),
            Some(&f.project),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].parent_id.as_deref(), Some(id));
}

#[tokio::test]
async fn lost_mcp_callback_claim_rolls_back_both_secret_rows() {
    use tokio::sync::Notify;
    let f = Fixture::new().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let token_handler = {
        let entered = entered.clone();
        let release = release.clone();
        move || async move {
            entered.notify_one();
            release.notified().await;
            axum::Json(json!({"access_token":"local-fixture-token"}))
        }
    };
    let router = axum::Router::new().route("/token", axum::routing::post(token_handler));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let flow:Value=f.client.post(format!("{}/secrets/mcp-oauth",f.org_url())).bearer_auth(&f.token)
        .json(&json!({"mcp_url":format!("http://{addr}/mcp"),"name":"test-claim","owner":{"kind":"project","project_id":f.project}}))
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    let state = flow["state"].as_str().unwrap();
    let callback = f
        .client
        .get(format!(
            "{}/api/mcp-oauth/callback?state={state}&code=local",
            f.base
        ))
        .bearer_auth(&f.token)
        .send();
    let obsolete = async {
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let id = flow["flow_id"].as_str().unwrap();
        let mut row = f
            .app
            .deps
            .resources
            .get("mcp_oauth_flow", id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state.as_deref(), Some("exchanging"));
        row.state = Some("expired".to_owned());
        assert!(
            f.app
                .deps
                .resources
                .update_if_state(row, "exchanging")
                .await
                .unwrap()
        );
        release.notify_one();
    };
    let (response, _) = tokio::join!(callback, obsolete);
    task.abort();
    assert_eq!(response.unwrap().status(), 409);
    for kind in ["secret", "secret_version"] {
        let rows = f
            .app
            .deps
            .resources
            .list(kind, Some(&f.org), Some(&f.project), None, false)
            .await
            .unwrap();
        assert_eq!(rows.len(), 0, "unexpected {kind} row after claim loss");
    }
}

async fn trace_fixture(turns: u64, exports: u64) -> (Fixture, MockServer, MockServer, Value) {
    trace_fixture_in(Fixture::new().await, turns, exports).await
}

async fn trace_fixture_in(
    f: Fixture,
    turns: u64,
    exports: u64,
) -> (Fixture, MockServer, MockServer, Value) {
    use cobordum_app::platform_service::KIND_MODEL_GRANT;
    use cobordum_ports::model_provider::{ModelApiFormat, ModelApiVariant};
    let model = MockServer::start().await;
    let collector = MockServer::start().await;
    let chunk = json!({
        "id":"call","object":"chat.completion.chunk","model":"provider-slug",
        "choices":[{"index":0,"delta":{"role":"assistant","content":"fixture-response"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}
    });
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
            "text/event-stream",
        ))
        .expect(turns)
        .mount(&model)
        .await;
    Mock::given(method("POST"))
        .and(path("/sampled"))
        .respond_with(ResponseTemplate::new(200))
        .expect(exports)
        .mount(&collector)
        .await;
    let ctx = f
        .app
        .auth_org
        .build_auth_context(PrincipalKind::User, f.user, true)
        .await
        .unwrap();
    let org = PublicId::parse(IdKind::Organization, &f.org).unwrap();
    let project = PublicId::parse(IdKind::Project, &f.project).unwrap();
    let provider = f
        .app
        .platform
        .create_model_provider_config(
            &ctx,
            org,
            "scripted",
            ModelApiFormat::OpenaiChatCompletions,
            ModelApiVariant::Default,
            &model.uri(),
            "none",
            None,
        )
        .await
        .unwrap();
    let configured = f
        .app
        .platform
        .create_configured_model(
            &ctx,
            org,
            provider.id,
            "demo",
            "provider-slug",
            true,
            Some(8192),
        )
        .await
        .unwrap();
    f.app
        .platform
        .create_grant(
            &ctx,
            org,
            project,
            KIND_MODEL_GRANT,
            configured.id,
            json!({}),
        )
        .await
        .unwrap();
    let exporter=f.post("otel-exporters",json!({"endpoint":format!("{}/sampled",collector.uri()),"encoding":"json","sample_percent":100}),201).await;
    f.post("otel-exporters",json!({"endpoint":format!("{}/disabled",collector.uri()),"encoding":"json","sample_percent":0}),201).await;
    (f, model, collector, exporter)
}

#[tokio::test]
async fn completed_turn_exports_the_same_trace_as_get_and_applies_sampling_once() {
    let (f, _model, collector, exporter) = trace_fixture(1, 1).await;
    let launched=f.post("agents",json!({
        "config_source":{"source_format":"json","source":{"instruction":"fixture","model":{"provider_config":"scripted","name":"demo"}}},
        "initial_input":{"content_blocks":[{"type":"text","text":"fixture-private-prompt"}]},
        "sync":true
    }),201).await;
    let agent = launched["agent"]["id"].as_str().unwrap();
    let turn = launched["turn_summary"]["turn_id"].as_str().unwrap();
    let key = format!("otd_{}_{turn}", exporter["id"].as_str().unwrap());
    f.await_job(TRACE_JOB, &key, "delivered", 1).await;
    let rows = f
        .app
        .deps
        .resources
        .list(TRACE_JOB, Some(&f.org), Some(&f.project), None, false)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let response: Value = f
        .client
        .get(f.url(&format!("agents/{agent}/turns/{turn}/trace")))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let observed = collector.received_requests().await.unwrap();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].body_json::<Value>().unwrap(), response);
    assert!(!response.to_string().contains("fixture-private-prompt"));
    assert!(!response.to_string().contains("fixture-response"));
    let spans = response["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans[0]["name"], "invoke_agent");
    assert!(spans.iter().any(|span| span["name"] == "chat"));
    let usage = spans[0]["attributes"].as_array().unwrap();
    assert!(
        usage
            .iter()
            .any(|kv| kv["key"] == "gen_ai.usage.input_tokens" && kv["value"]["intValue"] == "3")
    );
}

#[path = "cron_delivery.rs"]
mod cron_delivery;

#[path = "durable_webhook.rs"]
mod durable_webhook;

#[path = "trace_context.rs"]
mod trace_context;

/// Count the credential decryptions that a request causes.
struct CountingCrypto(Aes256GcmEnvelopeCrypto, std::sync::atomic::AtomicUsize);

impl CountingCrypto {
    fn take(&self) -> usize {
        self.1.swap(0, std::sync::atomic::Ordering::SeqCst)
    }
}

impl cobordum_ports::crypto::SecretEnvelopePort for CountingCrypto {
    fn active_key_id(&self) -> &str {
        self.0.active_key_id()
    }
    fn encrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        payload: &BTreeMap<String, String>,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        self.0.encrypt_payload(aad, payload)
    }
    fn decrypt_payload(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<BTreeMap<String, String>> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.0.decrypt_payload(aad, envelope)
    }
    fn rewrap_envelope(
        &self,
        aad: &SecretEnvelopeAad,
        envelope: &EncryptedSecretEnvelope,
    ) -> DomainResult<EncryptedSecretEnvelope> {
        self.0.rewrap_envelope(aad, envelope)
    }
    fn seal_stateless_token(&self, purpose: &str, plaintext: &[u8]) -> DomainResult<String> {
        self.0.seal_stateless_token(purpose, plaintext)
    }
    fn unseal_stateless_token(&self, purpose: &str, token: &str) -> DomainResult<Vec<u8>> {
        self.0.unseal_stateless_token(purpose, token)
    }
}

#[tokio::test]
async fn unauthenticated_callbacks_cannot_decrypt_every_tenant_credential() {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    let crypto = Arc::new(CountingCrypto(
        Aes256GcmEnvelopeCrypto::dev_default().unwrap(),
        Default::default(),
    ));
    let (addr, app) =
        spawn_server_with(false, store, |deps| deps.secret_crypto = crypto.clone()).await;
    let f = Fixture::at(addr, app).await;
    let first = f.integration("slack_thread", json!({"team_id":"T1"})).await;
    for team in ["T2", "T3", "T4"] {
        f.integration("slack_thread", json!({"team_id":team})).await;
    }
    f.integration("github_pr", json!({"installation_id":"7"}))
        .await;
    f.attach(&first, &f.agent, 201).await;
    crypto.take();

    let now = f.app.deps.clock.now().timestamp();
    let forged = format!("v0={}", "ab".repeat(32));
    let send = async |path: &str, headers: &[(&str, String)]| {
        let mut request = f
            .client
            .post(format!("{}/api/integrations/{path}", f.base))
            .header("content-type", "application/json")
            .body(json!({"team_id":"T1"}).to_string());
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        request.send().await.unwrap().status().as_u16()
    };
    let slack = |ts: i64, signature: &str| {
        [
            ("x-slack-request-timestamp", ts.to_string()),
            ("x-slack-signature", signature.to_owned()),
        ]
    };
    for headers in [
        &[][..],
        &slack(now, &forged)[..1],
        &slack(now, "v0=ab"),
        &slack(now - 301, &forged),
        &slack(now + 400, &forged),
        &slack(i64::MIN, &forged),
    ] {
        assert_eq!(send("slack/events", headers).await, 401, "{headers:?}");
    }
    assert_eq!(send("github/events", &[]).await, 401);
    let short = [("x-hub-signature-256", "sha256=ab".to_owned())];
    assert_eq!(send("github/events", &short).await, 401);
    assert_eq!(crypto.take(), 0, "a malformed callback must not decrypt");

    // The claimed team selects its own key, and other tenants stay untouched.
    assert_eq!(f.slack("signed", "T1").await, 1);
    assert_eq!(crypto.take(), 1);
    // A signed callback for an unknown team is still acknowledged.
    assert_eq!(f.slack("other", "T9").await, 0);
    crypto.take();
    // Forgeries exhaust the scan, but not the callbacks of a known team.
    let mut limited = false;
    for _ in 0..70 {
        limited = send("slack/events", &slack(now, &forged)).await == 429;
        if limited {
            break;
        }
    }
    assert!(limited, "the scan of other tenants must be limited");
    crypto.take();
    assert_eq!(send("slack/events", &slack(now, &forged)).await, 429);
    assert_eq!(crypto.take(), 1);
    assert_eq!(f.slack("later", "T1").await, 1);
}
