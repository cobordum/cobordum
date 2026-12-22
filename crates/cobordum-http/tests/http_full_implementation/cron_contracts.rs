use super::*;
use cobordum_app::platform_service::KIND_CRON_TRIGGER;

impl Fixture {
    fn cron_url(&self) -> String {
        format!(
            "{}/cron-triggers",
            self.url.split_once("/agents/").unwrap().0
        )
    }
    fn cron(&self, name: &str) -> Value {
        json!({"name":name,"cron":"0 9 * * 1-5","target":{"type":"agent","agent_id":self.root},"message_template":"Run {{.trigger.name}}"})
    }
    async fn create_cron(&self, body: &Value, key: &str) -> (u16, Value) {
        let response = self
            .client
            .post(self.cron_url())
            .bearer_auth(&self.pat)
            .header("Idempotency-Key", key)
            .json(body)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }
    async fn run_cron(&self, id: &str, key: &str) -> Value {
        self.client
            .post(format!("{}/{id}/run", self.cron_url()))
            .bearer_auth(&self.pat)
            .header("Idempotency-Key", key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn modify_cron(&self, id: &str, body: Value) -> Value {
        self.client
            .patch(format!("{}/{id}", self.cron_url()))
            .bearer_auth(&self.pat)
            .json(&body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn cron_manual_replay_cannot_advance_or_rewind_a_due_schedule() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    let body = f.cron("Daily");
    let (a, b) = tokio::join!(
        f.create_cron(&body, "create"),
        f.create_cron(&body, "create")
    );
    assert!(matches!((a.0, b.0), (201, 200) | (200, 201)), "{a:?} {b:?}");
    assert_eq!(a.1, b.1);
    let id = a.1["id"].as_str().unwrap();
    assert_eq!(a.1["target"]["delivery_mode"], "queued");
    assert_eq!(f.create_cron(&f.cron("Other"), "create").await.0, 409);
    let mut row = f
        .app
        .deps
        .resources
        .get(KIND_CRON_TRIGGER, id)
        .await
        .unwrap()
        .unwrap();
    let due = json!(f.app.deps.clock.now() - chrono::Duration::minutes(2));
    row.payload["next_fire_at"] = due.clone();
    f.app.deps.resources.upsert(row).await.unwrap();
    let (first, second) = tokio::join!(f.run_cron(id, "manual"), f.run_cron(id, "manual"));
    assert_eq!(first, second);
    assert_eq!(first["next_fire_at"], due);
    assert_eq!(f.backlog().await.len(), 1);
    let (name, template) = tokio::join!(
        f.modify_cron(id, json!({"name":"Renamed"})),
        f.modify_cron(id, json!({"message_template":"Now {{.trigger.name}}"}))
    );
    assert_eq!(name["next_fire_at"], due);
    assert_eq!(template["next_fire_at"], due);
    let row = f
        .app
        .deps
        .resources
        .get(KIND_CRON_TRIGGER, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.payload["name"], "Renamed");
    assert_eq!(row.payload["message_template"], "Now {{.trigger.name}}");
    assert_eq!(f.run_cron(id, "manual").await, first);
    let report = f.app.platform.run_maintenance_cycle().await.unwrap();
    assert_eq!(report["fired_cron_triggers"], 1);
    assert_eq!(f.backlog().await.len(), 2);
    assert_eq!(f.run_cron(id, "manual").await, first);
    assert_ne!(
        f.run_cron(id, "other").await["agent_input_id"],
        first["agent_input_id"]
    );
    assert_eq!(f.backlog().await.len(), 3);
}

#[tokio::test]
async fn cron_disabled_and_updated_target_options_preserve_identity() {
    let f = Fixture::new().await;
    f.hold_turn().await;
    let mut body = f.cron("Standup");
    body["enabled"] = json!(false);
    body["target"]["delivery_mode"] = json!("steering");
    let (status, trigger) = f.create_cron(&body, "once").await;
    assert_eq!(status, 201, "{trigger}");
    assert_eq!(trigger["enabled"], false);
    assert!(trigger["next_fire_at"].is_null());
    let id = trigger["id"].as_str().unwrap();
    let target = json!({"type":"agent","agent_id":f.root});
    let r = f.modify_cron(id, json!({"target":target})).await;
    assert_eq!(r["target"]["delivery_mode"], "steering");
    let result = f.run_cron(id, "one-off").await;
    assert!(result["next_fire_at"].is_null());
    let r = f.modify_cron(id, json!({"enabled":true})).await;
    assert!(r["next_fire_at"].is_string());
    let url = format!("{}/{id}", f.cron_url());
    for patch in [
        json!({"target":{"type":"agent","agent_id":PublicId::new(IdKind::Agent)}}),
        json!({"target":{"type":"agent","agent_id":f.root,"delivery_mode":"immediate"}}),
        json!({"message_template":"{{foo}}"}),
        json!({"message_template":"  "}),
    ] {
        let response = f
            .client
            .patch(&url)
            .bearer_auth(&f.pat)
            .json(&patch)
            .send()
            .await
            .unwrap();
        assert!(response.status().is_client_error(), "{patch}");
    }
    let result = f
        .client
        .delete(&url)
        .bearer_auth(&f.pat)
        .send()
        .await
        .unwrap();
    assert_eq!(result.status(), 204);
    assert_eq!(
        f.client
            .post(format!("{url}/run"))
            .bearer_auth(&f.pat)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert!(
        f.app
            .deps
            .resources
            .get(KIND_CRON_TRIGGER, id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires an isolated disposable COBORDUM_TEST_ACCESS_DATABASE_URL"]
async fn cron_transactions_across_independent_pools() {
    let url = std::env::var("COBORDUM_TEST_ACCESS_DATABASE_URL").unwrap();
    let open = || async {
        spawn_server_with_store(
            true,
            Arc::new(UnifiedSqlStore::connect(&url).await.unwrap()),
        )
        .await
    };
    let f = Fixture::at(open().await).await;
    f.hold_turn().await;
    let (other, peer) = open().await;
    let submit = |url: String| {
        f.client
            .post(url)
            .bearer_auth(&f.pat)
            .header("Idempotency-Key", "create-concurrently")
            .json(&f.cron("Daily"))
            .send()
    };
    let peer_list = format!(
        "http://{other}/api/v1/orgs/{}/projects/{}/cron-triggers",
        f.org, f.project
    );
    let (left, right) = tokio::join!(submit(f.cron_url()), submit(peer_list));
    let (left, right) = (left.unwrap(), right.unwrap());
    assert!(matches!(
        (left.status().as_u16(), right.status().as_u16()),
        (201, 200) | (200, 201)
    ));
    let trigger: Value = left.json().await.unwrap();
    assert_eq!(trigger, right.json::<Value>().await.unwrap());
    let id = PublicId::parse(IdKind::CronTrigger, trigger["id"].as_str().unwrap()).unwrap();
    for n in 0..8 {
        let key = format!("manual-{n}");
        let (a, b) = tokio::join!(
            f.app
                .platform
                .run_cron(&f.ctx, f.org, f.project, id, Some(&key)),
            peer.platform
                .run_cron(&f.ctx, f.org, f.project, id, Some(&key))
        );
        assert_eq!(json!(a.unwrap()), json!(b.unwrap()));
        assert_eq!(f.backlog().await.len(), n + 1);
    }
    let (a, b) = tokio::join!(
        f.app.platform.update_cron(
            &f.ctx,
            f.org,
            f.project,
            id,
            cobordum_app::platform_service::CronPatch {
                name: Some("Renamed".into()),
                ..Default::default()
            }
        ),
        peer.platform.update_cron(
            &f.ctx,
            f.org,
            f.project,
            id,
            cobordum_app::platform_service::CronPatch {
                message_template: Some("Changed".into()),
                ..Default::default()
            }
        )
    );
    a.unwrap();
    b.unwrap();
    let t = f
        .app
        .platform
        .get_cron(&f.ctx, f.org, f.project, id)
        .await
        .unwrap()
        .trigger;
    assert_eq!(t.name, "Renamed");
    assert_eq!(t.message_template, "Changed");
    assert_eq!(json!(t.next_fire_at), trigger["next_fire_at"]);
}
