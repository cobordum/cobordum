//! Hold the HTTP receiver at a retryable failure and reuse the exact durable
//! job from a second application instance.
use super::*;
use cobordum_app::platform_service::KIND_CRON_TRIGGER;

const JOB: &str = "cron_delivery";

async fn get(f: &Fixture, id: &str) -> Value {
    f.client
        .get(f.url(&format!("cron-triggers/{id}")))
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

#[tokio::test]
async fn cron_integration_claims_before_delivery_and_retries_the_original_snapshot() {
    use base64::engine::general_purpose::STANDARD;
    let f = Fixture::new().await;
    let server = MockServer::start().await;
    for status in [503, 204, 400] {
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status))
            .up_to_n_times(1)
            .mount(&server)
            .await;
    }
    let itg = f
        .integration("slack_thread", json!({"webhook_url":server.uri()}))
        .await;
    let mut body = json!({"name":"Standup","cron":"0 9 * * 1-5","target":{"type":"integration",
        "integration_id":itg,"settings":{"channel":"one"}},"message_template":"Hello {{.trigger.name}}"});
    for key in ["webhook_url", "endpoint_url", "signing_secret"] {
        body["target"]["settings"][key] = json!("forbidden");
        f.post("cron-triggers", body.clone(), 400).await;
        body["target"]["settings"]
            .as_object_mut()
            .unwrap()
            .remove(key);
    }
    let trigger = f.post("cron-triggers", body.clone(), 201).await;
    let id = trigger["id"].as_str().unwrap();
    let mut row = f
        .app
        .deps
        .resources
        .get(KIND_CRON_TRIGGER, id)
        .await
        .unwrap()
        .unwrap();
    let due = f.app.deps.clock.now() - chrono::Duration::days(10);
    row.payload["next_fire_at"] = json!(due);
    f.app.deps.resources.upsert(row).await.unwrap();
    let key = cobordum_domain::cron::cron_idempotency_key(
        PublicId::parse(IdKind::CronTrigger, id).unwrap(),
        due,
    );
    f.race_recovery().await;
    let pending = f.await_job(JOB, &key, "pending", 1).await;
    assert!(!pending.payload.to_string().contains("test-key"));
    assert!(!pending.payload.to_string().contains(&server.uri()));
    assert_eq!(get(&f, id).await["last_run"]["state"], "queued");
    let mut target = body["target"].clone();
    target["settings"]["channel"] = json!("two");
    let patched: Value = f
        .client
        .patch(f.url(&format!("cron-triggers/{id}")))
        .bearer_auth(&f.token)
        .json(&json!({"target":target,"enabled":false}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patched["last_run"]["state"], "queued");
    f.make_due(pending).await;
    f.race_recovery().await;
    let terminal = f.await_job(JOB, &key, "delivered", 2).await;
    assert!(terminal.payload.get("source").is_none());
    assert_eq!(get(&f, id).await["last_run"]["state"], "completed");
    let calls = server.received_requests().await.unwrap();
    assert_eq!(calls.len(), 2);
    for req in &calls {
        let sent = req.body_json::<Value>().unwrap();
        assert_eq!(req.headers["webhook-id"], key);
        assert_eq!(sent["idempotency_key"], key);
        assert_eq!(sent["fired_at"], json!(due));
        assert_eq!(sent["message"], "Hello Standup");
        assert_eq!(sent["settings"]["channel"], "one");
        let ts = req.headers["webhook-timestamp"].to_str().unwrap();
        let mut signature = HmacSha256::new_from_slice(b"test-key").unwrap();
        signature.update(format!("{key}.{ts}.").as_bytes());
        signature.update(&req.body);
        assert_eq!(
            req.headers["webhook-signature"],
            format!("v1,{}", STANDARD.encode(signature.finalize().into_bytes()))
        );
    }
    let manual = f
        .post(&format!("cron-triggers/{id}/run"), json!({}), 200)
        .await;
    assert_eq!(manual["integration_id"], itg);
    assert_eq!(manual["status"], "queued");
    let row = f
        .app
        .deps
        .resources
        .get(KIND_CRON_TRIGGER, id)
        .await
        .unwrap()
        .unwrap();
    let manual_key = row.payload["last_run_id"].as_str().unwrap();
    f.await_job(JOB, manual_key, "failed", 1).await;
    f.race_recovery().await;
    assert_eq!(get(&f, id).await["last_run"]["state"], "failed");
    let calls = server.received_requests().await.unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[2].body_json::<Value>().unwrap()["settings"]["channel"],
        "two"
    );
    f.app
        .deps
        .resources
        .hard_delete(JOB, manual_key)
        .await
        .unwrap();
    assert!(get(&f, id).await["last_run"].is_null());
}
