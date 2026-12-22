//! Resource names are bounded, but OFS stage names and factory labels can
//! be longer. Normalization of one must not change the other's identity.
use super::*;
use cobordum_domain::agent_config::MemoryStoreAccess;
use cobordum_domain::identity::resource_name;

async fn workspace(f: &Fixture, name: &str) -> String {
    let mut bundle = factory("");
    let manifest = bundle.files.get_mut("factory.yaml").unwrap();
    *manifest = manifest.replace("name: sample", &format!("name: {name:?}"));
    let run = f.run(&bundle, Default::default()).await.unwrap();
    let runtime = &f.app.agent_runtime;
    let agent = runtime
        .get_agent_internal(run.stages[0].agent_id)
        .await
        .unwrap();
    assert_eq!(resource_name(&agent.name).unwrap(), agent.name);
    let config = runtime
        .get_agent_config(agent.current_config_id)
        .await
        .unwrap();
    let attachments = config.compiled.definition.memory_stores.unwrap();
    assert_eq!(attachments.len(), 1);
    attachments[0].name.clone()
}

#[tokio::test]
async fn legacy_workspaces_are_reused_only_for_the_original_factory() {
    let f = Fixture::new().await;
    let legacy_name = "factory-alpha-beta-workspace";
    let legacy = f
        .app
        .secret_skill_memory
        .create_memory_store(
            &f.ctx,
            f.org,
            f.project,
            legacy_name,
            "Open Factory 'Alpha Beta' workspace memory",
            MemoryStoreAccess::ReadWrite,
        )
        .await
        .unwrap();
    assert_eq!(workspace(&f, "Alpha Beta").await, legacy_name);
    let mut names = BTreeSet::from([legacy_name.to_owned()]);
    for label in [
        "alpha-beta",
        "alpha.beta",
        "東京",
        "北京",
        &"x".repeat(47),
        &"界".repeat(1050),
    ] {
        let generated = workspace(&f, label).await;
        assert!(names.insert(generated.clone()), "shared store for {label}");
        assert_eq!(workspace(&f, label).await, generated);
    }
    assert_eq!(workspace(&f, "sample").await, "factory-sample-workspace");
    let rows = f.rows(KIND_MEMORY_STORE).await;
    assert_eq!(rows.len(), names.len() + 1);
    assert!(
        rows.iter()
            .any(|r| r.id == legacy.id.encode() && r.name.as_deref() == Some(legacy_name))
    );
}

#[tokio::test]
async fn a_resumed_child_keeps_its_full_stage_key_and_a_valid_display_name() {
    let f = Fixture::new().await;
    for stage in [
        "x".repeat(64),
        "control\0stage".to_owned(),
        "cafe\u{301}".to_owned(),
    ] {
        let key = serde_json::to_string(&stage).unwrap();
        let bundle = factory(&format!(
            r#"
blueprint:
  worker: foreman
  start: {{to: plan}}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        review: {{prompt: Continue?, outputs: "yes | no"}}
      to: {key}
    {key}: {{worker: maker, prompt: Build, to: end}}
"#
        ))
        .with_file(
            "workers/maker/worker.md",
            "---\nworkerRole: implement\n---\nBuild.",
        );
        let paused = f.run(&bundle, Default::default()).await.unwrap();
        let done = f.resume(&paused, "yes").await.unwrap();
        assert_eq!(done.stages[1].stage, stage);
        let child = f
            .app
            .agent_runtime
            .get_agent_internal(done.stages[1].agent_id)
            .await
            .unwrap();
        assert_eq!(child.subagent_key.as_deref(), Some(stage.as_str()));
        assert_eq!(resource_name(&child.name).unwrap(), child.name);
    }
}
