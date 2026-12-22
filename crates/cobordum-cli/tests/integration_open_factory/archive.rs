//! Factory checkpoints and interactive gates must agree across an archive.
use super::*;
use cobordum_app::agent_runtime_service::KIND_INTERACTION;
use cobordum_app::open_factory_service::{FactoryProgress, FactoryRunView};
use cobordum_domain::error::ErrorCode;

#[tokio::test]
async fn archiving_a_paused_scope_closes_both_gate_and_checkpoint() {
    for stage in [0, 1] {
        let f = Fixture::new().await;
        let paused = f.run(&nested(), Default::default()).await.unwrap();
        let interaction = paused.pending_gate.as_ref().unwrap().interaction_id;
        f.app
            .agent_runtime
            .archive_agent(&f.ctx, f.org, f.project, paused.stages[stage].agent_id)
            .await
            .unwrap();
        let row = f.checkpoint(&paused).await;
        assert_eq!(row.state.as_deref(), Some("failed"));
        assert_eq!(row.payload["revision"], 2);
        assert!(row.payload.get("continuation").is_none());
        let gate = f
            .app
            .deps
            .resources
            .get(KIND_INTERACTION, &interaction.encode())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gate.state.as_deref(), Some("canceled"));
        assert_eq!(gate.payload["state"], "canceled");
        let view = f
            .app
            .open_factory
            .inspect_factory_run(&f.ctx, f.org, f.project, paused.run_id)
            .await
            .unwrap();
        assert!(matches!(
            view,
            FactoryRunView::Progress {
                state: FactoryProgress::Failed {
                    error_code: ErrorCode::StateTransitionConflict
                },
                revision: 2,
                ..
            }
        ));
        assert_eq!(
            f.resume(&paused, "approved").await.unwrap_err().code,
            ErrorCode::StateTransitionConflict
        );
        assert_eq!(f.calls().await.len(), 2);
    }
}
