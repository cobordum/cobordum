//! Previous versions accepted agent/profile budgets without project_id.
//! Recover only a matching target in the issuing organization.
use super::*;

pub(super) async fn legacy_budget_scope(db: &Store) {
    for (kind, target, scope, field) in [
        ("agent", IdKind::Agent, "agent", "agent_id"),
        (
            "agent_profile",
            IdKind::AgentProfile,
            "profile",
            "agent_profile_id",
        ),
    ] {
        let org = PublicId::new(IdKind::Organization);
        let project = PublicId::new(IdKind::Project);
        let id = PublicId::new(target);
        let mut target = row(kind, &id.encode(), "active");
        target.org_id = Some(org.encode());
        target.project_id = Some(project.encode());
        target.parent_id = None;
        target.payload = json!({"id":id, "org_id":org, "project_id":project});
        db.upsert(target).await.unwrap();
        let create = |owner: PublicId| {
            let bid = PublicId::new(IdKind::Budget);
            let mut budget = row("budget", &bid.encode(), "active");
            budget.org_id = Some(owner.encode());
            budget.project_id = None;
            budget.parent_id = Some(owner.encode());
            budget.payload = json!({
                "id": bid, "org_id": owner, "scope": scope, (field):id,
                "interval": "month", "amount_usd": "1.2300",
                "created_at": budget.created_at, "updated_at": budget.updated_at
            });
            budget
        };
        let mut valid = create(org);
        let foreign = create(PublicId::new(IdKind::Organization));
        let mut mismatched = create(org);
        mismatched.payload["project_id"] = json!(PublicId::new(IdKind::Project));
        for record in [&valid, &foreign, &mismatched] {
            db.upsert(record.clone()).await.unwrap();
        }
        let (first, second) = tokio::join!(db.migrate(), db.migrate());
        first.unwrap();
        second.unwrap();
        valid.project_id = Some(project.encode());
        valid.payload["project_id"] = json!(project);
        for expected in [valid, foreign, mismatched] {
            let actual = db.get("budget", &expected.id).await.unwrap().unwrap();
            assert_eq!(actual, expected);
        }
    }
}
