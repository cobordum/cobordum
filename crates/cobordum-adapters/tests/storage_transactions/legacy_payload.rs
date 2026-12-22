//! A pre-index resources table may already contain JSON strings with
//! embedded NULs. New metadata expressions must index them without
//! altering the source, including literal backslash escapes.
use super::*;

pub(super) async fn upgrade(url: &str) {
    let pool = sqlx::PgPool::connect(url).await.unwrap();
    sqlx::query("CREATE TABLE resources (
        kind TEXT NOT NULL, id TEXT NOT NULL, org_id TEXT, project_id TEXT, parent_id TEXT,
        name TEXT, state TEXT, payload TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, deleted_at TEXT,
        PRIMARY KEY (kind,id)
    )").execute(&pool).await.unwrap();
    let source = json!({"turn_id":"test-turn","input_kind":"content","backlog_order":12,
        "message":[JSON_TEXT, "x\\\\\0y", "\\u0000", "\0", "é🌱", "t\u{001f}"],
        "nested":{"x\0key":[{"0":"test\0"}]}});
    let text = source.to_string();
    for (kind, state) in [("agent_input", "resolved"), ("tool_call", "completed")] {
        sqlx::query("INSERT INTO resources (kind,id,org_id,project_id,parent_id,state,payload,created_at,updated_at)
            VALUES ($1,'legacy-index-probe','org','project','legacy-owner',$2,$3,$4,$4)")
            .bind(kind).bind(state).bind(&text).bind(Utc::now().to_rfc3339()).execute(&pool).await.unwrap();
    }
    let store = Store::connect(url).await.unwrap();
    store.migrate().await.unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_indexes WHERE schemaname=current_schema()
        AND tablename='resources' AND indexname IN ('idx_agent_input_order','idx_agent_tool_turn')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 2);
    for kind in ["agent_input", "tool_call"] {
        let rec = store
            .get(kind, "legacy-index-probe")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.payload, source);
        let raw: String = sqlx::query_scalar(
            "SELECT payload FROM resources WHERE kind=$1 AND id='legacy-index-probe'",
        )
        .bind(kind)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(raw.as_bytes(), text.as_bytes());
    }
    drop(store);
    pool.close().await;
}
