//! One statement builder for the scoped lists of the pool and of a write
//! transaction. SQLite cannot use an index for `$2 IS NULL OR org_id = $2`,
//! so the statement contains only the filters that are present.
use super::SqlBackend;
use super::transactions::WriteTx;
use cobordum_ports::storage::ResourceFilter;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Dialect {
    Sqlite,
    Postgres,
}

impl From<&SqlBackend> for Dialect {
    fn from(backend: &SqlBackend) -> Self {
        match backend {
            SqlBackend::Sqlite(_) => Self::Sqlite,
            SqlBackend::Postgres(_) => Self::Postgres,
        }
    }
}

impl From<&WriteTx> for Dialect {
    fn from(tx: &WriteTx) -> Self {
        match tx {
            WriteTx::Sqlite(_) => Self::Sqlite,
            WriteTx::Postgres(_) => Self::Postgres,
        }
    }
}

/// Caller values are only ever returned for binding, in placeholder order.
/// The SQL text consists of the fixed fragments below.
pub(super) fn select<'a>(
    dialect: Dialect,
    kind: &'a str,
    filter: ResourceFilter<'a>,
    include_deleted: bool,
    order: &'static str,
) -> (String, Vec<&'a str>) {
    let mut sql = String::from("SELECT * FROM resources WHERE kind = $1");
    let mut values = vec![kind];
    // Without statistics SQLite prefers whichever index matches the most
    // columns, which is a whole project, or one that avoids a sort, which is
    // the whole kind. Unary plus excludes an expression from index selection
    // there, leaving the far more selective parent or name index.
    let plus = if dialect == Dialect::Sqlite { "+" } else { "" };
    let scope = if filter.parent_id.is_some() { plus } else { "" };
    for (prefix, column, value) in [
        ("", "id", filter.id),
        (scope, "org_id", filter.org_id),
        (scope, "project_id", filter.project_id),
        ("", "parent_id", filter.parent_id),
        ("", "name", filter.name),
        (scope, "state", filter.state),
    ] {
        if let Some(value) = value {
            values.push(value);
            sql.push_str(&format!(" AND {prefix}{column} = ${}", values.len()));
        }
    }
    if !include_deleted {
        sql.push_str(" AND deleted_at IS NULL");
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(plus);
    sql.push_str(order);
    (sql, values)
}
