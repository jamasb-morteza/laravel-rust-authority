//! Field-aware query operations. All fields influencing selection, order,
//! or aggregate values must be independently readable on each included row.
use crate::{AuthorizedQuery, FieldRule, MetricOperation, VersionedPolicy, metrics::measure};
use authority_core::{AuthorizationContext, Compare, Kind, Resource, TransitionValue};
use laravel::{
    abort_with,
    db::{self, col},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_FILTERS: usize = 16;
const MAX_SORTS: usize = 4;
const MAX_OFFSET: u64 = 100_000;
const MAX_LIMIT: u64 = 1000;

/// Closed set of parameterized filters. All filters are intersected.
/// Names refer only to the independently configured readable fields.
#[derive(Debug, Clone)]
pub enum SearchFilter {
    Compare {
        field: String,
        op: Compare,
        value: TransitionValue,
    },
    Contains {
        field: String,
        text: String,
    },
    IsNull {
        field: String,
        is_null: bool,
    },
}
impl SearchFilter {
    fn field(&self) -> &str {
        match self {
            Self::Compare { field, .. }
            | Self::Contains { field, .. }
            | Self::IsNull { field, .. } => field,
        }
    }
    fn condition(&self, field: &str, kind: Kind) -> laravel::Result<db::Condition> {
        let c = col(field);
        Ok(match self {
            Self::Compare { op, value, .. } => {
                if value.kind() != kind
                    || (!matches!(op, Compare::Eq | Compare::Ne) && kind != Kind::Integer)
                {
                    return Err(abort_with(422, "Invalid search comparison"));
                }
                let rhs = match value {
                    TransitionValue::Integer(v) => db::expr(*v),
                    TransitionValue::Boolean(v) => db::expr(*v),
                    TransitionValue::Uuid(v) => db::expr(*v),
                    TransitionValue::Text(v) => {
                        if v.len() > 1024 || v.contains('\0') {
                            return Err(abort_with(422, "Invalid search text"));
                        }
                        db::expr(v.clone())
                    }
                };
                match op {
                    Compare::Eq => c.eq(rhs),
                    Compare::Ne => c.ne(rhs),
                    Compare::Lt => c.lt(rhs),
                    Compare::Le => c.le(rhs),
                    Compare::Gt => c.gt(rhs),
                    Compare::Ge => c.ge(rhs),
                }
            }
            Self::Contains { text, .. } => {
                if kind != Kind::Text || text.is_empty() || text.len() > 256 || text.contains('\0')
                {
                    return Err(abort_with(422, "Invalid search text"));
                }
                // Native builder escapes literal %, _ and backslash.
                c.contains(text)
            }
            Self::IsNull { is_null, .. } => {
                if *is_null {
                    c.is_null()
                } else {
                    c.is_not_null()
                }
            }
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}
#[derive(Debug, Clone)]
pub struct SearchSort {
    pub field: String,
    pub direction: SortDirection,
}
#[derive(Debug, Clone, Default)]
pub struct SearchRequest {
    pub filters: Vec<SearchFilter>,
    pub sort: Vec<SearchSort>,
}

/// Counts and integer aggregates over the same field-authorized population.
/// SQL numeric SUM/AVG are returned as decimal strings, never lossy floats.
#[derive(Debug, Clone, PartialEq, Eq, db::FromRow)]
pub struct IntegerSummary {
    pub rows: i64,
    pub non_null: i64,
    pub sum: Option<String>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub average: Option<String>,
}

/// Read-only opaque result scope. Not a generic SQL builder or detached
/// authorization proof. Every statement retains the original revision,
/// context, row policy and field guards; stale scopes fail closed.
pub struct FieldSearch<'a, R: Resource> {
    row: &'a VersionedPolicy<R>,
    fields: &'a BTreeMap<String, FieldRule<R>>,
    scope: AuthorizedQuery<R>,
    sort: Vec<(&'static str, SortDirection)>,
}

impl<'a, R: Resource> FieldSearch<'a, R> {
    pub(crate) async fn new(
        row: &'a VersionedPolicy<R>,
        fields: &'a BTreeMap<String, FieldRule<R>>,
        ctx: &AuthorizationContext,
        request: &SearchRequest,
    ) -> laravel::Result<Self> {
        if request.filters.len() > MAX_FILTERS || request.sort.len() > MAX_SORTS {
            return Err(abort_with(422, "Search exceeds complexity limit"));
        }
        let mut guards = BTreeSet::new();
        let mut conditions = Vec::new();
        let mut sort = Vec::new();
        let mut ordered = BTreeSet::new();
        for filter in &request.filters {
            let rule = fields
                .get(filter.field())
                .ok_or_else(|| abort_with(422, "Unknown search field"))?;
            conditions.push(filter.condition(rule.column, rule.kind)?);
            guards.insert(filter.field());
        }
        for item in &request.sort {
            let rule = fields
                .get(&item.field)
                .ok_or_else(|| abort_with(422, "Unknown sort field"))?;
            if !ordered.insert(rule.column) {
                return Err(abort_with(422, "Duplicate sort field"));
            }
            guards.insert(item.field.as_str());
            sort.push((rule.column, item.direction));
        }
        let mut scope = row.query(ctx).await?;
        // Use the same validated field rules as projection. Do not mask a
        // value to NULL then filter: hidden and readable NULL must differ.
        // Guard every referenced logical field, even if a future adapter
        // maps multiple logical fields to a physical column.
        for name in guards {
            let rule = &fields[name];
            scope.builder = scope
                .builder
                .filter(rule.condition(row, ctx, &scope.connection)?);
        }
        for condition in conditions {
            scope.builder = scope.builder.filter(condition);
        }
        sort.push((R::ID_FIELD, SortDirection::Asc));
        validate_statement(&scope.builder.clone().select([R::ID_FIELD]))?;
        Ok(Self {
            row,
            fields,
            scope,
            sort,
        })
    }

    /// Count all matching rows, including readable NULL. Sort guards are
    /// part of the population even though ORDER BY is not used for count.
    pub async fn count(&self) -> laravel::Result<u64> {
        measure(
            self.row.authority().metrics(),
            MetricOperation::SearchSql,
            self.scope.builder.count(),
        )
        .await
    }

    /// Bounded offset page of native IDs. All sort fields are readable on
    /// every included row; native ID provides deterministic tie breaking.
    pub async fn ids_page(&self, offset: u64, limit: u64) -> laravel::Result<Vec<R::Id>>
    where
        R::Id: db::Decode,
    {
        let query = self.ordered_page(offset, limit)?.select([R::ID_FIELD]);
        validate_statement(&query)?;
        measure(
            self.row.authority().metrics(),
            MetricOperation::SearchSql,
            query.pluck(R::ID_FIELD),
        )
        .await
    }

    /// Return the same sorted page with independently redacted projection
    /// fields. Projection-only fields do not change the result population.
    pub async fn page_fields(
        &self,
        offset: u64,
        limit: u64,
        names: &[&str],
    ) -> laravel::Result<Vec<crate::ProjectedRow<R::Id>>>
    where
        R::Id: db::Decode,
    {
        if names.is_empty() || names.len() > 64 {
            return Err(abort_with(422, "Invalid search projection size"));
        }
        let mut selected = BTreeMap::new();
        for name in names {
            let field = self
                .fields
                .get(*name)
                .ok_or_else(|| abort_with(422, "Unknown projection field"))?;
            if selected.insert((*name).to_owned(), field).is_some() {
                return Err(abort_with(422, "Duplicate projection field"));
            }
        }
        let page = self.ordered_page(offset, limit)?.select(
            self.sort
                .iter()
                .map(|(column, _)| *column)
                .collect::<Vec<_>>(),
        );
        crate::fields::project_page(self.row, &self.scope, &selected, page, &self.sort).await
    }

    fn ordered_page(&self, offset: u64, limit: u64) -> laravel::Result<db::Builder> {
        if offset > MAX_OFFSET || limit == 0 || limit > MAX_LIMIT {
            return Err(abort_with(422, "Invalid search page bounds"));
        }
        let mut query = self.scope.builder.clone();
        for (column, direction) in &self.sort {
            query = query.order_by(match direction {
                SortDirection::Asc => col(*column).asc(),
                SortDirection::Desc => col(*column).desc(),
            });
        }
        Ok(query.offset(offset).limit(limit))
    }

    /// One statement, additional independent guard on the aggregated
    /// field, exact numeric results. Hidden values cannot contribute
    /// to row count, non-null count, sum, min, max or average.
    pub async fn integer_summary(&self, field: &str) -> laravel::Result<IntegerSummary> {
        let rule = self
            .fields
            .get(field)
            .filter(|rule| rule.kind == Kind::Integer)
            .ok_or_else(|| abort_with(422, "Unknown integer aggregate field"))?;
        let visible = self
            .scope
            .builder
            .clone()
            .filter(rule.condition(self.row, &self.scope.context, &self.scope.connection)?)
            .select([col(rule.column).alias("authority_value")]);
        let sql = validate_statement(&visible)?;
        // Fixed package-owned aggregate, native compiler supplies the
        // inner SELECT and all bound values. No caller-owned SQL/identifier.
        let statement=format!("SELECT count(*) AS rows,count(authority_value) AS non_null,
            sum(authority_value)::text AS sum,min(authority_value) AS min,max(authority_value) AS max,
            avg(authority_value)::text AS average FROM ({}) AS authority_visible_values",sql.text());
        let mut query = self
            .scope
            .connection
            .query(db::sqlx::AssertSqlSafe(statement))
            .use_write_connection();
        for value in sql.bindings() {
            query = query.bind(value.clone());
        }
        measure(
            self.row.authority().metrics(),
            MetricOperation::SearchSql,
            query.select_one_as::<IntegerSummary>(),
        )
        .await?
        .ok_or_else(|| abort_with(503, "Aggregate unavailable"))
    }
}
fn validate_statement(builder: &db::Builder) -> laravel::Result<db::Sql> {
    let sql = builder.to_sql()?;
    if sql.bindings().len() > 32_000 || sql.text().len() > 2_097_152 {
        return Err(abort_with(422, "Search statement exceeds complexity limit"));
    }
    Ok(sql)
}
