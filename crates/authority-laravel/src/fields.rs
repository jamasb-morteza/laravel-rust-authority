//! Bounded projections and independent field authorization.
use crate::{AuthorizedQuery, MetricOperation, VersionedPolicy, metrics::measure, value_expr};
use authority_core::{
    Attribute, AuthorizationContext, Identifier, Kind, PermissionCatalog, Resource, ResourceId,
    Rule, TransitionValue, TypedField, Uuid, ValidatedPolicy,
};
use laravel::{
    abort_with,
    db::{self, col},
};

use std::collections::BTreeMap;

/// Sealed by Attribute. Text values decode into owned Strings, not static
/// references. Each native type has exactly one supported output type.
pub trait ReadableAttribute: Attribute {
    type Output: db::Decode;
}
impl ReadableAttribute for i64 {
    type Output = i64;
}
impl ReadableAttribute for bool {
    type Output = bool;
}
impl ReadableAttribute for Uuid {
    type Output = Uuid;
}
impl ReadableAttribute for &'static str {
    type Output = String;
}

/// Trusted configuration: a row access policy plus a separate static field
/// policy for the selected column. Only the intersection is queryable.
/// No method exposes the unfiltered column, underlying builder or aggregate.
pub struct FieldReadPolicy<R: Resource, T: ReadableAttribute> {
    row: VersionedPolicy<R>,
    field: TypedField<R, T>,
    policy: FieldRule<R>,
}
impl<R: Resource, T: ReadableAttribute> FieldReadPolicy<R, T> {
    pub fn new(
        row: VersionedPolicy<R>,
        field: TypedField<R, T>,
        rules: Vec<Rule<R>>,
    ) -> laravel::Result<Self> {
        let policy = FieldRule::new(field, rules)?;
        policy.validate(&row)?;
        Ok(Self { row, field, policy })
    }
    async fn scope(&self, ctx: &AuthorizationContext) -> laravel::Result<AuthorizedQuery<R>> {
        let mut query = self.row.query(ctx).await?;
        let condition = self.policy.condition(&self.row, ctx, &query.connection)?;
        query.builder = query.builder.filter(condition);
        Ok(query)
    }
    /// None means missing or denied. Some(None) means an authorized SQL NULL.
    pub async fn read(
        &self,
        ctx: &AuthorizationContext,
        id: ResourceId<R>,
    ) -> laravel::Result<Option<Option<T::Output>>> {
        let scope = self.scope(ctx).await?;
        measure(
            self.row.authority().metrics(),
            MetricOperation::FieldSql,
            scope
                .builder
                .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
                .select([self.field.name()])
                .first::<Option<T::Output>>(),
        )
        .await
    }
    /// Keyset page of authorized IDs and this one independently authorized
    /// field. NULL is preserved; unauthorized rows/fields are omitted.
    pub async fn page(
        &self,
        ctx: &AuthorizationContext,
        after: Option<ResourceId<R>>,
        limit: u64,
    ) -> laravel::Result<Vec<(R::Id, Option<T::Output>)>>
    where
        R::Id: db::Decode,
    {
        let scope = self.scope(ctx).await?;
        measure(
            self.row.authority().metrics(),
            MetricOperation::FieldSql,
            scope
                .builder
                .filter(after.map(|id| col(R::ID_FIELD).gt(value_expr(id.value().as_value()))))
                .select([R::ID_FIELD, self.field.name()])
                .order_by(R::ID_FIELD)
                .limit(limit.min(1000))
                .get::<(R::Id, Option<T::Output>)>(),
        )
        .await
    }
}

/// Independently validated rules for one field. An empty rule set denies.
pub struct FieldRule<R: Resource> {
    pub(crate) column: &'static str,
    pub(crate) kind: Kind,
    policy: ValidatedPolicy<R>,
    permissions: Option<PermissionCatalog<R>>,
}
impl<R: Resource> FieldRule<R> {
    pub fn new<T: Attribute>(
        field: TypedField<R, T>,
        rules: Vec<Rule<R>>,
    ) -> laravel::Result<Self> {
        Self::from_column(field.name(), T::KIND, rules)
    }
    pub(crate) fn from_column(
        column: &'static str,
        kind: Kind,
        rules: Vec<Rule<R>>,
    ) -> laravel::Result<Self> {
        if column == R::ID_FIELD || !R::FIELDS.iter().any(|f| f.name == column && f.kind == kind) {
            return Err(abort_with(422, "Invalid authorized field"));
        }
        let policy =
            ValidatedPolicy::new(rules).map_err(|_| abort_with(422, "Invalid field rules"))?;
        Ok(Self {
            column,
            kind,
            policy,
            permissions: None,
        })
    }
    /// Optional independent static permission catalog. The host provisions
    /// its own stable field permission keys. No delegated field access.
    pub fn with_permissions(mut self, catalog: PermissionCatalog<R>) -> laravel::Result<Self> {
        if self.permissions.is_some()
            || catalog.dynamic_version().is_some()
            || catalog
                .entries()
                .iter()
                .any(|entry| catalog.delegation_for(entry.ability()))
        {
            return Err(abort_with(
                422,
                "Invalid or duplicate field permission catalog",
            ));
        }
        self.permissions = Some(catalog);
        Ok(self)
    }
    pub(crate) fn validate(&self, row: &VersionedPolicy<R>) -> laravel::Result<()> {
        if let Some(catalog) = &self.permissions {
            let key = catalog
                .key_for(row.ability())
                .ok_or_else(|| abort_with(422, "Field ability is not mapped"))?;
            if row
                .permission_catalog()
                .and_then(|c| c.key_for(row.ability()))
                == Some(key)
            {
                return Err(abort_with(
                    422,
                    "Field permission must differ from row permission",
                ));
            }
        }
        self.policy
            .validate_relationship_targets(row.authority().registry())
            .map_err(|_| abort_with(422, "Invalid field relationship mapping"))
    }
    pub(crate) fn condition(
        &self,
        row: &VersionedPolicy<R>,
        ctx: &AuthorizationContext,
        connection: &db::AnyConnection,
    ) -> laravel::Result<db::Condition> {
        let plan = match &self.permissions {
            Some(catalog) => self
                .policy
                .bind_with_permissions(ctx, row.ability(), catalog),
            None => self.policy.bind_authorization(ctx, row.ability()),
        }
        .map_err(|_| abort_with(403, "Invalid field authorization context"))?;
        Ok(crate::lower(connection, plan.predicate()))
    }
}

/// A visible SQL NULL is distinct from a redacted field. Values are owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldVisibility {
    Hidden,
    Visible(Option<TransitionValue>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedRow<I> {
    pub id: I,
    pub fields: BTreeMap<String, FieldVisibility>,
}

/// A bounded multi-field projection of an independently authorized row.
/// Only configured columns are considered; no arbitrary filters/sorts.
pub struct FieldProjection<R: Resource> {
    row: VersionedPolicy<R>,
    fields: BTreeMap<String, FieldRule<R>>,
}
impl<R: Resource> FieldProjection<R> {
    pub fn new(row: VersionedPolicy<R>, fields: Vec<FieldRule<R>>) -> laravel::Result<Self> {
        let mut mapped = BTreeMap::new();
        for field in fields {
            if mapped.insert(field.column.to_owned(), field).is_some() {
                return Err(abort_with(422, "Duplicate projection field"));
            }
        }
        Self::from_named(row, mapped)
    }
    pub(crate) fn from_named(
        row: VersionedPolicy<R>,
        fields: BTreeMap<String, FieldRule<R>>,
    ) -> laravel::Result<Self> {
        validate_fields(&row, &fields)?;
        Ok(Self { row, fields })
    }
    /// Search only independently readable configured fields.
    pub async fn search(
        &self,
        ctx: &AuthorizationContext,
        request: &crate::SearchRequest,
    ) -> laravel::Result<crate::FieldSearch<'_, R>> {
        crate::FieldSearch::new(&self.row, &self.fields, ctx, request).await
    }

    pub async fn read(
        &self,
        ctx: &AuthorizationContext,
        id: ResourceId<R>,
    ) -> laravel::Result<Option<ProjectedRow<R::Id>>>
    where
        R::Id: db::Decode,
    {
        let mut rows = project(
            &self.row,
            ctx,
            &self
                .fields
                .iter()
                .map(|(name, field)| (name.clone(), field))
                .collect(),
            Some(id),
            None,
            1,
        )
        .await?;
        Ok(rows.pop())
    }
    pub async fn page(
        &self,
        ctx: &AuthorizationContext,
        after: Option<ResourceId<R>>,
        limit: u64,
    ) -> laravel::Result<Vec<ProjectedRow<R::Id>>>
    where
        R::Id: db::Decode,
    {
        project(
            &self.row,
            ctx,
            &self
                .fields
                .iter()
                .map(|(name, field)| (name.clone(), field))
                .collect(),
            None,
            after,
            limit,
        )
        .await
    }
}
pub(crate) fn validate_fields<R: Resource>(
    row: &VersionedPolicy<R>,
    fields: &BTreeMap<String, FieldRule<R>>,
) -> laravel::Result<()> {
    if fields.is_empty() || fields.len() > 64 {
        return Err(abort_with(422, "Projection requires 1 to 64 fields"));
    }
    for field in fields.values() {
        field.validate(row)?;
    }
    Ok(())
}
pub(crate) async fn project<R: Resource>(
    row: &VersionedPolicy<R>,
    ctx: &AuthorizationContext,
    fields: &BTreeMap<String, &FieldRule<R>>,
    exact: Option<ResourceId<R>>,
    after: Option<ResourceId<R>>,
    limit: u64,
) -> laravel::Result<Vec<ProjectedRow<R::Id>>>
where
    R::Id: db::Decode,
{
    if fields.is_empty() || fields.len() > 64 {
        return Err(abort_with(422, "Projection requires 1 to 64 fields"));
    }
    for field in fields.values() {
        field.validate(row)?;
    }
    let scope = row.query(ctx).await?;
    let page = scope
        .builder
        .clone()
        .filter(exact.map(|id| col(R::ID_FIELD).eq(value_expr(id.value().as_value()))))
        .filter(after.map(|id| col(R::ID_FIELD).gt(value_expr(id.value().as_value()))))
        .select([R::ID_FIELD])
        .order_by(R::ID_FIELD)
        .limit(limit.min(1000));
    project_page(
        row,
        &scope,
        fields,
        page,
        &[(R::ID_FIELD, crate::SortDirection::Asc)],
    )
    .await
}

/// Compose a previously authorized page and independent field redaction
/// into a single statement. The page carries only its guarded sort keys
/// and ID; all values in the output use independent read predicates.
pub(crate) async fn project_page<R: Resource>(
    row: &VersionedPolicy<R>,
    scope: &AuthorizedQuery<R>,
    fields: &BTreeMap<String, &FieldRule<R>>,
    page: db::Builder,
    order: &[(&'static str, crate::SortDirection)],
) -> laravel::Result<Vec<ProjectedRow<R::Id>>>
where
    R::Id: db::Decode,
{
    if fields.is_empty() || fields.len() > 64 {
        return Err(abort_with(422, "Projection requires 1 to 64 fields"));
    }
    let connection = &scope.connection;
    let base = &scope.builder;
    let ctx = &scope.context;
    let alias = if R::TABLE == "authority_projection_page" {
        "authority_projection_page_alt"
    } else {
        "authority_projection_page"
    };
    let outer_id = format!("{alias}.{}", R::ID_FIELD);
    let native_id = format!("{}.{}", R::TABLE, R::ID_FIELD);
    let mut selections = vec![db::Selection::from(outer_id.as_str())];
    for (i, field) in fields.values().enumerate() {
        let condition = field.condition(row, ctx, connection)?;
        let visible = base
            .clone()
            .filter(col(&native_id).eq(col(&outer_id)))
            .filter(condition);
        selections.push(
            visible
                .clone()
                .select([db::expr(true)])
                .alias(format!("visible_{i}")),
        );
        selections.push(visible.select([field.column]).alias(format!("value_{i}")));
    }
    let mut query = connection.table(db::sub(page, alias)).select(selections);
    for (column, direction) in order {
        let c = col(format!("{alias}.{column}"));
        query = query.order_by(match direction {
            crate::SortDirection::Asc => c.asc(),
            crate::SortDirection::Desc => c.desc(),
        });
    }
    let sql = query.to_sql()?;
    // Bound the composed statement as well as each individual policy.
    if sql.bindings().len() > 32_000 || sql.text().len() > 2_097_152 {
        return Err(abort_with(
            422,
            "Projection statement exceeds complexity limit",
        ));
    }
    let mut query = connection
        .query(db::sqlx::AssertSqlSafe(sql.text().to_owned()))
        .use_write_connection();
    for binding in sql.bindings() {
        query = query.bind(binding.clone());
    }
    let rows = measure(
        row.authority().metrics(),
        MetricOperation::FieldSql,
        query.select(),
    )
    .await?;
    let mut results = Vec::with_capacity(rows.len());
    for record in rows {
        let id = record.try_get::<R::Id>(0usize)?;
        let mut projected = BTreeMap::new();
        for (i, (name, field)) in fields.iter().enumerate() {
            let visibility = if record.try_get::<Option<bool>>(1 + i * 2)? != Some(true) {
                FieldVisibility::Hidden
            } else {
                let index = 2 + i * 2;
                let value = match field.kind {
                    Kind::Integer => record
                        .try_get::<Option<i64>>(index)?
                        .map(TransitionValue::Integer),
                    Kind::Boolean => record
                        .try_get::<Option<bool>>(index)?
                        .map(TransitionValue::Boolean),
                    Kind::Uuid => record
                        .try_get::<Option<Uuid>>(index)?
                        .map(TransitionValue::Uuid),
                    Kind::Text => record
                        .try_get::<Option<String>>(index)?
                        .map(TransitionValue::Text),
                };
                FieldVisibility::Visible(value)
            };
            projected.insert(name.clone(), visibility);
        }
        results.push(ProjectedRow {
            id,
            fields: projected,
        });
    }
    Ok(results)
}
