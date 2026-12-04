//! Transactional resource creation and terminal deletion.
use crate::{
    FieldRule, MutationPatch, VersionedPolicy,
    audit::AuditMeta,
    lower,
    mutation::execute_select,
    revision::{Eligibility, current_revision, remove_entity_facts, require_identity},
    value_expr,
};
use authority_core::{
    Attribute, AuthorizationContext, Identifier, Resource, ResourceId, SecurityId, TypedField,
    Value,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, Builder, col, sqlx::AssertSqlSafe},
};
use std::collections::BTreeMap;

const MAX_DELETE_BATCH: usize = 64;

fn resource_scope<R: Resource>(
    policy: &VersionedPolicy<R>,
    context: &AuthorizationContext,
    connection: &db::AnyConnection,
    id: ResourceId<R>,
    revision: i64,
) -> laravel::Result<Builder> {
    let plan = policy.bind(context)?;
    Ok(connection
        .table(R::TABLE)
        .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
        .filter(lower(connection, plan.predicate()) & policy.fence(connection, context, revision))
        .select([R::ID_FIELD]))
}
async fn exact(tx: &mut AnyTransaction<'_>, query: Builder) -> laravel::Result<()> {
    if execute_select(tx, &query.to_sql()?).await?.len() != 1 {
        return Err(abort_with(404, "Resource not found or not authorized"));
    }
    Ok(())
}

fn native_value(value: Value) -> db::Value<'static> {
    match value {
        Value::Integer(v) => db::Value::BigInteger(Some(v)),
        Value::Uuid(v) => db::Value::Uuid(Some(v)),
        Value::Boolean(v) => db::Value::Boolean(Some(v)),
        Value::Text(v) => db::Value::Text(Some(v.into())),
    }
}

// Only validated policy identifiers and native compiler fragments.
fn quoted(name: &str) -> String {
    format!("\"{name}\"")
}

/// An authorized existing creation anchor and an independent policy on
/// the actual new row. All input fields need a creation field rule.
pub struct CreatePolicy<A: Resource, R: Resource> {
    anchor: VersionedPolicy<A>,
    created: VersionedPolicy<R>,
    fields: BTreeMap<&'static str, FieldRule<R>>,
    anchor_column: Option<&'static str>,
}
impl<A: Resource, R: Resource> CreatePolicy<A, R> {
    pub fn new(
        anchor: VersionedPolicy<A>,
        created: VersionedPolicy<R>,
        fields: Vec<FieldRule<R>>,
    ) -> laravel::Result<Self> {
        if !std::sync::Arc::ptr_eq(&anchor.authority().registry, &created.authority().registry)
            || anchor.authority().connection != created.authority().connection
            || anchor.version() != created.version()
            || fields.is_empty()
            || fields.len() > 64
        {
            return Err(abort_with(422, "Invalid creation policy configuration"));
        }
        let mut mapped = BTreeMap::new();
        for field in fields {
            field.validate(&created)?;
            if field.column == R::ID_FIELD
                || Some(field.column) == R::TENANT_FIELD
                || mapped.insert(field.column, field).is_some()
            {
                return Err(abort_with(422, "Invalid creation field"));
            }
        }
        Ok(Self {
            anchor,
            created,
            fields: mapped,
            anchor_column: None,
        })
    }

    /// Optional fixed native foreign-key mapping. Authority supplies the
    /// value from the authorized anchor, never from request input. The
    /// actual stored row must still reference this exact anchor.
    pub fn with_anchor_field(mut self, field: TypedField<R, A::Id>) -> laravel::Result<Self>
    where
        A::Id: Attribute,
    {
        let name = field.name();
        if self.anchor_column.is_some()
            || self.fields.contains_key(name)
            || name == R::ID_FIELD
            || Some(name) == R::TENANT_FIELD
            || !R::FIELDS
                .iter()
                .any(|f| f.name == name && f.kind == <A::Id as Identifier>::KIND)
        {
            return Err(abort_with(
                422,
                "Invalid or duplicate creation anchor mapping",
            ));
        }
        self.anchor_column = Some(name);
        Ok(self)
    }

    /// Host must allocate fresh IDs, check exact anchor-to-new-row mapping
    /// and domain invariants. No external effects in verifier or triggers.
    /// Stage insertion only after anchor authorization; commit only after
    /// checking actual stored state and all input field predicates.
    pub async fn create<F>(
        &self,
        context: &AuthorizationContext,
        anchor: ResourceId<A>,
        id: ResourceId<R>,
        patch: MutationPatch<R>,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        if patch.values.len() != self.fields.len()
            || !patch
                .values
                .keys()
                .all(|name| self.fields.contains_key(name))
        {
            return Err(abort_with(
                422,
                "Creation input must match configured fields",
            ));
        }
        let authority = self.created.authority();
        let boundary = context.boundary();
        let connection = authority.connection(boundary)?;
        self.anchor.bind(context)?;
        self.created.bind(context)?;
        let identity = authority
            .registry()
            .resolve(
                boundary,
                R::AUTHORITY_KEY,
                SecurityId::from_identifier(id.value())
                    .map_err(|_| abort_with(422, "Invalid resource identity"))?,
            )
            .map_err(|_| abort_with(422, "Invalid resource identity"))?;
        let anchor_identity = authority
            .registry()
            .resolve(
                boundary,
                A::AUTHORITY_KEY,
                SecurityId::from_identifier(anchor.value())
                    .map_err(|_| abort_with(422, "Invalid anchor identity"))?,
            )
            .map_err(|_| abort_with(422, "Invalid anchor"))?;
        let mut values = patch.values;
        values.insert(R::ID_FIELD, native_value(id.value().as_value()));
        if let Some(column) = self.anchor_column {
            values.insert(column, native_value(anchor.value().as_value()));
        }
        if let Some(tenant) = R::TENANT_FIELD {
            let tenant_id = boundary
                .tenant()
                .ok_or_else(|| abort_with(403, "Missing tenant"))?;
            values.insert(tenant, native_value(tenant_id.as_value()));
        }
        let version = self.created.version();
        authority
            .revisions()
            .mutate_recorded(
                boundary,
                AuditMeta::guarded(
                    "resource_created",
                    context.actor(),
                    Some((R::AUTHORITY_KEY, id.value().revision_key())),
                ),
                async |tx| {
                    let revision = current_revision(tx, boundary, version).await?;
                    require_identity(tx, boundary, identity, Eligibility::Object).await?;
                    crate::lifecycle::require_live_context(tx, context).await?;
                    let parent =
                        resource_scope(&self.anchor, context, &connection, anchor, revision)?;
                    exact(tx, parent.clone().lock_for_update()).await?;
                    exact(tx, parent.clone()).await?;
                    if !verify(tx, context).await? {
                        return Err(abort_with(403, "Actor not currently authorized"));
                    }
                    exact(tx, parent.clone()).await?;
                    let columns = values
                        .keys()
                        .map(|name| quoted(name))
                        .collect::<Vec<_>>()
                        .join(",");
                    let placeholders = (1..=values.len())
                        .map(|i| format!("${i}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let returning = match R::TENANT_FIELD {
                        Some(tenant) => format!("{},{}", quoted(R::ID_FIELD), quoted(tenant)),
                        None => quoted(R::ID_FIELD),
                    };
                    let sql = format!(
                        "INSERT INTO {} ({columns}) VALUES ({placeholders}) RETURNING {returning}",
                        quoted(R::TABLE)
                    );
                    let mut insert = tx.query(AssertSqlSafe(sql));
                    for value in values.into_values() {
                        insert = insert.bind(value);
                    }
                    let inserted = insert.select().await?;
                    if inserted.len() != 1 {
                        return Err(abort_with(403, "Creation did not insert one row"));
                    }
                    let actual = &inserted[0];
                    if !matches_native(actual, R::ID_FIELD, id.value().as_value())? {
                        return Err(abort_with(403, "Creation changed resource identity"));
                    }
                    if let Some(tenant) = R::TENANT_FIELD
                        && !matches_native(
                            actual,
                            tenant,
                            boundary
                                .tenant()
                                .ok_or_else(|| abort_with(403, "Missing tenant"))?
                                .as_value(),
                        )?
                    {
                        return Err(abort_with(403, "Creation changed tenant identity"));
                    }
                    let mut row =
                        resource_scope(&self.created, context, &connection, id, revision)?;
                    for rule in self.fields.values() {
                        row = row.filter(rule.condition(&self.created, context, &connection)?);
                    }
                    if let Some(column) = self.anchor_column {
                        row = row.filter(col(column).eq(value_expr(anchor.value().as_value())));
                    }
                    exact(tx, row).await?;
                    exact(tx, parent).await?;
                    crate::audit::record_target(tx, boundary, anchor_identity).await?;
                    Ok(())
                },
            )
            .await
    }
}
fn matches_native(row: &db::AnyRow, column: &str, value: Value) -> laravel::Result<bool> {
    match value {
        Value::Integer(v) => Ok(row.try_get::<i64>(column)? == v),
        Value::Uuid(v) => Ok(row.try_get::<authority_core::Uuid>(column)? == v),
        _ => Err(abort_with(422, "Invalid native key")),
    }
}

/// Terminal delete, including lifecycle and all authorization facts.
pub struct DeletePolicy<R: Resource> {
    row: VersionedPolicy<R>,
}
impl<R: Resource> DeletePolicy<R> {
    pub fn new(row: VersionedPolicy<R>) -> laravel::Result<Self> {
        Ok(Self { row })
    }

    pub async fn delete<F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        self.delete_many(context, &[id], verify).await
    }

    /// Bounded atomic batch, exact row/tenant checks, irreversible retirement.
    /// No partial success or implicit bypass for unauthorized members.
    pub async fn delete_many<F>(
        &self,
        context: &AuthorizationContext,
        ids: &[ResourceId<R>],
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        if ids.is_empty() || ids.len() > MAX_DELETE_BATCH {
            return Err(abort_with(422, "Invalid deletion batch size"));
        }
        let mut unique = BTreeMap::new();
        for id in ids {
            if unique.insert(id.value().revision_key(), *id).is_some() {
                return Err(abort_with(422, "Duplicate deletion resource"));
            }
        }
        let authority = self.row.authority();
        let boundary = context.boundary();
        self.row.bind(context)?;
        let conn = authority.connection(boundary)?;
        let version = self.row.version();
        let action = if ids.len() == 1 {
            "resource_deleted"
        } else {
            "resources_deleted"
        };
        let resource = if ids.len() == 1 {
            Some((R::AUTHORITY_KEY, ids[0].value().revision_key()))
        } else {
            None
        };
        authority
            .revisions()
            .mutate_recorded(
                boundary,
                AuditMeta::guarded(action, context.actor(), resource),
                async |tx| {
                    let revision = current_revision(tx, boundary, version).await?;
                    crate::lifecycle::require_live_context(tx, context).await?;
                    if !verify(tx, context).await? {
                        return Err(abort_with(403, "Actor not currently authorized"));
                    }
                    let mut targets = Vec::new();
                    for id in unique.into_values() {
                        let identity = authority
                            .registry()
                            .resolve(
                                boundary,
                                R::AUTHORITY_KEY,
                                SecurityId::from_identifier(id.value())
                                    .map_err(|_| abort_with(422, "Invalid resource identity"))?,
                            )
                            .map_err(|_| abort_with(422, "Invalid resource identity"))?;
                        if identity == context.actor() || identity == context.principal() {
                            return Err(abort_with(403, "Cannot delete current actor"));
                        }
                        require_identity(tx, boundary, identity, Eligibility::Object).await?;
                        let query = resource_scope(&self.row, context, &conn, id, revision)?;
                        exact(tx, query.clone().lock_for_update()).await?;
                        targets.push((identity, query));
                    }
                    for (_, query) in &targets {
                        exact(tx, query.clone()).await?;
                    }
                    for (identity, query) in targets {
                        let (key, scope) = match R::TENANT_FIELD {
                            Some(tenant) => (
                                format!("({},{})", quoted(R::ID_FIELD), quoted(tenant)),
                                query.select([R::ID_FIELD, tenant]).to_sql()?,
                            ),
                            None => (quoted(R::ID_FIELD), query.to_sql()?),
                        };
                        let sql = format!(
                            "DELETE FROM {} WHERE {key} IN ({})",
                            quoted(R::TABLE),
                            scope.text()
                        );
                        let mut delete = tx.query(AssertSqlSafe(sql));
                        for value in scope.bindings() {
                            delete = delete.bind(value.clone());
                        }
                        if delete.delete().await? != 1 {
                            return Err(abort_with(404, "Resource not found or not authorized"));
                        }
                        // Cleanup immediately, so subsequent deletes cannot rely
                        // on permissions/relationships that this deletion revoked.
                        remove_entity_facts(tx, identity).await?;
                        if ids.len() > 1 {
                            crate::audit::record_batch_resource(
                                tx,
                                boundary,
                                identity.entity_type(),
                                &identity.id().key(),
                            )
                            .await?;
                        }
                    }
                    crate::lifecycle::require_live_context(tx, context).await?;
                    Ok(())
                },
            )
            .await
    }
}
