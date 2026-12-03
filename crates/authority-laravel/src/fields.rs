//! Single-field projection with mandatory independent field authorization.
use crate::{AuthorizedQuery, VersionedPolicy, value_expr};
use authority_core::{
    Attribute, AuthorizationContext, Identifier, Resource, ResourceId, Rule, TypedField, Uuid,
    ValidatedPolicy,
};
use laravel::{
    abort_with,
    db::{self, col},
};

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
    policy: ValidatedPolicy<R>,
}
impl<R: Resource, T: ReadableAttribute> FieldReadPolicy<R, T> {
    pub fn new(
        row: VersionedPolicy<R>,
        field: TypedField<R, T>,
        rules: Vec<Rule<R>>,
    ) -> laravel::Result<Self> {
        if field.name() == R::ID_FIELD
            || !R::FIELDS
                .iter()
                .any(|f| f.name == field.name() && f.kind == T::KIND)
        {
            return Err(abort_with(422, "Invalid projection field"));
        }
        let policy =
            ValidatedPolicy::new(rules).map_err(|_| abort_with(422, "Invalid field policy"))?;
        policy
            .validate_relationship_targets(row.authority().registry())
            .map_err(|_| abort_with(422, "Invalid field organizational mapping"))?;

        Ok(Self { row, field, policy })
    }
    async fn scope(&self, ctx: &AuthorizationContext) -> laravel::Result<AuthorizedQuery<R>> {
        let field = self
            .policy
            .bind_authorization(ctx, self.row.ability())
            .map_err(|_| abort_with(403, "Invalid field context"))?;
        let mut query = self.row.query(ctx).await?;
        query.builder = query
            .builder
            .filter(crate::lower(&query.connection, field.predicate()));
        Ok(query)
    }
    /// None means missing or denied. Some(None) means an authorized SQL NULL.
    pub async fn read(
        &self,
        ctx: &AuthorizationContext,
        id: ResourceId<R>,
    ) -> laravel::Result<Option<Option<T::Output>>> {
        self.scope(ctx)
            .await?
            .builder
            .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
            .select([self.field.name()])
            .first::<Option<T::Output>>()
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
        self.scope(ctx)
            .await?
            .builder
            .filter(after.map(|id| col(R::ID_FIELD).gt(value_expr(id.value().as_value()))))
            .select([R::ID_FIELD, self.field.name()])
            .order_by(R::ID_FIELD)
            .limit(limit.min(1000))
            .get::<(R::Id, Option<T::Output>)>()
            .await
    }
}
