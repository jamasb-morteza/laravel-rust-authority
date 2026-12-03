//! Read-only runtime object policies using the same VersionedPolicy and SQL IR.
use crate::{Authority, AuthorizedQuery, VersionedPolicy};
use authority_core::{AuthorizationContext, DynamicRule, DynamicSchema, Resource};

/// A separately scoped logical object and ability, deliberately not a
/// general backing-table policy or a permission catalog.
pub struct DynamicPolicy<R: Resource> {
    inner: VersionedPolicy<R>,
}
impl<R: Resource> DynamicPolicy<R> {
    pub(crate) fn new(
        authority: Authority,
        schema: &DynamicSchema<R>,
        ability: &str,
        rules: &[DynamicRule],
        capacity: usize,
    ) -> laravel::Result<Self> {
        let (ability, rules) = schema
            .compile(authority.registry(), ability, rules)
            .map_err(|_| laravel::abort_with(422, "Invalid dynamic schema or policy"))?;
        Ok(Self {
            inner: VersionedPolicy::new(authority, schema.version(), ability, rules, capacity)?,
        })
    }

    /// The same row/count/point/keyset interface and revision fence as static
    /// policies. Logical object restriction cannot be removed.
    pub async fn query(
        &self,
        context: &AuthorizationContext,
    ) -> laravel::Result<AuthorizedQuery<R>> {
        self.inner.query(context).await
    }
}
