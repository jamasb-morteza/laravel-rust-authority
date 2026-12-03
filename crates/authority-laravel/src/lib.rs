//! Native Laravel 0.1.5 query lowering.
#![forbid(unsafe_code)]
use authority_core::{Plan, Predicate, Resource, ResourceId, Value};
use authority_relational::ReadScope;
use laravel::container::Registrar;
use laravel::db::{self, Builder, Condition, col, expr};
use laravel::foundation::ServiceProvider;
use std::marker::PhantomData;

mod revision;
pub use revision::{RevisionStore, VersionedPolicy};

/// Stateless native service entry point.
pub struct Authority;
pub struct AuthorityServiceProvider;
impl ServiceProvider for AuthorityServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(Authority);
        app.migrations().add(db::migrations!("database/migrations"));
    }
}
impl Authority {
    pub fn query<R: Resource>(&self, plan: &Plan<R>) -> laravel::Result<AuthorizedQuery<R>> {
        query(plan)
    }
}
fn lower(p: &Predicate) -> Condition {
    match p {
        Predicate::Constant(v) => expr(1_i64).eq(if *v { 1_i64 } else { 0_i64 }),
        Predicate::Eq(n, Value::Integer(v)) => col(n).eq(*v),
        Predicate::Eq(n, Value::Boolean(v)) => col(n).eq(*v),
        Predicate::All(ps) => db::all(ps.iter().map(lower)),
        Predicate::Any(ps) => db::any(ps.iter().map(lower)),
        Predicate::Not(p) => !lower(p),
        Predicate::Required(n, _) => col(n).is_not_null(),
    }
}
/// Restricted read-only query. No access to underlying builder, raw SQL,
/// union, unrestricted projection or mutation. Only use in a native app context.
/// A plan is bound to a verified context; it is not a durable authorization proof.
pub struct AuthorizedQuery<R: Resource> {
    builder: Builder,
    _resource: PhantomData<R>,
}
impl<R: Resource> AuthorizedQuery<R> {
    /// Authoritative single-resource existence and authorization check.
    pub async fn contains(&self, id: ResourceId<R>) -> laravel::Result<bool> {
        self.builder
            .clone()
            .filter(col(R::ID_FIELD).eq(id.value()))
            .exists()
            .await
    }
    /// Count only authorized rows.
    pub async fn count(&self) -> laravel::Result<u64> {
        self.builder.count().await
    }
    /// Stable, bounded keyset pagination of authorized resource IDs.
    /// No arbitrary projections until field authorization is implemented.
    pub async fn ids_after(
        &self,
        after: Option<ResourceId<R>>,
        limit: u64,
    ) -> laravel::Result<Vec<i64>> {
        let condition = after.map(|id| col(R::ID_FIELD).gt(id.value()));
        self.builder
            .clone()
            .filter(condition)
            .order_by(R::ID_FIELD)
            .limit(limit.min(1000))
            .pluck(R::ID_FIELD)
            .await
    }
}
/// Low-level unversioned static-rule query. Uses the writer connection and
/// binds it at construction. Do not use this API for revocation-sensitive
/// policies: use `VersionedPolicy::query` to enforce authoritative revisions.
/// Both APIs require trusted membership and the documented isolation contract.
pub fn query<R: Resource>(plan: &Plan<R>) -> laravel::Result<AuthorizedQuery<R>> {
    Ok(query_on(&db::default_connection()?, plan))
}
fn query_on<R: Resource>(connection: &db::AnyConnection, plan: &Plan<R>) -> AuthorizedQuery<R> {
    let scope = ReadScope::new(plan);
    AuthorizedQuery {
        builder: connection
            .table(scope.table())
            .filter(lower(scope.predicate()))
            .use_write_connection(),
        _resource: PhantomData,
    }
}
