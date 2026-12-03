//! Authoritative revision fencing and bounded immutable-plan caching.
use crate::{AuthorizedQuery, query_on};
use authority_core::{
    Identifier, PermissionCatalog, Plan, Resource, ResourceContext, Rule, TenantId,
    ValidatedPolicy, Value,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col, values},
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

const TABLE: &str = "authority_tenant_revisions";

#[derive(db::FromRow)]
struct State {
    policy_version: i64,
    revision: i64,
}

/// Trusted host administration API. Authorize the administrative action before
/// calling. All affected authorization state must be in the same transaction.
pub struct RevisionStore;
impl RevisionStore {
    /// Explicit provisioning; never replaces an existing revision.
    pub async fn initialize_tenant<I: Identifier>(
        tenant: TenantId<I>,
        policy_version: i64,
    ) -> laravel::Result<()> {
        if policy_version <= 0 {
            return Err(abort_with(500, "Invalid policy version"));
        }
        db::default_connection()?
            .table(TABLE)
            .insert(values! {
                tenant_key: tenant.0.revision_key(), policy_version: policy_version, revision: 0_i64
            })
            .await?;
        Ok(())
    }

    /// Increment the authoritative tenant revision and execute the trusted
    /// mutation in one native transaction. Failure rolls back both operations.
    /// No external side effects or cross-connection writes inside the callback.
    pub async fn mutate<I: Identifier, T, F>(tenant: TenantId<I>, change: F) -> laravel::Result<T>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<T>,
    {
        let connection = db::default_connection()?;
        let tenant_key = tenant.0.revision_key();
        connection
            .transaction(async move |tx| {
                // Use the transaction handle for the fence and business changes;
                // do not resolve an ambient default connection inside the callback.
                let revision = db::query!(
                    tx,
                    "UPDATE authority_tenant_revisions SET revision = revision + 1
                 WHERE tenant_key = {tenant_key} RETURNING revision"
                )
                .scalar::<i64>()
                .await?;
                if revision.is_none() {
                    return Err(abort_with(503, "Authorization state unavailable"));
                }
                change(tx).await
            })
            .await
    }

    /// Publish a strictly newer static policy version. Rollbacks must publish
    /// under a new version, not reuse an old version.
    pub async fn publish<I: Identifier>(tenant: TenantId<I>, version: i64) -> laravel::Result<()> {
        if version <= 0 {
            return Err(abort_with(500, "Invalid policy version"));
        }
        let tenant_key = tenant.0.revision_key();
        Self::mutate(tenant, async |tx| {
            let published = db::query!(
                tx,
                "UPDATE authority_tenant_revisions SET policy_version = {version}
                 WHERE tenant_key = {tenant_key} AND policy_version < {version}
                 RETURNING policy_version"
            )
            .scalar::<i64>()
            .await?;
            if published != Some(version) {
                return Err(abort_with(409, "Policy version conflict"));
            }
            Ok(())
        })
        .await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    tenant: Value,
    principal: Value,
    revision: i64,
}
type Cache<R> = VecDeque<(Key, Arc<Plan<R>>)>;

/// One immutable set of trusted static rules for a single resource and ability.
/// Create per application and policy version; do not share across applications.
/// The version identifies the complete static policy/schema release, never
/// reuse it with changed rules. Cache only compiled predicates, never decisions.
///
/// Every returned query includes a database revision fence, even on a cache hit.
/// Under READ COMMITTED, a later statement cannot use an old revision after a
/// committed mutation. This is not a transaction-bound mutation proof.
pub struct VersionedPolicy<R: Resource> {
    version: i64,
    ability: R::Ability,
    policy: ValidatedPolicy<R>,
    permissions: Option<PermissionCatalog<R>>,
    capacity: usize,
    cache: Mutex<Cache<R>>,
}
impl<R: Resource> VersionedPolicy<R> {
    pub fn new(
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        Self::build(version, ability, rules, None, capacity)
    }

    /// Construct a versioned policy whose Allow path also includes registered
    /// direct permissions and tenant-scoped role assignments. Direct Deny
    /// permissions join the explicit-deny path and always take precedence.
    pub fn with_permissions(
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        catalog: PermissionCatalog<R>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        Self::build(version, ability, rules, Some(catalog), capacity)
    }

    fn build(
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        permissions: Option<PermissionCatalog<R>>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        if version <= 0 || !(1..=4096).contains(&capacity) {
            return Err(abort_with(500, "Invalid authority cache configuration"));
        }
        let policy = ValidatedPolicy::new(rules)
            .map_err(|_| abort_with(500, "Invalid authorization policy"))?;
        Ok(Self {
            version,
            ability,
            policy,
            permissions,
            capacity,
            cache: Mutex::new(VecDeque::new()),
        })
    }

    pub async fn query(&self, context: &ResourceContext<R>) -> laravel::Result<AuthorizedQuery<R>> {
        let connection = db::default_connection()?;
        let state = connection
            .table(TABLE)
            .filter(col("tenant_key").eq(context.tenant().0.revision_key()))
            .use_write_connection()
            .select(["policy_version", "revision"])
            .first::<State>()
            .await?
            .filter(|s| s.policy_version == self.version && s.revision >= 0)
            .ok_or_else(|| abort_with(503, "Authorization state unavailable"))?;
        let key = Key {
            tenant: context.tenant().0.as_value(),
            principal: context.principal().0.as_value(),
            revision: state.revision,
        };
        let cached = self.cache.lock().ok().and_then(|cache| {
            cache
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, p)| Arc::clone(p))
        });
        let plan = match cached {
            Some(plan) => plan,
            None => {
                let bound = match &self.permissions {
                    Some(catalog) => {
                        self.policy
                            .bind_with_permissions(context, self.ability, catalog)
                    }
                    None => self.policy.bind(context, self.ability),
                };
                let plan = Arc::new(bound);
                // A poisoned or unavailable local cache is a performance loss,
                // never a reason to use an unchecked or stale plan.
                if let Ok(mut cache) = self.cache.lock()
                    && !cache.iter().any(|(k, _)| *k == key)
                {
                    if cache.len() >= self.capacity {
                        cache.pop_front();
                    }
                    cache.push_back((key, Arc::clone(&plan)));
                }
                plan
            }
        };
        let fence = db::exists(connection.table(TABLE).filter(
            col("tenant_key").eq(context.tenant().0.revision_key())
                & col("policy_version").eq(self.version)
                & col("revision").eq(key.revision),
        ));
        let mut query = query_on(&connection, &plan);
        query.builder = query.builder.filter(fence);
        Ok(query)
    }
}
