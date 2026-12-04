//! Authoritative revision fencing and bounded immutable-plan caching.
use crate::{
    Authority, AuthorizedQuery, MetricEvent, MetricOperation,
    audit::{AuditMeta, begin_event},
    metrics::{measure, measure_sync, record},
    query_on,
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, EntityIdentity, IdKind, PermissionCatalog, Plan,
    Resource, Rule, ValidatedPolicy,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col},
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

const TABLE: &str = "authority_boundaries";

#[derive(db::FromRow)]
struct State {
    policy_version: i64,
    revision: i64,
}

/// Current writer metadata for one explicitly configured boundary.
/// This is not authorization evidence or a cached decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryStatus {
    pub policy_version: i64,
    pub revision: i64,
}

/// Trusted host administration API. Authorize the administrative action before
/// calling. All affected authorization state must be in the same transaction.
pub struct RevisionStore {
    authority: Authority,
}
impl RevisionStore {
    pub fn new(authority: Authority) -> Self {
        Self { authority }
    }
    /// Read current version/revision outside ambient snapshots. Missing
    /// boundary and unavailable writer are errors, never default values.
    pub async fn status(&self, boundary: AuthorizationBoundary) -> laravel::Result<BoundaryStatus> {
        let key = boundary.key();
        let conn = self.authority.connection(boundary)?.outside_transaction();
        let state = db::query!(
            conn,
            "SELECT policy_version,revision FROM authority_boundaries WHERE boundary_key={key}"
        )
        .use_write_connection()
        .select_one_as::<State>()
        .await?
        .ok_or_else(|| abort_with(404, "Authorization boundary not provisioned"))?;
        Ok(BoundaryStatus {
            policy_version: state.policy_version,
            revision: state.revision,
        })
    }

    /// Explicit provisioning; never replaces an existing revision.
    pub async fn initialize(
        &self,
        boundary: AuthorizationBoundary,
        policy_version: i64,
    ) -> laravel::Result<()> {
        let registry = self.authority.registry();
        if policy_version <= 0 || !registry.config().accepts(boundary) {
            return Err(abort_with(422, "Invalid boundary configuration"));
        }
        let boundary_key = boundary.key();
        self.authority.connection(boundary)?.transaction(async |tx| {
            db::query!(tx, "INSERT INTO authority_boundaries (boundary_key, policy_version)
                VALUES ({boundary_key}, {policy_version})").insert().await?;
            begin_event(tx,boundary,0,policy_version,AuditMeta{action:"boundary_initialized",actor:self.authority.audit_actor,resource:None},self.authority.audit_correlation).await?;
            for entry in registry.entries() {
                let entity_type = entry.alias;
                let id_kind = match entry.id_kind { IdKind::BigInt => 1_i16, IdKind::Uuid => 2_i16 };
                let e = entry.eligibility;
                let principal=e.principal; let actor=e.actor; let resource=e.resource;
                let relationship_node=e.relationship_node; let delegator=e.delegator;
                let delegation_recipient=e.delegation_recipient;
                db::query!(tx, "INSERT INTO authority_entity_types
                    (boundary_key,entity_type,id_kind,principal,actor,resource,relationship_node,delegator,delegation_recipient)
                    VALUES ({boundary_key},{entity_type},{id_kind},{principal},{actor},{resource},{relationship_node},{delegator},{delegation_recipient})").insert().await?;
            }
            Ok(())
        }).await
    }

    /// Increment the authoritative tenant revision and execute the trusted
    /// mutation in one native transaction. Failure rolls back both operations.
    /// No external side effects or cross-connection writes inside the callback.
    pub async fn mutate<T, F>(
        &self,
        boundary: AuthorizationBoundary,
        change: F,
    ) -> laravel::Result<T>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<T>,
    {
        self.mutate_recorded(boundary, AuditMeta::maintenance("maintenance"), change)
            .await
    }

    pub(crate) async fn mutate_recorded<T, F>(
        &self,
        boundary: AuthorizationBoundary,
        mut meta: AuditMeta,
        change: F,
    ) -> laravel::Result<T>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<T>,
    {
        measure(
            self.authority.metrics(),
            MetricOperation::RevisionMutation,
            Box::pin(async {
                meta.actor = meta.actor.or(self.authority.audit_actor);
                let connection = self.authority.connection(boundary)?;
                let key = boundary.key();
                Box::pin(connection.transaction(async move |tx| {
                    if tx.level() != 1 {
                        return Err(abort_with(
                            409,
                            "Audit mutation requires a root transaction",
                        ));
                    }
                    let state = db::query!(
                        tx,
                        "UPDATE authority_boundaries SET revision=revision+1
                WHERE boundary_key={key} RETURNING policy_version,revision"
                    )
                    .update_returning_as::<State>()
                    .await?
                    .ok_or_else(|| abort_with(503, "Authorization state unavailable"))?;
                    begin_event(
                        tx,
                        boundary,
                        state.revision,
                        state.policy_version,
                        meta,
                        self.authority.audit_correlation,
                    )
                    .await?;
                    let result = Box::pin(change(tx)).await?;
                    let revision = state.revision;
                    let updated = db::query!(
                        tx,
                        "UPDATE authority_audit_events e SET policy_version=b.policy_version
                FROM authority_boundaries b WHERE e.boundary_key={key} AND e.revision={revision}
                AND b.boundary_key=e.boundary_key AND b.revision=e.revision"
                    )
                    .update()
                    .await?;
                    if updated != 1 {
                        return Err(abort_with(503, "Audit revision mismatch"));
                    }
                    Ok(result)
                }))
                .await
            }),
        )
        .await
    }

    /// Remove all authorization facts referencing an entity and perform the
    /// host's domain deletion in the same writer transaction. The host must
    /// authorize deletion and prevent concurrent re-creation/issuance against
    /// the deleted ID. Revoked grants remain inert historical records.
    pub async fn remove_entity<T, F>(
        &self,
        identity: EntityIdentity,
        delete_domain_entity: F,
    ) -> laravel::Result<T>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<T>,
    {
        let boundary = identity.boundary();
        let entity_type = identity.entity_type();
        let entity_key = identity.id().key();
        self.mutate_recorded(
            boundary,
            AuditMeta {
                action: "entity_removed",
                actor: None,
                resource: Some((entity_type, entity_key)),
            },
            async |tx| {
                remove_entity_facts(tx, identity).await?;
                delete_domain_entity(tx).await
            },
        )
        .await
    }

    /// Publish a strictly newer static policy version. Rollbacks must publish
    /// under a new version, not reuse an old version.
    pub async fn publish(
        &self,
        boundary: AuthorizationBoundary,
        version: i64,
    ) -> laravel::Result<()> {
        if version <= 0 {
            return Err(abort_with(500, "Invalid policy version"));
        }
        self.mutate_recorded(
            boundary,
            AuditMeta::maintenance("policy_published"),
            async |tx| advance_policy_version(tx, boundary, None, version).await,
        )
        .await
    }
}

/// Shared retirement and fact cleanup in the caller's revision/audit transaction.
pub(crate) async fn remove_entity_facts(
    tx: &mut AnyTransaction<'_>,
    identity: EntityIdentity,
) -> laravel::Result<()> {
    let boundary = identity.boundary();
    let boundary_key = boundary.key();
    let entity_type = identity.entity_type();
    let entity_key = identity.id().key();
    let (id_bigint, id_uuid) = crate::relationships::id_parts(identity.id().as_value())?;
    require_identity(tx, boundary, identity, Eligibility::Any).await?;
    crate::lifecycle::retire(tx, identity).await?;
    db::query!(
        tx,
        "DELETE FROM authority_role_administrators WHERE boundary_key={boundary_key}
                AND principal_type={entity_type} AND principal_key={entity_key}"
    )
    .statement()
    .await?;
    db::query!(
        tx,
        "DELETE FROM authority_principal_roles WHERE boundary_key={boundary_key}
                AND principal_type={entity_type} AND principal_key={entity_key}"
    )
    .statement()
    .await?;
    db::query!(
        tx,
        "DELETE FROM authority_principal_permissions WHERE boundary_key={boundary_key}
                AND principal_type={entity_type} AND principal_key={entity_key}"
    )
    .statement()
    .await?;
    db::query!(
        tx,
        "DELETE FROM authority_relationship_tuples WHERE boundary_key={boundary_key}
                AND ((subject_type={entity_type} AND subject_key={entity_key})
                    OR (object_type={entity_type} AND object_key={entity_key}))"
    )
    .statement()
    .await?;
    crate::relationships::rebuild_relationship_closure(tx, &boundary_key).await?;
    db::query!(tx,"WITH RECURSIVE affected(id) AS (
                SELECT g.id FROM authority_resource_grants g
                WHERE g.boundary_key={boundary_key}
                AND ((g.subject_type={entity_type} AND g.subject_key={entity_key}) OR
                    (g.object_id_bigint IS NOT DISTINCT FROM {id_bigint}
                     AND g.object_id_uuid IS NOT DISTINCT FROM {id_uuid}
                     AND EXISTS (SELECT 1 FROM authority_permissions p WHERE p.boundary_key=g.boundary_key
                        AND p.id=g.permission_id AND p.resource_key={entity_type})))
                UNION
                SELECT g.id FROM authority_resource_grants g JOIN affected a ON g.parent_grant_id=a.id
                WHERE g.boundary_key={boundary_key}
            ) UPDATE authority_resource_grants g SET revoked_at=statement_timestamp()
              WHERE g.boundary_key={boundary_key} AND g.revoked_at IS NULL
                AND g.id IN (SELECT id FROM affected)").statement().await?;
    Ok(())
}

/// Shared version publication and delegated-grant invalidation.
pub(crate) async fn advance_policy_version(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    expected: Option<i64>,
    version: i64,
) -> laravel::Result<()> {
    let boundary_key = boundary.key();
    let published = db::query!(
        tx,
        "UPDATE authority_boundaries SET policy_version={version}
        WHERE boundary_key={boundary_key} AND policy_version<{version}
        AND ({expected}::bigint IS NULL OR policy_version={expected}) RETURNING policy_version"
    )
    .scalar::<i64>()
    .await?;
    if published != Some(version) {
        return Err(abort_with(409, "Policy version conflict"));
    }
    db::query!(
        tx,
        "UPDATE authority_resource_grants SET revoked_at=statement_timestamp()
        WHERE boundary_key={boundary_key} AND parent_grant_id IS NOT NULL AND revoked_at IS NULL"
    )
    .statement()
    .await?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    context: AuthorizationContext,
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
    authority: Authority,
    version: i64,
    ability: R::Ability,
    policy: ValidatedPolicy<R>,
    permissions: Option<PermissionCatalog<R>>,
    capacity: usize,
    cache: Mutex<Cache<R>>,
}
impl<R: Resource> VersionedPolicy<R> {
    pub fn new(
        authority: Authority,
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        Self::build(authority, version, ability, rules, None, capacity)
    }

    /// Construct a versioned policy whose Allow path also includes registered
    /// direct permissions and tenant-scoped role assignments. Direct Deny
    /// permissions join the explicit-deny path and always take precedence.
    pub fn with_permissions(
        authority: Authority,
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        catalog: PermissionCatalog<R>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        if catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }
        Self::build(authority, version, ability, rules, Some(catalog), capacity)
    }

    #[cfg(feature = "dynamic-policy")]
    pub(crate) fn with_dynamic_permissions(
        authority: Authority,
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        catalog: PermissionCatalog<R>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        if catalog.dynamic_version() != Some(version) {
            return Err(abort_with(422, "Invalid dynamic catalog release"));
        }
        Self::build(authority, version, ability, rules, Some(catalog), capacity)
    }

    fn build(
        authority: Authority,
        version: i64,
        ability: R::Ability,
        rules: Vec<Rule<R>>,
        permissions: Option<PermissionCatalog<R>>,
        capacity: usize,
    ) -> laravel::Result<Self> {
        if version <= 0 || !(1..=4096).contains(&capacity) {
            return Err(abort_with(500, "Invalid authority cache configuration"));
        }
        authority.validate_resource::<R>()?;
        let policy = ValidatedPolicy::new(rules)
            .map_err(|_| abort_with(500, "Invalid authorization policy"))?;
        policy
            .validate_relationship_targets(authority.registry())
            .map_err(|_| abort_with(422, "Invalid organizational target mapping"))?;

        if let Some(catalog) = &permissions {
            policy
                .validate_delegation(ability, catalog)
                .map_err(|_| abort_with(422, "Unsupported delegation policy restrictions"))?;
        }
        Ok(Self {
            authority,
            version,
            ability,
            policy,
            permissions,
            capacity,
            cache: Mutex::new(VecDeque::new()),
        })
    }

    pub(crate) fn authority(&self) -> &Authority {
        &self.authority
    }
    pub(crate) fn permission_catalog(&self) -> Option<&PermissionCatalog<R>> {
        self.permissions.as_ref()
    }
    pub(crate) fn ability(&self) -> R::Ability {
        self.ability
    }
    pub(crate) fn version(&self) -> i64 {
        self.version
    }
    pub(crate) fn bind(&self, context: &AuthorizationContext) -> laravel::Result<Plan<R>> {
        self.authority.validate_context(context)?;
        match &self.permissions {
            Some(catalog) => self
                .policy
                .bind_with_permissions(context, self.ability, catalog),
            None => self.policy.bind_authorization(context, self.ability),
        }
        .map_err(|_| abort_with(403, "Invalid authorization boundary or policy"))
    }

    /// Candidate is bound using exactly the existing ability/catalog and
    /// trusted schema; no publication or executable policy is returned.
    pub(crate) fn bind_candidate(
        &self,
        context: &AuthorizationContext,
        rules: Vec<Rule<R>>,
    ) -> laravel::Result<Plan<R>> {
        self.authority.validate_context(context)?;
        let policy =
            ValidatedPolicy::new(rules).map_err(|_| abort_with(422, "Invalid candidate policy"))?;
        policy
            .validate_relationship_targets(self.authority.registry())
            .map_err(|_| abort_with(422, "Invalid candidate target mapping"))?;
        match &self.permissions {
            Some(catalog) => policy.bind_with_permissions(context, self.ability, catalog),
            None => policy.bind_authorization(context, self.ability),
        }
        .map_err(|_| abort_with(422, "Invalid candidate policy binding"))
    }

    pub(crate) fn fence(
        &self,
        connection: &db::AnyConnection,
        context: &AuthorizationContext,
        revision: i64,
    ) -> db::Condition {
        let fence = db::exists(connection.table(TABLE).filter(
            col("boundary_key").eq(context.boundary().key())
                & col("policy_version").eq(self.version)
                & col("revision").eq(revision),
        ));
        fence
            & crate::lifecycle::context_fence(connection, context)
            & crate::lifecycle::resource_fence::<R>(connection, context.boundary())
    }

    pub async fn query(
        &self,
        context: &AuthorizationContext,
    ) -> laravel::Result<AuthorizedQuery<R>> {
        measure(
            self.authority.metrics(),
            MetricOperation::QueryBuild,
            Box::pin(async {
                self.authority.validate_context(context)?;
                // Ordinary authorization reads must never inherit an ambient
                // repeatable-read snapshot from the host. Protected writes use
                // their own explicit transaction executor instead.
                let connection = self
                    .authority
                    .connection(context.boundary())?
                    .outside_transaction();
                let state = measure(
                    self.authority.metrics(),
                    MetricOperation::RevisionRead,
                    connection
                        .table(TABLE)
                        .filter(col("boundary_key").eq(context.boundary().key()))
                        .use_write_connection()
                        .select(["policy_version", "revision"])
                        .first::<State>(),
                )
                .await?
                .filter(|s| s.policy_version == self.version && s.revision >= 0)
                .ok_or_else(|| abort_with(503, "Authorization state unavailable"))?;
                let key = Key {
                    context: *context,
                    revision: state.revision,
                };
                let plan = if let Ok(mut cache) = self.cache.lock() {
                    if let Some((_, plan)) = cache.iter().find(|(k, _)| *k == key) {
                        record(self.authority.metrics(), MetricEvent::PlanHit, 1);
                        Arc::clone(plan)
                    } else {
                        record(self.authority.metrics(), MetricEvent::PlanMiss, 1);
                        // Local single-flight for bounded pure CPU binding. No
                        // await, I/O or database operation while holding the lock.
                        let plan = Arc::new(measure_sync(
                            self.authority.metrics(),
                            MetricOperation::PlanBind,
                            || self.bind(context),
                        )?);
                        if cache.len() >= self.capacity {
                            cache.pop_front();
                            record(self.authority.metrics(), MetricEvent::PlanEvicted, 1);
                        }
                        cache.push_back((key, Arc::clone(&plan)));
                        plan
                    }
                } else {
                    // Poisoned local cache is never a reason to bypass policy.
                    record(self.authority.metrics(), MetricEvent::PlanCacheBypass, 1);
                    Arc::new(measure_sync(
                        self.authority.metrics(),
                        MetricOperation::PlanBind,
                        || self.bind(context),
                    )?)
                };
                let mut query = query_on(&connection, &plan, self.authority.metrics().cloned());
                query.builder =
                    query
                        .builder
                        .filter(self.fence(&connection, context, key.revision));
                Ok(query)
            }),
        )
        .await
    }
}

/// Shared administrative and delegation transaction contract.
pub(crate) async fn current_revision(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    version: i64,
) -> laravel::Result<i64> {
    let isolation = tx
        .query("SHOW transaction_isolation")
        .scalar::<String>()
        .await?;
    if tx.level() != 1 || isolation.as_deref() != Some("read committed") {
        return Err(abort_with(
            409,
            "Authorization requires a root READ COMMITTED transaction",
        ));
    }
    let key = boundary.key();
    db::query!(
        tx,
        "SELECT revision FROM authority_boundaries
        WHERE boundary_key={key} AND policy_version={version}"
    )
    .scalar::<i64>()
    .await?
    .ok_or_else(|| abort_with(503, "Authorization policy version unavailable"))
}

#[derive(Clone, Copy)]
pub(crate) enum Eligibility {
    Any,
    Principal,
    Actor,
    Delegator,
    DelegationRecipient,
    RelationshipNode,
    Object,
}

pub(crate) async fn require_identity(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    identity: EntityIdentity,
    position: Eligibility,
) -> laravel::Result<()> {
    if identity.boundary() != boundary {
        return Err(abort_with(403, "Entity belongs to a different boundary"));
    }
    let boundary_key = boundary.key();
    let entity_type = identity.entity_type();
    let kind = match identity.id().kind() {
        IdKind::BigInt => 1_i16,
        IdKind::Uuid => 2_i16,
    };
    let principal = matches!(
        position,
        Eligibility::Principal
            | Eligibility::Actor
            | Eligibility::Delegator
            | Eligibility::DelegationRecipient
    );
    let actor = matches!(position, Eligibility::Actor | Eligibility::Delegator);
    let delegator = matches!(position, Eligibility::Delegator);
    let recipient = matches!(position, Eligibility::DelegationRecipient);
    let node = matches!(position, Eligibility::RelationshipNode);
    let object = matches!(position, Eligibility::Object);
    let entity_key = identity.id().key();
    let allowed = db::query!(
        tx,
        "SELECT EXISTS (SELECT 1 FROM authority_entity_types
        WHERE boundary_key={boundary_key} AND entity_type={entity_type} AND id_kind={kind}
        AND (NOT {principal} OR principal)
        AND (NOT {actor} OR actor)
        AND (NOT {delegator} OR delegator)
        AND (NOT {recipient} OR delegation_recipient)
        AND (NOT {node} OR relationship_node)
        AND (NOT {object} OR resource OR relationship_node)
        AND NOT EXISTS (SELECT 1 FROM authority_identity_lifecycle l
            WHERE l.boundary_key={boundary_key} AND l.entity_type={entity_type}
              AND l.entity_key={entity_key} AND l.state=3))"
    )
    .scalar::<bool>()
    .await?;
    if allowed != Some(true) {
        return Err(abort_with(403, "Unregistered or ineligible entity"));
    }
    Ok(())
}
