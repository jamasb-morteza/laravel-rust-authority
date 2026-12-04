//! Restricted transactional updates. No detached authorization proof or raw
//! caller-controlled builder. Only trusted application configuration defines
//! mutation ability, writable fields and the mandatory postcondition.
use crate::{
    FieldRule, VersionedPolicy, identity_condition, lower,
    revision::{Eligibility, current_revision, require_identity},
    value_expr,
};
use authority_core::{
    Attribute, AuthorizationContext, EntityIdentity, Identifier, Kind, Resource, ResourceId, Rule,
    SecurityId, TransitionConstraint, TransitionSnapshot, TransitionValue, TypedExpr, TypedField,
    TypedIdentityField, ValidatedPolicy, Value,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col, sqlx::AssertSqlSafe},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
};

/// Native typed patch, branded to its resource. No NULL, SQL expressions,
/// arbitrary input column names, or changes to primary/tenant identity.
///
/// ```compile_fail
/// use authority_core::*;
/// use authority_laravel::MutationPatch;
/// # fn example<R: Resource>() {
/// let locked = TypedField::<R, bool>::new("locked");
/// let _ = MutationPatch::<R>::new().set(locked, 7_i64);
/// # }
/// ```
/// ```compile_fail
/// use authority_core::*;
/// use authority_laravel::MutationPatch;
/// # fn example<A: Resource, B: Resource>() {
/// let field = TypedField::<A, i64>::new("amount");
/// let _ = MutationPatch::<B>::new().set(field, 7_i64);
/// # }
/// ```
pub struct MutationPatch<R: Resource> {
    pub(crate) values: BTreeMap<&'static str, db::Value<'static>>,
    marker: PhantomData<fn() -> R>,
}

fn valid_column<R: Resource>(name: &str, kind: Kind) -> bool {
    name != R::ID_FIELD
        && Some(name) != R::TENANT_FIELD
        && R::FIELDS
            .iter()
            .any(|field| field.name == name && field.kind == kind)
        && !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b == b'_' || (i > 0 && b.is_ascii_digit()))
}

impl<R: Resource> Default for MutationPatch<R> {
    fn default() -> Self {
        Self::new()
    }
}
impl<R: Resource> MutationPatch<R> {
    pub fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            marker: PhantomData,
        }
    }

    /// The field is a resource-branded declaration; schema validation also
    /// rejects invented or wrongly typed declarations.
    pub fn set<T: Attribute>(self, field: TypedField<R, T>, value: T) -> laravel::Result<Self> {
        let value = match value.to_value() {
            Value::Integer(v) => db::Value::BigInteger(Some(v)),
            Value::Boolean(v) => db::Value::Boolean(Some(v)),
            Value::Uuid(v) => db::Value::Uuid(Some(v)),
            Value::Text(v) => db::Value::Text(Some(v.into())),
        };
        self.insert(field.name(), T::KIND, value)
    }

    /// Owned runtime text is bound as a value, never interpolated into SQL.
    pub fn set_text(
        self,
        field: TypedField<R, &'static str>,
        value: impl Into<String>,
    ) -> laravel::Result<Self> {
        self.insert(
            field.name(),
            Kind::Text,
            db::Value::Text(Some(std::borrow::Cow::Owned(value.into()))),
        )
    }

    pub(crate) fn insert(
        mut self,
        name: &'static str,
        kind: Kind,
        value: db::Value<'static>,
    ) -> laravel::Result<Self> {
        if !valid_column::<R>(name, kind)
            || self.values.len() >= 64
            || self.values.contains_key(name)
        {
            return Err(abort_with(
                422,
                "Invalid, duplicate or immutable mutation field",
            ));
        }
        self.values.insert(name, value);
        Ok(self)
    }
}

/// A separately configured mutation ability with an immutable writable-field allowlist and
/// a mandatory post-state constraint. Pre-state permissions may include RBAC,
/// ReBAC and grants; post-state is validated using the same static policy IR.
/// All security-relevant writes must follow the same boundary lock discipline.
pub struct MutationPolicy<R: Resource> {
    before: VersionedPolicy<R>,
    after: ValidatedPolicy<R>,
    writable: BTreeSet<&'static str>,
    duty: Option<crate::DutyAction>,
    transition: Option<TransitionConstraint<R>>,
    field_rules: Option<BTreeMap<&'static str, FieldRule<R>>>,
}

impl<R: Resource> MutationPolicy<R> {
    pub fn new(
        before: VersionedPolicy<R>,
        writable: &[&'static str],
        after: TypedExpr<R>,
    ) -> laravel::Result<Self> {
        let fields: BTreeSet<_> = writable.iter().copied().collect();
        if fields.is_empty()
            || fields.len() != writable.len()
            || fields.len() > 64
            || !fields.iter().all(|name| {
                R::FIELDS
                    .iter()
                    .any(|field| field.name == *name && valid_column::<R>(name, field.kind))
            })
        {
            return Err(abort_with(422, "Invalid mutation field allowlist"));
        }
        let after = ValidatedPolicy::new(vec![Rule::allow(before.ability(), after)])
            .map_err(|_| abort_with(422, "Invalid mutation postcondition"))?;
        after
            .validate_relationship_targets(before.authority().registry())
            .map_err(|_| abort_with(422, "Invalid postcondition organizational mapping"))?;

        Ok(Self {
            before,
            after,
            writable: fields,
            duty: None,
            transition: None,
            field_rules: None,
        })
    }

    /// Bind an immutable host-configured workflow action. The requester
    /// cannot choose or change this label through the patch.
    pub fn with_duty(mut self, action: crate::DutyAction) -> Self {
        self.duty = Some(action);
        self
    }

    /// Add a mandatory old/new pair constraint. A second constraint must
    /// be explicitly composed with AND at construction, not replace the first.
    pub fn with_transition(mut self, constraint: TransitionConstraint<R>) -> laravel::Result<Self> {
        if self.transition.is_some() {
            return Err(abort_with(422, "Transition constraint already configured"));
        }
        self.transition = Some(constraint);
        Ok(self)
    }

    /// Require independently authorized fields on both locked pre-state
    /// and stored post-state. All configured writable columns need a rule.
    /// Empty rules deny. No partial patch or replacement of a guard.
    pub fn with_field_rules(mut self, rules: Vec<FieldRule<R>>) -> laravel::Result<Self> {
        if self.field_rules.is_some() || rules.len() != self.writable.len() {
            return Err(abort_with(
                422,
                "Invalid or duplicate field write configuration",
            ));
        }
        let mut mapped = BTreeMap::new();
        for rule in rules {
            rule.validate(&self.before)?;
            if !self.writable.contains(rule.column) || mapped.insert(rule.column, rule).is_some() {
                return Err(abort_with(422, "Invalid or duplicate field write rule"));
            }
        }
        self.field_rules = Some(mapped);
        Ok(self)
    }

    /// Verify current host actor/membership inside the same root transaction,
    /// lock the target, re-evaluate the authoritative precondition in the UPDATE
    /// statement, then check the postcondition before commit. No authorization
    /// token escapes the transaction. Missing targets and failed pre-state
    /// row authorization are both 404; invalid actor/field/post-state is 403.
    ///
    /// The verification callback is trusted host code, must be read-only and
    /// use this transaction; it must lock or otherwise serialize membership
    /// changes under the same boundary revision contract. It cannot perform
    /// external effects. Host owns unique resource IDs within each boundary,
    /// correct native schema types and trusted, security-preserving triggers.
    pub async fn update<F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        patch: MutationPatch<R>,
        verify_actor: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        self.update_inner(context, id, patch, None, verify_actor)
            .await
    }

    async fn update_inner<F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        patch: MutationPatch<R>,
        target: Option<TargetGuard>,
        verify_actor: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        let authority = self.before.authority();
        let boundary = context.boundary();
        let connection = authority.connection(boundary)?;
        self.before.bind(context)?;
        let version = self.before.version();
        let action = if target.is_some() {
            "resource_assigned"
        } else if self.transition.is_some() {
            "resource_transitioned"
        } else {
            "resource_updated"
        };
        authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::guarded(
                    action,
                    context.actor(),
                    Some((R::AUTHORITY_KEY, id.value().revision_key())),
                ),
                async |tx| {
                    let revision = current_revision(tx, boundary, version).await?;
                    if !verify_actor(tx, context).await? {
                        return Err(abort_with(403, "Actor is not currently authorized"));
                    }
                    let scope = UpdateScope {
                        context,
                        connection: &connection,
                        revision,
                    };
                    self.execute_one(tx, &scope, id, patch, target)
                        .await
                        .map(|_| ())
                },
            )
            .await
    }

    /// Atomic, bounded updates of exact IDs with independent typed patches.
    /// Each row uses the same pre/post, field, transition and duty checks as
    /// a single update. A failure rolls back every row, fact and audit event.
    pub async fn update_many<F>(
        &self,
        context: &AuthorizationContext,
        updates: Vec<(ResourceId<R>, MutationPatch<R>)>,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        if updates.is_empty() || updates.len() > 64 {
            return Err(abort_with(422, "Invalid update batch size"));
        }
        let mut ordered = BTreeMap::new();
        for (id, patch) in updates {
            if ordered
                .insert(id.value().revision_key(), (id, patch))
                .is_some()
            {
                return Err(abort_with(422, "Duplicate update resource"));
            }
        }
        let authority = self.before.authority();
        let boundary = context.boundary();
        let connection = authority.connection(boundary)?;
        self.before.bind(context)?;
        let version = self.before.version();
        authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::guarded("resources_updated", context.actor(), None),
                async |tx| {
                    let revision = current_revision(tx, boundary, version).await?;
                    crate::lifecycle::require_live_context(tx, context).await?;
                    if !verify(tx, context).await? {
                        return Err(abort_with(403, "Actor is not currently authorized"));
                    }
                    let scope = UpdateScope {
                        context,
                        connection: &connection,
                        revision,
                    };
                    let mut postconditions = Vec::with_capacity(ordered.len());
                    for (id, patch) in ordered.into_values() {
                        postconditions.push(self.execute_one(tx, &scope, id, patch, None).await?);
                        crate::audit::record_batch_resource(
                            tx,
                            boundary,
                            R::AUTHORITY_KEY,
                            &id.value().revision_key(),
                        )
                        .await?;
                    }
                    // Later statements/triggers must not invalidate an
                    // earlier member's stored-state or field constraints.
                    for post in postconditions {
                        self.check_post(tx, &post).await?;
                    }
                    crate::lifecycle::require_live_context(tx, context).await?;
                    Ok(())
                },
            )
            .await
    }

    async fn execute_one(
        &self,
        tx: &mut AnyTransaction<'_>,
        scope: &UpdateScope<'_>,
        id: ResourceId<R>,
        patch: MutationPatch<R>,
        target: Option<TargetGuard>,
    ) -> laravel::Result<UpdatePost> {
        let UpdateScope {
            context,
            connection,
            revision,
        } = *scope;
        let boundary = context.boundary();
        if patch.values.is_empty() || !patch.values.keys().all(|name| self.writable.contains(name))
        {
            return Err(abort_with(403, "Mutation fields are not authorized"));
        }
        let before = self.before.bind(context)?;
        let after = self
            .after
            .bind_authorization(context, self.before.ability())
            .map_err(|_| abort_with(403, "Invalid mutation context"))?;
        let mut field_guard: db::Condition = db::expr(true).into();
        if let Some(rules) = &self.field_rules {
            for name in patch.values.keys() {
                let rule = rules
                    .get(name)
                    .ok_or_else(|| abort_with(403, "Mutation field denied"))?;
                field_guard &= rule.condition(&self.before, context, connection)?;
            }
        }
        let fence = self.before.fence(connection, context, revision);
        let authorized = connection
            .table(R::TABLE)
            .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
            .filter(lower(connection, before.predicate()) & fence.clone() & field_guard.clone())
            .select([R::ID_FIELD]);
        // Builder's validated compiler produces quoted identifiers and native
        // placeholders; execute it on the transaction, not its pool.
        let lock_sql = authorized.clone().lock_for_update().to_sql()?;
        if execute_select(tx, &lock_sql).await?.len() != 1 {
            return Err(abort_with(404, "Resource not found"));
        }
        crate::duties::check(tx, boundary, context.actor(), id, self.duty.as_ref()).await?;
        if let Some(target) = &target {
            require_identity(tx, boundary, target.identity, Eligibility::Object).await?;
            // Lock the actual authorized destination, then check again
            // after waiting for any concurrent domain row transaction.
            if execute_select(tx, &target.lock).await?.len() != 1
                || execute_select(tx, &target.check).await?.len() != 1
            {
                return Err(abort_with(403, "Assignment target not authorized"));
            }
        }

        // Read only the required fields, AFTER the source lock
        // and any target lock wait. Do not trust client old state.
        let old_snapshot = if let Some(constraint) = &self.transition {
            let sql = authorized
                .clone()
                .select(
                    constraint
                        .required_fields()
                        .map(|(name, _)| name)
                        .collect::<Vec<_>>(),
                )
                .to_sql()?;
            let before_snapshot = read_snapshot(tx, &sql, constraint).await?;
            let proposed = proposed_snapshot(&before_snapshot, &patch, constraint)?;
            if !constraint.allows(&before_snapshot, &proposed) {
                return Err(abort_with(403, "Proposed state transition denied"));
            }
            Some(before_snapshot)
        } else {
            None
        };

        // Re-evaluate every permission including grant statement-time expiry
        // after any lock wait, in the same statement that changes the row.
        // In shared-database tenancy, a domain ID need only be unique
        // inside its tenant. Match both native key columns in the UPDATE.
        let (target_key, pre_sql) = match R::TENANT_FIELD {
            Some(tenant) => (
                format!("(\"{}\", \"{}\")", R::ID_FIELD, tenant),
                authorized.select([R::ID_FIELD, tenant]).to_sql()?,
            ),
            None => (format!("\"{}\"", R::ID_FIELD), authorized.to_sql()?),
        };
        if execute_patch::<R>(tx, &target_key, &pre_sql, patch).await? != 1 {
            return Err(abort_with(404, "Resource not found"));
        }
        let post_sql = connection
            .table(R::TABLE)
            .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
            .filter(lower(connection, after.predicate()) & fence & field_guard)
            .filter(target.as_ref().map(|guard| guard.expected.clone()))
            .select(if let Some(constraint) = &self.transition {
                constraint
                    .required_fields()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>()
            } else {
                vec![R::ID_FIELD]
            })
            .to_sql()?;
        let post = UpdatePost {
            sql: post_sql,
            old: old_snapshot,
        };
        self.check_post(tx, &post).await?;
        if let Some(target) = &target {
            if execute_select(tx, &target.check).await?.len() != 1 {
                return Err(abort_with(403, "Assignment target authorization changed"));
            }
            crate::audit::record_target(tx, boundary, target.identity).await?;
        }
        if let Some(action) = &self.duty {
            crate::duties::record(tx, boundary, context.actor(), id, action, revision).await?;
        }
        Ok(post)
    }

    async fn check_post(
        &self,
        tx: &mut AnyTransaction<'_>,
        post: &UpdatePost,
    ) -> laravel::Result<()> {
        if let (Some(constraint), Some(old)) = (&self.transition, &post.old) {
            let stored = read_snapshot(tx, &post.sql, constraint).await?;
            if !constraint.allows(old, &stored) {
                return Err(abort_with(403, "Stored state transition denied"));
            }
        } else if execute_select(tx, &post.sql).await?.len() != 1 {
            return Err(abort_with(403, "Mutation postcondition rejected"));
        }
        Ok(())
    }
}

struct UpdatePost {
    sql: db::Sql,
    old: Option<TransitionSnapshot>,
}

struct UpdateScope<'a> {
    context: &'a AuthorizationContext,
    connection: &'a db::AnyConnection,
    revision: i64,
}

/// A single-use update capability. Only the exact configured mutation
/// policy can issue it. Applying it consumes it and runs the normal
/// transactional field/transition/postcondition checks.
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker,AuthorizedUpdate,MutationPatch};
/// async fn twice<R:Resource,M:AbilityMarker<R>>(permit:AuthorizedUpdate<'_,'_,R,M>,a:MutationPatch<R>,b:MutationPatch<R>) {
///     permit.apply(a).await.unwrap();
///     permit.apply(b).await.unwrap();
/// }
/// ```
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker,AuthorizedUpdate};
/// fn wrong<R:Resource,A:AbilityMarker<R>,B:AbilityMarker<R>>(permit:AuthorizedUpdate<'_,'_,R,A>){
///     fn sensitive<R:Resource,B:AbilityMarker<R>>(_:AuthorizedUpdate<'_,'_,R,B>) {}
///     sensitive::<R,B>(permit);
/// }
/// ```
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker,AuthorizedUpdate};
/// fn forge<R:Resource,M:AbilityMarker<R>>() {
///     let _=AuthorizedUpdate::<R,M>::new();
/// }
/// ```
///
/// ```compile_fail
/// use authority_core::{AuthorizationContext,Resource,ResourceId};
/// use authority_laravel::{AbilityMarker,AuthorizedMutationPolicy};
/// async fn escape<R:Resource,M:AbilityMarker<R>>(policy:&AuthorizedMutationPolicy<R,M>,ctx:&AuthorizationContext,id:ResourceId<R>){
///     let mut escaped=None;
///     policy.run(ctx,id,async |_,_|Ok(true),async |permit|{escaped=Some(permit);Ok(())}).await.unwrap();
/// }
/// ```
pub struct AuthorizedUpdate<'scope, 'conn, R: Resource, M: crate::AbilityMarker<R>> {
    tx: &'scope mut AnyTransaction<'conn>,
    policy: &'scope MutationPolicy<R>,
    scope: UpdateScope<'scope>,
    id: ResourceId<R>,
    applied: &'scope mut Option<UpdatePost>,
    marker: PhantomData<fn(&'scope mut M) -> &'scope mut M>,
}
impl<R: Resource, M: crate::AbilityMarker<R>> AuthorizedUpdate<'_, '_, R, M> {
    pub fn id(&self) -> ResourceId<R> {
        self.id
    }
    pub fn context(&self) -> &AuthorizationContext {
        self.scope.context
    }
    pub fn revision(&self) -> i64 {
        self.scope.revision
    }
    pub fn policy_version(&self) -> i64 {
        self.policy.before.version()
    }
    pub async fn apply(self, patch: MutationPatch<R>) -> laravel::Result<()> {
        *self.applied = Some(
            self.policy
                .execute_one(self.tx, &self.scope, self.id, patch, None)
                .await?,
        );
        Ok(())
    }
}

/// Ability-branded protected update. The callback must consume exactly
/// one permit successfully. Ignoring a permit or swallowing an apply
/// error aborts the transaction. No arbitrary SQL or raw model access.
pub struct AuthorizedMutationPolicy<R: Resource, M: crate::AbilityMarker<R>> {
    policy: MutationPolicy<R>,
    marker: PhantomData<fn() -> M>,
}
impl<R: Resource, M: crate::AbilityMarker<R>> AuthorizedMutationPolicy<R, M> {
    pub fn new(policy: MutationPolicy<R>) -> laravel::Result<Self> {
        if policy.before.ability() != M::ABILITY {
            return Err(abort_with(422, "Mutation ability marker mismatch"));
        }
        Ok(Self {
            policy,
            marker: PhantomData,
        })
    }

    /// Trusted service callback; no external effects, nested authorization
    /// transactions or domain writes other than the permit's apply().
    pub async fn run<V, F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        verify: V,
        service: F,
    ) -> laravel::Result<()>
    where
        V: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
        F: for<'scope, 'conn> AsyncFnOnce(
            AuthorizedUpdate<'scope, 'conn, R, M>,
        ) -> laravel::Result<()>,
    {
        let before = &self.policy.before;
        let authority = before.authority();
        let boundary = context.boundary();
        let connection = authority.connection(boundary)?;
        let plan = before.bind(context)?;
        let version = before.version();
        let action = if self.policy.transition.is_some() {
            "resource_transitioned"
        } else {
            "resource_updated"
        };
        authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::guarded(
                    action,
                    context.actor(),
                    Some((R::AUTHORITY_KEY, id.value().revision_key())),
                ),
                async |tx| {
                    let revision = current_revision(tx, boundary, version).await?;
                    crate::lifecycle::require_live_context(tx, context).await?;
                    if !verify(tx, context).await? {
                        return Err(abort_with(403, "Actor is not currently authorized"));
                    }
                    let row = connection
                        .table(R::TABLE)
                        .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
                        .filter(
                            lower(&connection, plan.predicate())
                                & before.fence(&connection, context, revision),
                        )
                        .select([R::ID_FIELD]);
                    if execute_select(tx, &row.clone().lock_for_update().to_sql()?)
                        .await?
                        .len()
                        != 1
                        || execute_select(tx, &row.to_sql()?).await?.len() != 1
                    {
                        return Err(abort_with(404, "Resource not found"));
                    }
                    crate::duties::check(
                        tx,
                        boundary,
                        context.actor(),
                        id,
                        self.policy.duty.as_ref(),
                    )
                    .await?;
                    let mut applied = None;
                    Box::pin(service(AuthorizedUpdate {
                        tx,
                        policy: &self.policy,
                        scope: UpdateScope {
                            context,
                            connection: &connection,
                            revision,
                        },
                        id,
                        applied: &mut applied,
                        marker: PhantomData,
                    }))
                    .await?;
                    let post = applied
                        .ok_or_else(|| abort_with(403, "Mutation permit was not applied"))?;
                    self.policy.check_post(tx, &post).await?;
                    crate::lifecycle::require_live_context(tx, context).await?;
                    Ok(())
                },
            )
            .await
    }
}

// Keep snapshot materialization inside the transaction. Only the exact
// validated native column list is selected; callers receive no row values.
async fn read_snapshot<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    sql: &db::Sql,
    constraint: &TransitionConstraint<R>,
) -> laravel::Result<TransitionSnapshot> {
    let rows = execute_select(tx, sql).await?;
    if rows.len() != 1 {
        return Err(abort_with(403, "Transition state unavailable"));
    }
    let row = &rows[0];
    let mut snapshot = TransitionSnapshot::new();
    for (name, kind) in constraint.required_fields() {
        let value = match kind {
            Kind::Integer => row.try_get::<i64>(name).map(TransitionValue::Integer),
            Kind::Boolean => row.try_get::<bool>(name).map(TransitionValue::Boolean),
            Kind::Uuid => row
                .try_get::<authority_core::Uuid>(name)
                .map(TransitionValue::Uuid),
            Kind::Text => row.try_get::<String>(name).map(TransitionValue::Text),
        }
        .map_err(|_| abort_with(403, "Missing or invalid transition attribute"))?;
        snapshot.insert(name, value);
    }
    Ok(snapshot)
}

fn proposed_snapshot<R: Resource>(
    old: &TransitionSnapshot,
    patch: &MutationPatch<R>,
    constraint: &TransitionConstraint<R>,
) -> laravel::Result<TransitionSnapshot> {
    let mut proposed = old.clone();
    for (name, kind) in constraint.required_fields() {
        let Some(value) = patch.values.get(name) else {
            continue;
        };
        let value = match (kind, value) {
            (Kind::Integer, db::Value::BigInteger(Some(v))) => TransitionValue::Integer(*v),
            (Kind::Boolean, db::Value::Boolean(Some(v))) => TransitionValue::Boolean(*v),
            (Kind::Uuid, db::Value::Uuid(Some(v))) => TransitionValue::Uuid(*v),
            (Kind::Text, db::Value::Text(Some(v))) => TransitionValue::Text(v.to_string()),
            _ => {
                return Err(abort_with(
                    403,
                    "Missing or invalid proposed transition attribute",
                ));
            }
        };
        proposed.insert(name, value);
    }
    Ok(proposed)
}

// Internal guard assembled exclusively from the validated destination
// policy and the typed assignment mapping. Never accepts caller SQL.
struct TargetGuard {
    identity: EntityIdentity,
    lock: db::Sql,
    check: db::Sql,
    expected: db::Condition,
}

/// Protected assignment of one resource to a separately authorized target.
/// Both policies must belong to the same immutable Authority configuration
/// and release. Source writable fields must be exactly the identity mapping.
/// The destination may be a team, member, organization or any registered
/// resource, with a native bigint or UUID ID.
pub struct TargetAssignmentPolicy<R: Resource, T: Resource> {
    source: MutationPolicy<R>,
    target: VersionedPolicy<T>,
    fields: TypedIdentityField<R>,
}
impl<R: Resource, T: Resource> TargetAssignmentPolicy<R, T> {
    pub fn new(
        source: MutationPolicy<R>,
        target: VersionedPolicy<T>,
        fields: TypedIdentityField<R>,
    ) -> laravel::Result<Self> {
        let a = source.before.authority();
        let b = target.authority();
        let (kind, bigint, uuid) = fields.columns();
        if !std::sync::Arc::ptr_eq(&a.registry, &b.registry)
            || a.connection != b.connection
            || source.before.version() != target.version()
            || source.writable != BTreeSet::from([kind, bigint, uuid])
            || source.writable.len() != 3
            || !valid_column::<R>(kind, Kind::Text)
            || !valid_column::<R>(bigint, Kind::Integer)
            || !valid_column::<R>(uuid, Kind::Uuid)
        {
            return Err(abort_with(422, "Invalid target assignment configuration"));
        }
        Ok(Self {
            source,
            target,
            fields,
        })
    }

    /// The caller selects a native target ID, never a boundary, type tag or
    /// SQL patch. The host verifier checks current actor, target lifecycle,
    /// membership and any additional constraints on this exact change.
    /// The source and target predicates are evaluated on the same writer
    /// under the existing root transaction/revision contract. The target row
    /// is locked, and the final assigned identity and live target access are
    /// rechecked before commit.
    pub async fn assign<F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        target_id: ResourceId<T>,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            ResourceId<R>,
            EntityIdentity,
        ) -> laravel::Result<bool>,
    {
        let authority = self.source.before.authority();
        authority.validate_context(context)?;
        let boundary = context.boundary();
        let identity = authority
            .registry()
            .resolve(
                boundary,
                T::AUTHORITY_KEY,
                SecurityId::from_identifier(target_id.value())
                    .map_err(|_| abort_with(422, "Invalid target ID"))?,
            )
            .map_err(|_| abort_with(403, "Invalid target identity"))?;
        let (kind, bigint, uuid) = self.fields.columns();
        let (native_bigint, native_uuid) = match identity.id() {
            SecurityId::BigInt(id) => (Some(id), None),
            SecurityId::Uuid(id) => (None, Some(id)),
        };
        // Only this internal path can clear the other native ID slot.
        let patch = MutationPatch::<R>::new()
            .insert(
                kind,
                Kind::Text,
                db::Value::Text(Some(identity.entity_type().into())),
            )?
            .insert(bigint, Kind::Integer, db::Value::BigInteger(native_bigint))?
            .insert(uuid, Kind::Uuid, db::Value::Uuid(native_uuid))?;
        let connection = authority.connection(boundary)?;
        let plan = self.target.bind(context)?;
        let query = connection
            .table(T::TABLE)
            .filter(col(T::ID_FIELD).eq(value_expr(target_id.value().as_value())))
            .filter(lower(&connection, plan.predicate()))
            .filter(crate::lifecycle::resource_fence::<T>(&connection, boundary))
            .select([T::ID_FIELD]);
        let guard = TargetGuard {
            identity,
            lock: query.clone().lock_for_update().to_sql()?,
            check: query.to_sql()?,
            expected: identity_condition(kind, bigint, uuid, identity),
        };
        self.source
            .update_inner(context, id, patch, Some(guard), async move |tx, ctx| {
                verify(tx, ctx, id, identity).await
            })
            .await
    }
}

pub(crate) async fn execute_select(
    tx: &mut AnyTransaction<'_>,
    sql: &db::Sql,
) -> laravel::Result<Vec<db::AnyRow>> {
    let mut query = tx.query(AssertSqlSafe(sql.text().to_owned()));
    for value in sql.bindings() {
        query = query.bind(value.clone());
    }
    query.select().await
}

// Native builder does not expose a transaction-bound UPDATE compiler in
// Laravel 0.1.5. The only interpolated fragments are trusted validated
// Resource identifiers, generated placeholders, and native compiled SQL.
// No value or externally supplied SQL fragment is interpolated.
async fn execute_patch<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    target_key: &str,
    pre_sql: &db::Sql,
    patch: MutationPatch<R>,
) -> laravel::Result<u64> {
    let assignments = patch
        .values
        .keys()
        .enumerate()
        .map(|(i, name)| format!("\"{name}\" = ${}", pre_sql.bindings().len() + i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "UPDATE \"{}\" SET {} WHERE {} IN ({})",
        R::TABLE,
        assignments,
        target_key,
        pre_sql.text()
    );
    let mut query = tx.query(AssertSqlSafe(sql));
    for value in pre_sql.bindings() {
        query = query.bind(value.clone());
    }
    for value in patch.values.into_values() {
        query = query.bind(value);
    }
    query.update().await
}
