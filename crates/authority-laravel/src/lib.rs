//! Native Laravel 0.1.5 query lowering.
#![forbid(unsafe_code)]
use authority_core::{
    BoundOperand, Compare, Identifier, Kind, PermissionCheck, PermissionEffect, Plan, Predicate,
    RelationshipCheck, Resource, ResourceId, Value,
};
use authority_relational::ReadScope;
use laravel::container::Registrar;
use laravel::db::{self, Builder, Condition, col, expr};
use laravel::foundation::ServiceProvider;
use std::marker::PhantomData;

mod administration;
mod approval;
mod audit;
mod authorized;
mod capability_administration;
mod console;
mod consumer;
mod crud;
mod duties;
#[cfg(feature = "dynamic-policy")]
mod dynamic;
mod extensions;
mod fact_administration;
mod fields;
mod grants;
mod inspector;
mod lifecycle;
#[cfg(feature = "distributed-cache")]
mod manifest_cache;
mod metrics;
mod mutation;
mod operator;
mod publication;
mod rbac;
mod relationships;
mod revision;
#[cfg(feature = "postgres-rls")]
mod rls;
mod role_definition;
#[cfg(feature = "test-helpers")]
pub mod testing;
#[cfg(feature = "postgres-rls")]
pub use rls::{RlsStatus, RlsTenantPolicy};
mod search;
mod workers;
pub use administration::{RoleAdminDecision, RoleAdminMode, RoleAdministration, RoleChange};
pub use approval::{ApprovalPolicy, ApprovalRecord, ApprovalTicket, ApprovalUse};
pub use audit::{AuditChange, AuditEvent, AuditStore, AuthorizationRevisionChanged};
pub use authorized::{AbilityMarker, Authorized, AuthorizedPolicy};
pub use capability_administration::{CapabilityAction, CapabilityAdministration, CapabilityChange};
pub use consumer::{Delivery, RevisionConsumer, RevisionConsumerStatus};
pub use crud::{CreatePolicy, DeletePolicy};
pub use duties::{DutyAction, DutyStore};
#[cfg(feature = "dynamic-policy")]
pub use dynamic::{
    DynamicFactAdministration, DynamicFactChange, DynamicFieldMutation, DynamicPolicy,
    DynamicRelease, DynamicSchemaRegistry, DynamicSnapshot, PreparedDynamicManifest,
    RetainedPermission, RetentionPreview,
};
pub use extensions::{ModelIdExt, ResourceIdExt};
pub use fact_administration::{FactAdminAction, FactAdministration, FactChange, FactChangeResult};
pub use fields::{
    FieldProjection, FieldReadPolicy, FieldRule, FieldVisibility, ProjectedRow, ReadableAttribute,
};
pub use grants::{DelegationDepth, DelegationRequest, GrantId, GrantStore, GrantTerms};
pub use inspector::{
    DecisionReport, ImpactKind, ImpactRow, InspectionRow, PermissionPaths, PolicyImpact,
};
pub use lifecycle::IdentityLifecycle;
#[cfg(feature = "distributed-cache")]
pub use manifest_cache::ManifestCacheConfig;
pub use metrics::{
    AuthorityMetrics, MetricEvent, MetricOperation, MetricsSnapshot, OperationMetrics,
};
pub use mutation::{
    AuthorizedMutationPolicy, AuthorizedUpdate, MutationPatch, MutationPolicy,
    TargetAssignmentPolicy,
};
pub use operator::{
    GuardedOperator, OperatorAction, OperatorAuditEvent, OperatorImpact, OperatorReport,
    OperatorRequest,
};
pub use publication::{PublicationAdministration, StaticRelease};
pub use rbac::{MAX_ROLE_HIERARCHY_DEPTH, RbacStore, Role, RoleId};
pub use relationships::{MAX_RELATIONSHIP_DEPTH, RelationshipStore, RelationshipSubject};
pub use revision::{BoundaryStatus, RevisionStore, VersionedPolicy};
pub use role_definition::{
    RoleDefinitionAction, RoleDefinitionAdministration, RoleDefinitionChange, RoleDefinitionResult,
};
pub use search::{
    FieldSearch, IntegerSummary, SearchFilter, SearchRequest, SearchSort, SortDirection,
};
pub use workers::{DispatchRevisions, RevisionWorkerMetrics, RevisionWorkers};

/// Application-owned configuration and explicit native connection binding.
#[derive(Clone)]
pub struct Authority {
    registry: std::sync::Arc<authority_core::IdentityRegistry>,
    connection: std::sync::Arc<str>,
    audit_correlation: Option<authority_core::Uuid>,
    audit_actor: Option<authority_core::EntityIdentity>,
    metrics: Option<AuthorityMetrics>,
}
pub struct AuthorityServiceProvider {
    authority: Authority,
    console_commands: bool,
    revision_workers: Option<std::sync::Arc<RevisionWorkers>>,
}
impl AuthorityServiceProvider {
    pub fn new(authority: Authority) -> Self {
        Self {
            authority,
            console_commands: false,
            revision_workers: None,
        }
    }
    /// Opt in only on trusted CLI hosts; never expose these commands as
    /// request-facing administration endpoints.
    pub fn with_console_commands(mut self) -> Self {
        self.console_commands = true;
        self
    }

    /// Register trusted worker definitions on the scheduler and queue hosts.
    pub fn with_revision_workers(mut self, workers: std::sync::Arc<RevisionWorkers>) -> Self {
        self.revision_workers = Some(workers);
        self
    }
}
impl ServiceProvider for AuthorityServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(self.authority.clone());
        app.migrations().add(db::migrations!("database/migrations"));
        if let Some(workers) = &self.revision_workers {
            app.instance(workers.clone());
        }
        if self.console_commands {
            console::register(app.commands());
        }
    }
}
impl Authority {
    pub fn new(
        registry: authority_core::IdentityRegistry,
        connection: &str,
    ) -> laravel::Result<Self> {
        if connection.trim().is_empty() || connection.len() > 128 {
            return Err(laravel::abort_with(
                422,
                "Invalid authority connection name",
            ));
        }
        Ok(Self {
            registry: std::sync::Arc::new(registry),
            connection: connection.into(),
            audit_correlation: None,
            audit_actor: None,
            metrics: None,
        })
    }

    /// Opt in to fixed-cardinality telemetry. Authority clones share this collector.
    pub fn with_metrics(mut self, metrics: AuthorityMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn metrics(&self) -> Option<&AuthorityMetrics> {
        self.metrics.as_ref()
    }

    /// Resolve the host-registered native Laravel service in an application
    /// scope. No default connection or implicit tenant fallback.
    pub async fn current() -> laravel::Result<Self> {
        Ok((*laravel::resolve::<Self>().await?).clone())
    }

    /// Resolve the typed model identity and verify current host credentials/
    /// membership through the existing lifecycle transaction. The caller
    /// must derive boundary/model/method from trusted authentication evidence.
    pub async fn verify_model_context<M, F>(
        &self,
        boundary: authority_core::AuthorizationBoundary,
        id: authority_core::ModelId<M>,
        method: authority_core::AuthenticationMethod,
        ttl_seconds: u32,
        verify: F,
    ) -> laravel::Result<authority_core::AuthorizationContext>
    where
        M: authority_core::EntityModel,
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            authority_core::EntityIdentity,
        ) -> laravel::Result<bool>,
    {
        let identity = self
            .registry
            .resolve_model(boundary, id)
            .map_err(|_| laravel::abort_with(403, "Invalid actor model or boundary"))?;
        self.identities()
            .verify_context(identity, method, ttl_seconds, verify)
            .await
    }

    pub fn registry(&self) -> &authority_core::IdentityRegistry {
        &self.registry
    }

    pub fn boundary(
        &self,
        verified_tenant: Option<authority_core::SecurityId>,
    ) -> laravel::Result<authority_core::AuthorizationBoundary> {
        self.registry
            .config()
            .resolve(verified_tenant)
            .map_err(|_| laravel::abort_with(403, "Invalid authorization boundary"))
    }

    pub(crate) fn connection(
        &self,
        boundary: authority_core::AuthorizationBoundary,
    ) -> laravel::Result<db::AnyConnection> {
        if !self.registry.config().accepts(boundary) {
            return Err(laravel::abort_with(
                403,
                "Authorization boundary belongs to another configuration",
            ));
        }
        let connection = db::connection(&self.connection)?;
        if connection.driver_name() != "PostgreSQL" {
            return Err(laravel::abort_with(500, "Authority requires PostgreSQL"));
        }
        Ok(connection)
    }

    pub(crate) fn validate_context(
        &self,
        ctx: &authority_core::AuthorizationContext,
    ) -> laravel::Result<()> {
        let verified = ctx
            .verification()
            .ok_or_else(|| laravel::abort_with(403, "Verified actor context required"))?;
        if self
            .registry
            .from_verified_session(ctx.actor(), verified)
            .ok()
            .as_ref()
            != Some(ctx)
        {
            return Err(laravel::abort_with(
                403,
                "Authorization context does not match configured registry",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_resource<R: Resource>(&self) -> laravel::Result<()> {
        let registered = self.registry.entity_type(R::AUTHORITY_KEY).ok();
        let kind = match R::Id::KIND {
            Kind::Integer => authority_core::IdKind::BigInt,
            Kind::Uuid => authority_core::IdKind::Uuid,
            _ => return Err(laravel::abort_with(422, "Invalid resource ID kind")),
        };
        if !registered.is_some_and(|entry| entry.eligibility.resource && entry.id_kind == kind) {
            return Err(laravel::abort_with(
                422,
                "Resource type is not registered in Authority",
            ));
        }
        Ok(())
    }

    /// Return a request-local clone with a host-generated correlation UUID.
    /// Never store a bearer token, credential or arbitrary request string.
    pub fn with_audit_correlation(mut self, id: authority_core::Uuid) -> Self {
        self.audit_correlation = Some(id);
        self
    }

    /// Optional attribution of trusted maintenance to a verified host actor.
    /// This does not authorize maintenance or change a protected context.
    pub fn with_audit_actor(
        mut self,
        context: &authority_core::AuthorizationContext,
    ) -> laravel::Result<Self> {
        self.validate_context(context)?;
        self.audit_actor = Some(context.actor());
        Ok(self)
    }

    pub fn audit(&self) -> AuditStore {
        AuditStore::new(self.clone())
    }

    /// Optional persistent runtime policy registry. Publication is trusted
    /// administrative maintenance, never a request-facing endpoint.
    #[cfg(feature = "dynamic-policy")]
    pub fn dynamic_schemas(&self) -> DynamicSchemaRegistry {
        DynamicSchemaRegistry::new(self.clone())
    }

    pub fn duties<R: Resource>(&self) -> laravel::Result<DutyStore<R>> {
        self.validate_resource::<R>()?;
        Ok(DutyStore::new(self.clone()))
    }

    pub fn identities(&self) -> IdentityLifecycle {
        IdentityLifecycle::new(self.clone())
    }

    pub fn revisions(&self) -> RevisionStore {
        RevisionStore::new(self.clone())
    }

    pub fn role_administration(&self, version: i64) -> laravel::Result<RoleAdministration> {
        RoleAdministration::new(self.clone(), version)
    }
    pub fn rbac<R: Resource>(&self, catalog: authority_core::PermissionCatalog<R>) -> RbacStore<R> {
        RbacStore::new(self.clone(), catalog)
    }
    pub fn grants<R: Resource>(
        &self,
        catalog: authority_core::PermissionCatalog<R>,
    ) -> GrantStore<R> {
        GrantStore::new(self.clone(), catalog)
    }
    pub fn relationships(&self) -> RelationshipStore {
        RelationshipStore::new(self.clone())
    }
    pub fn policy<R: Resource>(
        &self,
        version: i64,
        ability: R::Ability,
        rules: Vec<authority_core::Rule<R>>,
        capacity: usize,
    ) -> laravel::Result<VersionedPolicy<R>> {
        VersionedPolicy::new(self.clone(), version, ability, rules, capacity)
    }
    pub fn policy_with_permissions<R: Resource>(
        &self,
        version: i64,
        ability: R::Ability,
        rules: Vec<authority_core::Rule<R>>,
        catalog: authority_core::PermissionCatalog<R>,
        capacity: usize,
    ) -> laravel::Result<VersionedPolicy<R>> {
        VersionedPolicy::with_permissions(self.clone(), version, ability, rules, catalog, capacity)
    }

    /// Low-level static plan read. VersionedPolicy is required for mutable
    /// authorization state and revision fencing.
    pub fn query<R: Resource>(&self, plan: &Plan<R>) -> laravel::Result<AuthorizedQuery<R>> {
        metrics::measure_sync(self.metrics(), MetricOperation::QueryBuild, || {
            if plan.requires_permission_state() {
                return Err(laravel::abort_with(
                    422,
                    "Database-backed plans require VersionedPolicy",
                ));
            }
            self.validate_context(&plan.context())?;
            self.validate_resource::<R>()?;
            Ok(query_on(
                &self
                    .connection(plan.context().boundary())?
                    .outside_transaction(),
                plan,
                self.metrics.clone(),
            ))
        })
    }
}
fn value_expr(v: Value) -> db::Expr {
    match v {
        Value::Integer(v) => expr(v),
        Value::Boolean(v) => expr(v),
        Value::Uuid(v) => expr(v),
        Value::Text(v) => expr(v),
    }
}
fn identity_condition(
    entity_type_field: &'static str,
    bigint_id_field: &'static str,
    uuid_id_field: &'static str,
    identity: authority_core::EntityIdentity,
) -> Condition {
    let entity_type = col(entity_type_field).eq(identity.entity_type());
    match identity.id() {
        authority_core::SecurityId::BigInt(id) => {
            entity_type & col(bigint_id_field).eq(id) & col(uuid_id_field).is_null()
        }
        authority_core::SecurityId::Uuid(id) => {
            entity_type & col(uuid_id_field).eq(id) & col(bigint_id_field).is_null()
        }
    }
}

fn lower(connection: &db::AnyConnection, p: &Predicate) -> Condition {
    match p {
        Predicate::Constant(v) => expr(1_i64).eq(if *v { 1_i64 } else { 0_i64 }),
        Predicate::Compare(n, op, rhs) => {
            let lhs = col(n);
            let rhs = match rhs {
                BoundOperand::Value(v) => value_expr(*v),
                BoundOperand::TextLiteral(v) => expr(v.to_string()),
                BoundOperand::Field(n) => col(n),
            };
            match op {
                Compare::Eq => lhs.eq(rhs),
                Compare::Ne => lhs.ne(rhs),
                Compare::Lt => lhs.lt(rhs),
                Compare::Le => lhs.le(rhs),
                Compare::Gt => lhs.gt(rhs),
                Compare::Ge => lhs.ge(rhs),
            }
        }
        Predicate::All(ps) => db::all(ps.iter().map(|p| lower(connection, p))),
        Predicate::Any(ps) => db::any(ps.iter().map(|p| lower(connection, p))),
        Predicate::Not(p) => !lower(connection, p),
        Predicate::Required(n, _) => col(n).is_not_null(),
        Predicate::IdentityShape {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
        } => {
            col(entity_type_field).is_not_null()
                & ((col(bigint_id_field).is_not_null() & col(uuid_id_field).is_null())
                    | (col(bigint_id_field).is_null() & col(uuid_id_field).is_not_null()))
        }
        Predicate::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            identity,
        } => identity_condition(entity_type_field, bigint_id_field, uuid_id_field, *identity),
        Predicate::Permission(check) => permission_condition(connection, check),
        Predicate::Relationship(check) => relationship_condition(connection, check),
    }
}
fn relationship_condition(connection: &db::AnyConnection, check: &RelationshipCheck) -> Condition {
    let relation_key = check.relation_key.as_ref();
    let boundary_key = check.boundary_key.as_str();
    let principal_key = check.principal_key.as_str();
    let resource_key = check.resource_key;
    let resource_id_column = format!("{}.{}", check.resource_table, check.resource_id_field);

    let direct_object_id = match check.resource_id_kind {
        Kind::Integer => {
            col("authority_relationship_tuples.object_id_bigint").eq(col(&resource_id_column))
        }
        Kind::Uuid => {
            col("authority_relationship_tuples.object_id_uuid").eq(col(&resource_id_column))
        }
        Kind::Boolean | Kind::Text => expr(false).into(),
    };
    let direct = connection
        .table("authority_relationship_tuples")
        .filter(col("authority_relationship_tuples.boundary_key").eq(boundary_key))
        .filter(col("authority_relationship_tuples.subject_type").eq(check.principal_type))
        .filter(col("authority_relationship_tuples.subject_relation").is_null())
        .filter(col("authority_relationship_tuples.subject_key").eq(principal_key))
        .filter(col("authority_relationship_tuples.relation_key").eq(relation_key))
        .filter(col("authority_relationship_tuples.object_type").eq(resource_key))
        .filter(direct_object_id);

    let inherited_subject = connection
        .table("authority_relationship_tuples")
        .filter(col("authority_relationship_tuples.boundary_key").eq(boundary_key))
        .filter(col("authority_relationship_tuples.subject_type").eq(check.principal_type))
        .filter(col("authority_relationship_tuples.subject_relation").is_null())
        .filter(col("authority_relationship_tuples.subject_key").eq(principal_key))
        .filter(
            col("authority_relationship_tuples.relation_key")
                .eq(col("authority_relationship_closure.source_relation")),
        )
        .filter(
            col("authority_relationship_tuples.object_type")
                .eq(col("authority_relationship_closure.source_type")),
        )
        .filter(
            col("authority_relationship_tuples.object_key")
                .eq(col("authority_relationship_closure.source_key")),
        );

    let inherited_target_id = match check.resource_id_kind {
        Kind::Integer => {
            col("authority_relationship_closure.target_id_bigint").eq(col(&resource_id_column))
        }
        Kind::Uuid => {
            col("authority_relationship_closure.target_id_uuid").eq(col(&resource_id_column))
        }
        Kind::Boolean | Kind::Text => expr(false).into(),
    };
    let inherited = connection
        .table("authority_relationship_closure")
        .filter(col("authority_relationship_closure.boundary_key").eq(boundary_key))
        .filter(col("authority_relationship_closure.target_type").eq(resource_key))
        .filter(col("authority_relationship_closure.target_relation").eq(relation_key))
        .filter(inherited_target_id)
        .filter(db::exists(inherited_subject));

    db::exists(direct) | db::exists(inherited)
}

fn grant_condition(connection: &db::AnyConnection, check: &PermissionCheck) -> Condition {
    let tenant = check.boundary_key.as_str();
    let principal = check.principal_key.as_str();
    let resource_id = format!("{}.{}", check.resource_table, check.resource_id_field);
    let id_match = match check.resource_id_kind {
        Kind::Integer => col("authority_resource_grants.object_id_bigint").eq(col(&resource_id)),
        Kind::Uuid => col("authority_resource_grants.object_id_uuid").eq(col(&resource_id)),
        Kind::Boolean | Kind::Text => expr(false).into(),
    };
    let direct = col("authority_resource_grants.subject_type").eq(check.principal_type)
        & col("authority_resource_grants.subject_relation").is_null()
        & col("authority_resource_grants.subject_key").eq(principal);
    let principal_tuple = || {
        connection
            .table("authority_relationship_tuples")
            .filter(col("authority_relationship_tuples.boundary_key").eq(tenant))
            .filter(col("authority_relationship_tuples.subject_type").eq(check.principal_type))
            .filter(col("authority_relationship_tuples.subject_relation").is_null())
            .filter(col("authority_relationship_tuples.subject_key").eq(principal))
    };
    let direct_userset = principal_tuple()
        .filter(
            col("authority_relationship_tuples.object_type")
                .eq(col("authority_resource_grants.subject_type")),
        )
        .filter(
            col("authority_relationship_tuples.object_key")
                .eq(col("authority_resource_grants.subject_key")),
        )
        .filter(
            col("authority_relationship_tuples.relation_key")
                .eq(col("authority_resource_grants.subject_relation")),
        );
    let inherited = connection
        .table("authority_relationship_closure")
        .filter(col("authority_relationship_closure.boundary_key").eq(tenant))
        .filter(
            col("authority_relationship_closure.target_type")
                .eq(col("authority_resource_grants.subject_type")),
        )
        .filter(
            col("authority_relationship_closure.target_key")
                .eq(col("authority_resource_grants.subject_key")),
        )
        .filter(
            col("authority_relationship_closure.target_relation")
                .eq(col("authority_resource_grants.subject_relation")),
        )
        .filter(db::exists(
            principal_tuple()
                .filter(
                    col("authority_relationship_tuples.object_type")
                        .eq(col("authority_relationship_closure.source_type")),
                )
                .filter(
                    col("authority_relationship_tuples.object_key")
                        .eq(col("authority_relationship_closure.source_key")),
                )
                .filter(
                    col("authority_relationship_tuples.relation_key")
                        .eq(col("authority_relationship_closure.source_relation")),
                ),
        ));
    let effect = match check.effect {
        PermissionEffect::Allow => 1_i16,
        PermissionEffect::Deny => 2_i16,
    };
    db::exists(
        connection
            .table("authority_resource_grants")
            .filter(col("authority_resource_grants.boundary_key").eq(tenant))
            .filter(
                col("authority_resource_grants.permission_id").eq(col("authority_permissions.id")),
            )
            .filter(id_match)
            .filter(col("authority_resource_grants.effect").eq(effect))
            .filter(col("authority_resource_grants.revoked_at").is_null())
            .filter(
                col("authority_resource_grants.starts_at").le(db::raw!("statement_timestamp()")),
            )
            .filter(
                col("authority_resource_grants.expires_at").is_null()
                    | col("authority_resource_grants.expires_at")
                        .gt(db::raw!("statement_timestamp()")),
            )
            .filter(direct | db::exists(direct_userset) | db::exists(inherited))
            .filter(
                if check.delegation && check.effect == PermissionEffect::Allow {
                    col("authority_resource_grants.parent_grant_id").is_null()
                        | grants::valid_delegation_chain()
                } else {
                    col("authority_resource_grants.parent_grant_id").is_null()
                },
            ),
    )
}

fn eligible_role(
    connection: &db::AnyConnection,
    role_column: &'static str,
    check: &PermissionCheck,
) -> Condition {
    let allowed_type = connection
        .table("authority_role_entity_types")
        .filter(col("authority_role_entity_types.boundary_key").eq(check.boundary_key.as_str()))
        .filter(col("authority_role_entity_types.role_id").eq(col("authority_roles.id")))
        .filter(col("authority_role_entity_types.entity_type").eq(check.principal_type));
    db::exists(
        connection
            .table("authority_roles")
            .filter(col("authority_roles.boundary_key").eq(check.boundary_key.as_str()))
            .filter(col("authority_roles.id").eq(col(role_column)))
            .filter(col("authority_roles.unrestricted").eq(true) | db::exists(allowed_type)),
    )
}

/// Select the same native permission path used by authorization, for
/// diagnostics only. The combined path retains fail-closed catalog checks.
#[derive(Clone, Copy)]
enum PermissionPath {
    All,
    Catalog,
    Direct,
    Role,
    Relationship,
    Grant,
}

fn permission_condition(connection: &db::AnyConnection, check: &PermissionCheck) -> Condition {
    permission_path(connection, check, PermissionPath::All)
}
fn permission_path(
    connection: &db::AnyConnection,
    check: &PermissionCheck,
    path: PermissionPath,
) -> Condition {
    let boundary_key = check.boundary_key.as_str();
    let principal_key = check.principal_key.as_str();
    let resource_key = check.resource_key;
    let permission_key = check.permission_key.as_ref();
    let direct = connection
        .table("authority_principal_permissions")
        .filter(col("authority_principal_permissions.boundary_key").eq(boundary_key))
        .filter(col("authority_principal_permissions.principal_key").eq(principal_key))
        .filter(col("authority_principal_permissions.principal_type").eq(check.principal_type))
        .filter(
            col("authority_principal_permissions.permission_id")
                .eq(col("authority_permissions.id")),
        );
    let permission = connection
        .table("authority_permissions")
        .filter(col("authority_permissions.boundary_key").eq(boundary_key))
        .filter(col("authority_permissions.resource_key").eq(resource_key))
        .filter(col("authority_permissions.permission_key").eq(permission_key));
    if matches!(path, PermissionPath::Catalog) {
        return db::exists(permission);
    }
    let never = || db::expr(false).into();
    match check.effect {
        PermissionEffect::Deny => {
            let direct_deny =
                db::exists(direct.filter(col("authority_principal_permissions.effect").eq(2_i16)));
            let grant_deny = if check.grants {
                grant_condition(connection, check)
            } else {
                never()
            };
            match path {
                PermissionPath::All => {
                    let mut denied = direct_deny;
                    if check.grants {
                        denied |= grant_deny;
                    }
                    !db::exists(permission.clone()) | db::exists(permission.filter(denied))
                }
                PermissionPath::Direct => db::exists(permission.filter(direct_deny)),
                PermissionPath::Grant => db::exists(permission.filter(grant_deny)),
                _ => never(),
            }
        }
        PermissionEffect::Allow => {
            let inherited_role = connection
                .table("authority_role_closure")
                .filter(
                    col("authority_role_closure.boundary_key")
                        .eq(col("authority_role_permissions.boundary_key")),
                )
                .filter(
                    col("authority_role_closure.ancestor_role_id")
                        .eq(col("authority_principal_roles.role_id")),
                )
                .filter(
                    col("authority_role_closure.descendant_role_id")
                        .eq(col("authority_role_permissions.role_id")),
                );
            let role_permission = connection
                .table("authority_role_permissions")
                .filter(
                    col("authority_role_permissions.boundary_key")
                        .eq(col("authority_principal_roles.boundary_key")),
                )
                .filter(
                    col("authority_role_permissions.permission_id")
                        .eq(col("authority_permissions.id")),
                )
                .filter(db::exists(inherited_role))
                .filter(eligible_role(
                    connection,
                    "authority_role_permissions.role_id",
                    check,
                ));
            let role = connection
                .table("authority_principal_roles")
                .filter(col("authority_principal_roles.boundary_key").eq(boundary_key))
                .filter(col("authority_principal_roles.principal_key").eq(principal_key))
                .filter(col("authority_principal_roles.principal_type").eq(check.principal_type))
                .filter(db::exists(role_permission))
                .filter(eligible_role(
                    connection,
                    "authority_principal_roles.role_id",
                    check,
                ));
            let direct_allow =
                db::exists(direct.filter(col("authority_principal_permissions.effect").eq(1_i16)));
            let role_allow = db::exists(role);
            let relationship_allow = check
                .relationship()
                .map(|r| relationship_condition(connection, &r))
                .unwrap_or_else(never);
            let grant_allow = if check.grants {
                grant_condition(connection, check)
            } else {
                never()
            };
            let condition = match path {
                PermissionPath::All => {
                    let mut paths = direct_allow | role_allow;
                    if check.relation_key.is_some() {
                        paths |= relationship_allow;
                    }
                    if check.grants {
                        paths |= grant_allow;
                    }
                    paths
                }
                PermissionPath::Direct => direct_allow,
                PermissionPath::Role => role_allow,
                PermissionPath::Relationship => relationship_allow,
                PermissionPath::Grant => grant_allow,
                PermissionPath::Catalog => never(),
            };
            db::exists(permission.filter(condition))
        }
    }
}
/// Restricted read-only query. No access to underlying builder, raw SQL,
/// union, unrestricted projection or mutation. Only use in a native app context.
/// A plan is bound to a verified context; it is not a durable authorization proof.
pub struct AuthorizedQuery<R: Resource> {
    builder: Builder,
    context: authority_core::AuthorizationContext,
    connection: db::AnyConnection,
    _resource: PhantomData<R>,
    metrics: Option<AuthorityMetrics>,
}
impl<R: Resource> AuthorizedQuery<R> {
    /// AND a validated static plan onto the existing authorization scope.
    /// No OR, raw SQL, new table, unscoped builder, or context replacement.
    pub fn narrow(mut self, restriction: &Plan<R>) -> laravel::Result<Self> {
        if restriction.context() != self.context || restriction.requires_permission_state() {
            return Err(laravel::abort_with(422, "Invalid scope restriction"));
        }
        self.builder = self
            .builder
            .filter(lower(&self.connection, restriction.predicate()));
        Ok(self)
    }

    /// Authoritative single-resource existence and authorization check.
    pub async fn contains(&self, id: ResourceId<R>) -> laravel::Result<bool> {
        let result = metrics::measure(
            self.metrics.as_ref(),
            MetricOperation::PointSql,
            self.builder
                .clone()
                .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
                .exists(),
        )
        .await;
        if let Ok(allowed) = &result {
            metrics::record(
                self.metrics.as_ref(),
                if *allowed {
                    MetricEvent::PointAllowed
                } else {
                    MetricEvent::PointNotAllowed
                },
                1,
            );
        }
        result
    }
    /// Count only authorized rows.
    pub async fn count(&self) -> laravel::Result<u64> {
        metrics::measure(
            self.metrics.as_ref(),
            MetricOperation::CountSql,
            self.builder.count(),
        )
        .await
    }
    /// One authoritative statement for a bounded set of requested IDs.
    /// Missing and unauthorized IDs are indistinguishable; input order and
    /// duplicates are preserved. No per-ID database round trips.
    pub async fn check_many(&self, ids: &[ResourceId<R>]) -> laravel::Result<Vec<(R::Id, bool)>>
    where
        R::Id: db::Decode,
    {
        if ids.len() > 1000 {
            return Err(laravel::abort_with(
                422,
                "Authorization batch exceeds 1000 IDs",
            ));
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let condition = db::any(
            ids.iter()
                .map(|id| col(R::ID_FIELD).eq(value_expr(id.value().as_value()))),
        );
        let allowed: Vec<R::Id> = metrics::measure(
            self.metrics.as_ref(),
            MetricOperation::BatchSql,
            self.builder.clone().filter(condition).pluck(R::ID_FIELD),
        )
        .await?;
        let allowed: std::collections::HashSet<_> = allowed.into_iter().collect();
        let results: Vec<_> = ids
            .iter()
            .map(|id| (id.value(), allowed.contains(&id.value())))
            .collect();
        if self.metrics.is_some() {
            let yes = results.iter().filter(|(_, allowed)| *allowed).count() as u64;
            metrics::record(self.metrics.as_ref(), MetricEvent::BatchAllowed, yes);
            metrics::record(
                self.metrics.as_ref(),
                MetricEvent::BatchNotAllowed,
                results.len() as u64 - yes,
            );
        }
        Ok(results)
    }

    /// Stable, bounded keyset pagination of authorized resource IDs.
    /// No arbitrary projections until field authorization is implemented.
    pub async fn ids_after(
        &self,
        after: Option<ResourceId<R>>,
        limit: u64,
    ) -> laravel::Result<Vec<R::Id>>
    where
        R::Id: db::Decode,
    {
        let condition = after.map(|id| col(R::ID_FIELD).gt(value_expr(id.value().as_value())));
        metrics::measure(
            self.metrics.as_ref(),
            MetricOperation::PageSql,
            self.builder
                .clone()
                .filter(condition)
                .order_by(R::ID_FIELD)
                .limit(limit.min(1000))
                .pluck(R::ID_FIELD),
        )
        .await
    }
}
fn query_on<R: Resource>(
    connection: &db::AnyConnection,
    plan: &Plan<R>,
    metrics: Option<AuthorityMetrics>,
) -> AuthorizedQuery<R> {
    let scope = ReadScope::new(plan);
    AuthorizedQuery {
        context: plan.context(),
        connection: connection.clone(),
        builder: connection
            .table(scope.table())
            .filter(lower(connection, scope.predicate()))
            .filter(lifecycle::context_fence(connection, &plan.context()))
            .filter(lifecycle::resource_fence::<R>(
                connection,
                plan.context().boundary(),
            ))
            .use_write_connection(),
        _resource: PhantomData,
        metrics,
    }
}
