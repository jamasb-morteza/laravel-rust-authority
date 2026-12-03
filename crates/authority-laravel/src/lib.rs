//! Native Laravel 0.1.5 query lowering.
#![forbid(unsafe_code)]
use authority_core::{
    BoundOperand, Compare, Identifier, Kind, PermissionCheck, PermissionEffect, Plan, Predicate,
    Resource, ResourceId, Value,
};
use authority_relational::ReadScope;
use laravel::container::Registrar;
use laravel::db::{self, Builder, Condition, col, expr};
use laravel::foundation::ServiceProvider;
use std::marker::PhantomData;

mod grants;
mod rbac;
mod relationships;
mod revision;
pub use grants::{GrantId, GrantStore, GrantTerms};
pub use rbac::{MAX_ROLE_HIERARCHY_DEPTH, RbacStore, Role, RoleId};
pub use relationships::{
    MAX_RELATIONSHIP_DEPTH, ObjectRef, RelationshipStore, RelationshipSubject,
};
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
fn value_expr(v: Value) -> db::Expr {
    match v {
        Value::Integer(v) => expr(v),
        Value::Boolean(v) => expr(v),
        Value::Uuid(v) => expr(v),
    }
}
fn lower(connection: &db::AnyConnection, p: &Predicate) -> Condition {
    match p {
        Predicate::Constant(v) => expr(1_i64).eq(if *v { 1_i64 } else { 0_i64 }),
        Predicate::Compare(n, op, rhs) => {
            let lhs = col(n);
            let rhs = match rhs {
                BoundOperand::Value(v) => value_expr(*v),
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
        Predicate::Permission(check) => permission_condition(connection, check),
    }
}
fn relationship_condition(
    connection: &db::AnyConnection,
    check: &PermissionCheck,
    relation_key: &str,
) -> Condition {
    let tenant_key = check.tenant_key.as_str();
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
        Kind::Boolean => expr(false).into(),
    };
    let direct = connection
        .table("authority_relationship_tuples")
        .filter(col("authority_relationship_tuples.tenant_key").eq(tenant_key))
        .filter(col("authority_relationship_tuples.subject_type").eq("principal"))
        .filter(col("authority_relationship_tuples.subject_key").eq(principal_key))
        .filter(col("authority_relationship_tuples.relation_key").eq(relation_key))
        .filter(col("authority_relationship_tuples.object_type").eq(resource_key))
        .filter(direct_object_id);

    let inherited_subject = connection
        .table("authority_relationship_tuples")
        .filter(col("authority_relationship_tuples.tenant_key").eq(tenant_key))
        .filter(col("authority_relationship_tuples.subject_type").eq("principal"))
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
        Kind::Boolean => expr(false).into(),
    };
    let inherited = connection
        .table("authority_relationship_closure")
        .filter(col("authority_relationship_closure.tenant_key").eq(tenant_key))
        .filter(col("authority_relationship_closure.target_type").eq(resource_key))
        .filter(col("authority_relationship_closure.target_relation").eq(relation_key))
        .filter(inherited_target_id)
        .filter(db::exists(inherited_subject));

    db::exists(direct) | db::exists(inherited)
}

fn grant_condition(connection: &db::AnyConnection, check: &PermissionCheck) -> Condition {
    let tenant = check.tenant_key.as_str();
    let principal = check.principal_key.as_str();
    let resource_id = format!("{}.{}", check.resource_table, check.resource_id_field);
    let id_match = match check.resource_id_kind {
        Kind::Integer => col("authority_resource_grants.object_id_bigint").eq(col(&resource_id)),
        Kind::Uuid => col("authority_resource_grants.object_id_uuid").eq(col(&resource_id)),
        Kind::Boolean => expr(false).into(),
    };
    let direct = col("authority_resource_grants.subject_type").eq("principal")
        & col("authority_resource_grants.subject_key").eq(principal);
    let principal_tuple = || {
        connection
            .table("authority_relationship_tuples")
            .filter(col("authority_relationship_tuples.tenant_key").eq(tenant))
            .filter(col("authority_relationship_tuples.subject_type").eq("principal"))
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
        .filter(col("authority_relationship_closure.tenant_key").eq(tenant))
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
            .filter(col("authority_resource_grants.tenant_key").eq(tenant))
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
            .filter(direct | db::exists(direct_userset) | db::exists(inherited)),
    )
}

fn permission_condition(connection: &db::AnyConnection, check: &PermissionCheck) -> Condition {
    let tenant_key = check.tenant_key.as_str();
    let principal_key = check.principal_key.as_str();
    let resource_key = check.resource_key;
    let permission_key = check.permission_key;
    let direct = connection
        .table("authority_principal_permissions")
        .filter(col("authority_principal_permissions.tenant_key").eq(tenant_key))
        .filter(col("authority_principal_permissions.principal_key").eq(principal_key))
        .filter(
            col("authority_principal_permissions.permission_id")
                .eq(col("authority_permissions.id")),
        );
    let permission = connection
        .table("authority_permissions")
        .filter(col("authority_permissions.tenant_key").eq(tenant_key))
        .filter(col("authority_permissions.resource_key").eq(resource_key))
        .filter(col("authority_permissions.permission_key").eq(permission_key));
    match check.effect {
        PermissionEffect::Deny => {
            let mut denied =
                db::exists(direct.filter(col("authority_principal_permissions.effect").eq(2_i16)));
            if check.grants {
                denied |= grant_condition(connection, check);
            }
            // Missing provisioned catalog state is not evidence that no
            // Deny applies. Fail closed even when a static Allow matches.
            !db::exists(permission.clone()) | db::exists(permission.filter(denied))
        }
        PermissionEffect::Allow => {
            let inherited_role = connection
                .table("authority_role_closure")
                .filter(
                    col("authority_role_closure.tenant_key")
                        .eq(col("authority_role_permissions.tenant_key")),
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
                    col("authority_role_permissions.tenant_key")
                        .eq(col("authority_principal_roles.tenant_key")),
                )
                .filter(
                    col("authority_role_permissions.permission_id")
                        .eq(col("authority_permissions.id")),
                )
                .filter(db::exists(inherited_role));
            let role = connection
                .table("authority_principal_roles")
                .filter(col("authority_principal_roles.tenant_key").eq(tenant_key))
                .filter(col("authority_principal_roles.principal_key").eq(principal_key))
                .filter(db::exists(role_permission));
            let direct_allow =
                direct.filter(col("authority_principal_permissions.effect").eq(1_i16));
            let mut allow_paths = db::exists(direct_allow) | db::exists(role);
            if let Some(relation_key) = check.relation_key {
                allow_paths |= relationship_condition(connection, check, relation_key);
            }
            if check.grants {
                allow_paths |= grant_condition(connection, check);
            }
            db::exists(permission.filter(allow_paths))
        }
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
            .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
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
    ) -> laravel::Result<Vec<R::Id>>
    where
        R::Id: db::Decode,
    {
        let condition = after.map(|id| col(R::ID_FIELD).gt(value_expr(id.value().as_value())));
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
    if plan.requires_permission_state() {
        return Err(laravel::abort_with(
            422,
            "Permission plans require VersionedPolicy",
        ));
    }
    Ok(query_on(&db::default_connection()?, plan))
}
fn query_on<R: Resource>(connection: &db::AnyConnection, plan: &Plan<R>) -> AuthorizedQuery<R> {
    let scope = ReadScope::new(plan);
    AuthorizedQuery {
        builder: connection
            .table(scope.table())
            .filter(lower(connection, scope.predicate()))
            .use_write_connection(),
        _resource: PhantomData,
    }
}
