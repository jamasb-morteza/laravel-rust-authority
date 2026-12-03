//! Tenant-scoped role and direct-permission administration.
use crate::RevisionStore;
use authority_core::{
    Identifier, PermissionCatalog, PermissionEffect, PrincipalId, Resource, TenantId,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};

pub const MAX_ROLE_HIERARCHY_DEPTH: i16 = 16;
const ROLE_HIERARCHY_DEPTH_PROBE: i16 = MAX_ROLE_HIERARCHY_DEPTH + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoleId(i64);
impl RoleId {
    pub fn from_raw(value: i64) -> Option<Self> {
        (value > 0).then_some(Self(value))
    }
    pub fn get(self) -> i64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub id: RoleId,
    pub key: String,
}

#[derive(db::FromRow)]
struct RoleRow {
    id: i64,
    role_key: String,
}

fn valid_role_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

async fn require_role(
    tx: &mut AnyTransaction<'_>,
    tenant_key: &str,
    role_id: RoleId,
) -> laravel::Result<()> {
    let id = role_id.get();
    let exists = db::query!(
        tx,
        "SELECT EXISTS (
            SELECT 1 FROM authority_roles
            WHERE tenant_key = {tenant_key} AND id = {id}
        )"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if !exists {
        return Err(abort_with(404, "Role not found in tenant"));
    }
    Ok(())
}

/// Rebuild the bounded transitive closure after an edge or role is removed.
/// The recursive CTE deduplicates (ancestor, descendant, depth) tuples and is
/// capped at one level beyond the supported depth, so corrupt/cyclic graphs
/// fail closed instead of creating an unbounded recursive query.
async fn rebuild_role_closure(
    tx: &mut AnyTransaction<'_>,
    tenant_key: &str,
) -> laravel::Result<()> {
    db::query!(
        tx,
        "DELETE FROM authority_role_closure WHERE tenant_key = {tenant_key}"
    )
    .statement()
    .await?;

    db::query!(
        tx,
        "INSERT INTO authority_role_closure
            (tenant_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
         SELECT tenant_key, id, id, 0, 0
         FROM authority_roles
         WHERE tenant_key = {tenant_key}"
    )
    .insert()
    .await?;

    let has_cycle = db::query!(
        tx,
        "WITH RECURSIVE reachable (ancestor_role_id, descendant_role_id) AS (
            SELECT role_id, inherited_role_id
            FROM authority_role_inheritance
            WHERE tenant_key = {tenant_key}
            UNION
            SELECT reachable.ancestor_role_id, edge.inherited_role_id
            FROM reachable
            JOIN authority_role_inheritance edge
              ON edge.tenant_key = {tenant_key}
             AND edge.role_id = reachable.descendant_role_id
         )
         SELECT EXISTS (
            SELECT 1 FROM reachable
            WHERE ancestor_role_id = descendant_role_id
         )"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if has_cycle {
        return Err(abort_with(409, "Role hierarchy contains a cycle"));
    }

    let exceeds_depth = db::query!(
        tx,
        "WITH RECURSIVE paths
            (ancestor_role_id, descendant_role_id, depth) AS (
            SELECT role_id, inherited_role_id, 1::SMALLINT
            FROM authority_role_inheritance
            WHERE tenant_key = {tenant_key}
            UNION
            SELECT paths.ancestor_role_id, edge.inherited_role_id,
                   (paths.depth + 1)::SMALLINT
            FROM paths
            JOIN authority_role_inheritance edge
              ON edge.tenant_key = {tenant_key}
             AND edge.role_id = paths.descendant_role_id
            WHERE paths.depth < {ROLE_HIERARCHY_DEPTH_PROBE}
         )
         SELECT EXISTS (SELECT 1 FROM paths WHERE depth > {MAX_ROLE_HIERARCHY_DEPTH})"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if exceeds_depth {
        return Err(abort_with(
            422,
            "Role hierarchy exceeds maximum depth of 16",
        ));
    }

    db::query!(
        tx,
        "WITH RECURSIVE paths
            (ancestor_role_id, descendant_role_id, depth) AS (
            SELECT role_id, inherited_role_id, 1::SMALLINT
            FROM authority_role_inheritance
            WHERE tenant_key = {tenant_key}
            UNION
            SELECT paths.ancestor_role_id, edge.inherited_role_id,
                   (paths.depth + 1)::SMALLINT
            FROM paths
            JOIN authority_role_inheritance edge
              ON edge.tenant_key = {tenant_key}
             AND edge.role_id = paths.descendant_role_id
            WHERE paths.depth < {MAX_ROLE_HIERARCHY_DEPTH}
         )
         INSERT INTO authority_role_closure
            (tenant_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
         SELECT {tenant_key}, ancestor_role_id, descendant_role_id,
                MIN(depth)::SMALLINT, MAX(depth)::SMALLINT
         FROM paths
         GROUP BY ancestor_role_id, descendant_role_id"
    )
    .insert()
    .await?;

    Ok(())
}

pub(crate) async fn permission_id(
    tx: &mut AnyTransaction<'_>,
    tenant_key: &str,
    resource_key: &str,
    permission_key: &str,
) -> laravel::Result<i64> {
    db::query!(
        tx,
        "SELECT id FROM authority_permissions
         WHERE tenant_key = {tenant_key}
           AND resource_key = {resource_key}
           AND permission_key = {permission_key}"
    )
    .scalar::<i64>()
    .await?
    .ok_or_else(|| abort_with(409, "Permission catalog is not provisioned"))
}

/// Trusted administration API for one resource's validated permission catalog.
///
/// Every mutation increments the tenant revision in the same PostgreSQL
/// transaction. Callers must authorize administration and verify target
/// membership before invoking it. Never expose this store directly to HTTP.
pub struct RbacStore<R: Resource> {
    catalog: PermissionCatalog<R>,
}
impl<R: Resource> RbacStore<R> {
    pub fn new(catalog: PermissionCatalog<R>) -> Self {
        Self { catalog }
    }

    /// Register immutable permission keys for this tenant. Repeated calls are
    /// idempotent; permission keys must never be reused for changed semantics.
    pub async fn provision(&self, tenant: TenantId<R::Tenant>) -> laravel::Result<()> {
        let tenant_key = tenant.0.revision_key();
        let resource_key = self.catalog.resource_key();
        let entries = self.catalog.entries().to_vec();
        RevisionStore::mutate(tenant, async |tx| {
            for entry in entries {
                let permission_key = entry.key();
                db::query!(
                    tx,
                    "INSERT INTO authority_permissions (tenant_key, resource_key, permission_key)
                     VALUES ({tenant_key}, {resource_key}, {permission_key})
                     ON CONFLICT (tenant_key, resource_key, permission_key) DO NOTHING"
                )
                .insert()
                .await?;
            }
            Ok(())
        })
        .await
    }

    pub async fn create_role(
        &self,
        tenant: TenantId<R::Tenant>,
        role_key: &str,
    ) -> laravel::Result<RoleId> {
        if !valid_role_key(role_key) {
            return Err(abort_with(422, "Invalid role key"));
        }
        let tenant_key = tenant.0.revision_key();
        let role_key = role_key.to_owned();
        RevisionStore::mutate(tenant, async |tx| {
            let row = db::query!(
                tx,
                "INSERT INTO authority_roles (tenant_key, role_key)
                 VALUES ({tenant_key}, {role_key})
                 RETURNING id, role_key"
            )
            .insert_returning_as::<RoleRow>()
            .await?
            .ok_or_else(|| abort_with(500, "Role insert returned no ID"))?;
            let role_id = row.id;
            db::query!(
                tx,
                "INSERT INTO authority_role_closure
                    (tenant_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
                 VALUES ({tenant_key}, {role_id}, {role_id}, 0, 0)"
            )
            .insert()
            .await?;
            Ok(RoleId(role_id))
        })
        .await
    }

    /// Read one role from the authoritative writer, scoped to the tenant.
    pub async fn find_role(
        &self,
        tenant: TenantId<R::Tenant>,
        role_key: &str,
    ) -> laravel::Result<Option<Role>> {
        let tenant_key = tenant.0.revision_key();
        let connection = db::default_connection()?;
        let row = connection
            .table("authority_roles")
            .filter(db::col("tenant_key").eq(tenant_key))
            .filter(db::col("role_key").eq(role_key))
            .select(["id", "role_key"])
            .use_write_connection()
            .first::<RoleRow>()
            .await?;
        Ok(row.map(|row| Role {
            id: RoleId(row.id),
            key: row.role_key,
        }))
    }

    /// Delete a role and cascade its assignments/role permissions. The
    /// tenant revision and all cascaded changes commit or roll back together.
    pub async fn delete_role(
        &self,
        tenant: TenantId<R::Tenant>,
        role: RoleId,
    ) -> laravel::Result<()> {
        let tenant_key = tenant.0.revision_key();
        let role_id = role.get();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            db::query!(
                tx,
                "DELETE FROM authority_roles WHERE tenant_key = {tenant_key} AND id = {role_id}"
            )
            .statement()
            .await?;
            rebuild_role_closure(tx, &tenant_key).await?;
            Ok(())
        })
        .await
    }

    /// Make a role inherit all permissions from another role.
    ///
    /// Inheritance is transitive and may form a DAG (including diamonds), but
    /// cycles are rejected. The maximum path length is 16 edges. The tenant
    /// revision row serializes graph mutations, making cycle/depth validation
    /// and closure updates atomic with respect to other package mutations.
    pub async fn inherit_role(
        &self,
        tenant: TenantId<R::Tenant>,
        role: RoleId,
        inherited_role: RoleId,
    ) -> laravel::Result<()> {
        if role == inherited_role {
            return Err(abort_with(422, "A role cannot inherit itself"));
        }
        let tenant_key = tenant.0.revision_key();
        let role_id = role.get();
        let inherited_role_id = inherited_role.get();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            require_role(tx, &tenant_key, inherited_role).await?;

            let would_cycle = db::query!(
                tx,
                "SELECT EXISTS (
                    SELECT 1 FROM authority_role_closure
                    WHERE tenant_key = {tenant_key}
                      AND ancestor_role_id = {inherited_role_id}
                      AND descendant_role_id = {role_id}
                )"
            )
            .scalar::<bool>()
            .await?
            .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
            if would_cycle {
                return Err(abort_with(409, "Role inheritance would create a cycle"));
            }

            let exceeds_depth = db::query!(
                tx,
                "SELECT COALESCE(MAX(
                    ancestors.max_depth::INTEGER + 1 + descendants.max_depth::INTEGER
                 ), 0) > {MAX_ROLE_HIERARCHY_DEPTH}
                 FROM authority_role_closure ancestors
                 CROSS JOIN authority_role_closure descendants
                 WHERE ancestors.tenant_key = {tenant_key}
                   AND ancestors.descendant_role_id = {role_id}
                   AND descendants.tenant_key = {tenant_key}
                   AND descendants.ancestor_role_id = {inherited_role_id}"
            )
            .scalar::<bool>()
            .await?
            .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
            if exceeds_depth {
                return Err(abort_with(
                    422,
                    "Role hierarchy exceeds maximum depth of 16",
                ));
            }

            db::query!(
                tx,
                "INSERT INTO authority_role_inheritance
                    (tenant_key, role_id, inherited_role_id)
                 VALUES ({tenant_key}, {role_id}, {inherited_role_id})
                 ON CONFLICT DO NOTHING"
            )
            .insert()
            .await?;

            db::query!(
                tx,
                "INSERT INTO authority_role_closure
                    (tenant_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
                 SELECT {tenant_key}, ancestors.ancestor_role_id,
                        descendants.descendant_role_id,
                        (ancestors.min_depth + 1 + descendants.min_depth)::SMALLINT,
                        (ancestors.max_depth + 1 + descendants.max_depth)::SMALLINT
                 FROM authority_role_closure ancestors
                 CROSS JOIN authority_role_closure descendants
                 WHERE ancestors.tenant_key = {tenant_key}
                   AND ancestors.descendant_role_id = {role_id}
                   AND descendants.tenant_key = {tenant_key}
                   AND descendants.ancestor_role_id = {inherited_role_id}
                 ON CONFLICT (tenant_key, ancestor_role_id, descendant_role_id)
                 DO UPDATE SET
                    min_depth = LEAST(authority_role_closure.min_depth, EXCLUDED.min_depth),
                    max_depth = GREATEST(authority_role_closure.max_depth, EXCLUDED.max_depth)"
            )
            .insert()
            .await?;
            Ok(())
        })
        .await
    }

    /// Remove one direct inheritance edge and rebuild the transitive closure.
    /// Other paths (for example the second half of a diamond) remain effective.
    pub async fn revoke_inherited_role(
        &self,
        tenant: TenantId<R::Tenant>,
        role: RoleId,
        inherited_role: RoleId,
    ) -> laravel::Result<()> {
        let tenant_key = tenant.0.revision_key();
        let role_id = role.get();
        let inherited_role_id = inherited_role.get();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            require_role(tx, &tenant_key, inherited_role).await?;
            db::query!(
                tx,
                "DELETE FROM authority_role_inheritance
                 WHERE tenant_key = {tenant_key}
                   AND role_id = {role_id}
                   AND inherited_role_id = {inherited_role_id}"
            )
            .statement()
            .await?;
            rebuild_role_closure(tx, &tenant_key).await?;
            Ok(())
        })
        .await
    }

    pub async fn assign_role(
        &self,
        tenant: TenantId<R::Tenant>,
        principal: PrincipalId<R::Principal>,
        role: RoleId,
    ) -> laravel::Result<()> {
        let tenant_key = tenant.0.revision_key();
        let principal_key = principal.0.revision_key();
        let role_id = role.get();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            db::query!(
                tx,
                "INSERT INTO authority_principal_roles (tenant_key, principal_key, role_id)
                 VALUES ({tenant_key}, {principal_key}, {role_id})
                 ON CONFLICT DO NOTHING"
            )
            .insert()
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn revoke_role(
        &self,
        tenant: TenantId<R::Tenant>,
        principal: PrincipalId<R::Principal>,
        role: RoleId,
    ) -> laravel::Result<()> {
        let tenant_key = tenant.0.revision_key();
        let principal_key = principal.0.revision_key();
        let role_id = role.get();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            db::query!(
                tx,
                "DELETE FROM authority_principal_roles
                 WHERE tenant_key = {tenant_key}
                   AND principal_key = {principal_key}
                   AND role_id = {role_id}"
            )
            .statement()
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn grant_role_permission(
        &self,
        tenant: TenantId<R::Tenant>,
        role: RoleId,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        let permission_key = self
            .catalog
            .key_for(ability)
            .ok_or_else(|| abort_with(422, "Ability has no registered permission key"))?;
        let tenant_key = tenant.0.revision_key();
        let resource_key = self.catalog.resource_key();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            let permission_id =
                permission_id(tx, &tenant_key, resource_key, permission_key).await?;
            let role_id = role.get();
            db::query!(
                tx,
                "INSERT INTO authority_role_permissions (tenant_key, role_id, permission_id)
                 VALUES ({tenant_key}, {role_id}, {permission_id})
                 ON CONFLICT DO NOTHING"
            )
            .insert()
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn revoke_role_permission(
        &self,
        tenant: TenantId<R::Tenant>,
        role: RoleId,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        let permission_key = self
            .catalog
            .key_for(ability)
            .ok_or_else(|| abort_with(422, "Ability has no registered permission key"))?;
        let tenant_key = tenant.0.revision_key();
        let resource_key = self.catalog.resource_key();
        RevisionStore::mutate(tenant, async |tx| {
            require_role(tx, &tenant_key, role).await?;
            let permission_id =
                permission_id(tx, &tenant_key, resource_key, permission_key).await?;
            let role_id = role.get();
            db::query!(
                tx,
                "DELETE FROM authority_role_permissions
                 WHERE tenant_key = {tenant_key}
                   AND role_id = {role_id}
                   AND permission_id = {permission_id}"
            )
            .statement()
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn grant_direct_permission(
        &self,
        tenant: TenantId<R::Tenant>,
        principal: PrincipalId<R::Principal>,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        self.set_direct_permission(tenant, principal, ability, PermissionEffect::Allow)
            .await
    }

    pub async fn deny_direct_permission(
        &self,
        tenant: TenantId<R::Tenant>,
        principal: PrincipalId<R::Principal>,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        self.set_direct_permission(tenant, principal, ability, PermissionEffect::Deny)
            .await
    }

    async fn set_direct_permission(
        &self,
        tenant: TenantId<R::Tenant>,
        principal: PrincipalId<R::Principal>,
        ability: R::Ability,
        effect: PermissionEffect,
    ) -> laravel::Result<()> {
        let permission_key = self
            .catalog
            .key_for(ability)
            .ok_or_else(|| abort_with(422, "Ability has no registered permission key"))?;
        let tenant_key = tenant.0.revision_key();
        let principal_key = principal.0.revision_key();
        let resource_key = self.catalog.resource_key();
        let effect: i16 = match effect {
            PermissionEffect::Allow => 1,
            PermissionEffect::Deny => 2,
        };
        RevisionStore::mutate(tenant, async |tx| {
            let permission_id =
                permission_id(tx, &tenant_key, resource_key, permission_key).await?;
            db::query!(
                tx,
                "INSERT INTO authority_principal_permissions
                    (tenant_key, principal_key, permission_id, effect)
                 VALUES ({tenant_key}, {principal_key}, {permission_id}, {effect})
                 ON CONFLICT (tenant_key, principal_key, permission_id)
                 DO UPDATE SET effect = EXCLUDED.effect"
            )
            .insert()
            .await?;
            Ok(())
        })
        .await
    }

    pub async fn revoke_direct_permission(
        &self,
        tenant: TenantId<R::Tenant>,
        principal: PrincipalId<R::Principal>,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        let permission_key = self
            .catalog
            .key_for(ability)
            .ok_or_else(|| abort_with(422, "Ability has no registered permission key"))?;
        let tenant_key = tenant.0.revision_key();
        let principal_key = principal.0.revision_key();
        let resource_key = self.catalog.resource_key();
        RevisionStore::mutate(tenant, async |tx| {
            let permission_id =
                permission_id(tx, &tenant_key, resource_key, permission_key).await?;
            db::query!(
                tx,
                "DELETE FROM authority_principal_permissions
                 WHERE tenant_key = {tenant_key}
                   AND principal_key = {principal_key}
                   AND permission_id = {permission_id}"
            )
            .statement()
            .await?;
            Ok(())
        })
        .await
    }
}
