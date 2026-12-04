//! Tenant-scoped role and direct-permission administration.
use crate::{
    Authority, RoleAdminMode,
    revision::{Eligibility, require_identity},
};
use authority_core::{
    AuthorizationBoundary, EntityIdentity, Identifier, PermissionCatalog, PermissionEffect,
    Resource,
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

pub(crate) fn valid_role_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

pub(crate) async fn require_role(
    tx: &mut AnyTransaction<'_>,
    boundary_key: &str,
    role_id: RoleId,
) -> laravel::Result<()> {
    let id = role_id.get();
    let exists = db::query!(
        tx,
        "SELECT EXISTS (
            SELECT 1 FROM authority_roles
            WHERE boundary_key = {boundary_key} AND id = {id}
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
    boundary_key: &str,
) -> laravel::Result<()> {
    db::query!(
        tx,
        "DELETE FROM authority_role_closure WHERE boundary_key = {boundary_key}"
    )
    .statement()
    .await?;

    db::query!(
        tx,
        "INSERT INTO authority_role_closure
            (boundary_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
         SELECT boundary_key, id, id, 0, 0
         FROM authority_roles
         WHERE boundary_key = {boundary_key}"
    )
    .insert()
    .await?;

    let has_cycle = db::query!(
        tx,
        "WITH RECURSIVE reachable (ancestor_role_id, descendant_role_id) AS (
            SELECT role_id, inherited_role_id
            FROM authority_role_inheritance
            WHERE boundary_key = {boundary_key}
            UNION
            SELECT reachable.ancestor_role_id, edge.inherited_role_id
            FROM reachable
            JOIN authority_role_inheritance edge
              ON edge.boundary_key = {boundary_key}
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
            WHERE boundary_key = {boundary_key}
            UNION
            SELECT paths.ancestor_role_id, edge.inherited_role_id,
                   (paths.depth + 1)::SMALLINT
            FROM paths
            JOIN authority_role_inheritance edge
              ON edge.boundary_key = {boundary_key}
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
            WHERE boundary_key = {boundary_key}
            UNION
            SELECT paths.ancestor_role_id, edge.inherited_role_id,
                   (paths.depth + 1)::SMALLINT
            FROM paths
            JOIN authority_role_inheritance edge
              ON edge.boundary_key = {boundary_key}
             AND edge.role_id = paths.descendant_role_id
            WHERE paths.depth < {MAX_ROLE_HIERARCHY_DEPTH}
         )
         INSERT INTO authority_role_closure
            (boundary_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
         SELECT {boundary_key}, ancestor_role_id, descendant_role_id,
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
    boundary_key: &str,
    resource_key: &str,
    permission_key: &str,
) -> laravel::Result<i64> {
    db::query!(
        tx,
        "SELECT id FROM authority_permissions
         WHERE boundary_key = {boundary_key}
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
    authority: Authority,
    catalog: PermissionCatalog<R>,
}
impl<R: Resource> RbacStore<R> {
    pub fn new(authority: Authority, catalog: PermissionCatalog<R>) -> Self {
        Self { authority, catalog }
    }

    /// Register immutable permission keys for this tenant. Repeated calls are
    /// idempotent; permission keys must never be reused for changed semantics.
    pub async fn provision(&self, tenant: AuthorizationBoundary) -> laravel::Result<()> {
        if self.catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }

        let boundary_key = tenant.key();
        let resource_key = self.catalog.resource_key();
        let entries = self.catalog.entries().to_vec();
        self.authority.revisions().mutate_recorded(tenant, crate::audit::AuditMeta::maintenance("catalog_provisioned"), async |tx| {
            let id_kind = match R::Id::KIND { authority_core::Kind::Integer => 1_i16, authority_core::Kind::Uuid => 2_i16, _ => return Err(abort_with(422, "Invalid resource identifier")) };
            let registered = db::query!(tx, "SELECT EXISTS (SELECT 1 FROM authority_entity_types
                WHERE boundary_key={boundary_key} AND entity_type={resource_key} AND id_kind={id_kind} AND resource)").scalar::<bool>().await?;
            if registered != Some(true) { return Err(abort_with(422, "Resource type is not registered")); }
            for entry in entries {
                let permission_key = entry.key();
                db::query!(
                    tx,
                    "INSERT INTO authority_permissions (boundary_key, resource_key, resource_id_kind, permission_key)
                     VALUES ({boundary_key}, {resource_key}, {id_kind}, {permission_key})
                     ON CONFLICT (boundary_key, resource_key, permission_key) DO NOTHING"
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
        tenant: AuthorizationBoundary,
        role_key: &str,
    ) -> laravel::Result<RoleId> {
        self.create_role_internal(tenant, role_key, None).await
    }

    /// An immutable type-restricted role. Inheritance must not broaden its
    /// eligible principal types; a restricted role may inherit a wider role.
    pub async fn create_role_for_types(
        &self,
        tenant: AuthorizationBoundary,
        role_key: &str,
        types: &[&str],
    ) -> laravel::Result<RoleId> {
        if types.is_empty() || types.len() > 256 {
            return Err(abort_with(422, "Invalid role entity type list"));
        }
        let mut unique = std::collections::BTreeSet::new();
        if types.iter().any(|t| !unique.insert(*t)) {
            return Err(abort_with(422, "Duplicate role entity type"));
        }
        self.create_role_internal(tenant, role_key, Some(types))
            .await
    }

    async fn create_role_internal(
        &self,
        tenant: AuthorizationBoundary,
        role_key: &str,
        types: Option<&[&str]>,
    ) -> laravel::Result<RoleId> {
        if !valid_role_key(role_key) {
            return Err(abort_with(422, "Invalid role key"));
        }
        let boundary_key = tenant.key();
        let role_key = role_key.to_owned();
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("role_created"),
                async |tx| create_role_on(tx, boundary_key, role_key, types).await,
            )
            .await
    }

    /// Read one role from the authoritative writer, scoped to the tenant.
    pub async fn find_role(
        &self,
        tenant: AuthorizationBoundary,
        role_key: &str,
    ) -> laravel::Result<Option<Role>> {
        let boundary_key = tenant.key();
        let connection = self.authority.connection(tenant)?;
        let row = connection
            .table("authority_roles")
            .filter(db::col("boundary_key").eq(boundary_key))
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
        tenant: AuthorizationBoundary,
        role: RoleId,
    ) -> laravel::Result<()> {
        let boundary_key = tenant.key();
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("role_deleted"),
                async |tx| delete_role_on(tx, boundary_key, role).await,
            )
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
        tenant: AuthorizationBoundary,
        role: RoleId,
        inherited_role: RoleId,
    ) -> laravel::Result<()> {
        if role == inherited_role {
            return Err(abort_with(422, "A role cannot inherit itself"));
        }
        let boundary_key = tenant.key();
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("role_inherited"),
                async |tx| inherit_role_on(tx, boundary_key, role, inherited_role).await,
            )
            .await
    }

    /// Remove one direct inheritance edge and rebuild the transitive closure.
    /// Other paths (for example the second half of a diamond) remain effective.
    pub async fn revoke_inherited_role(
        &self,
        tenant: AuthorizationBoundary,
        role: RoleId,
        inherited_role: RoleId,
    ) -> laravel::Result<()> {
        let boundary_key = tenant.key();
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("role_inheritance_revoked"),
                async |tx| revoke_inheritance_on(tx, boundary_key, role, inherited_role).await,
            )
            .await
    }

    /// Trusted bootstrap/maintenance operation; request-facing code must use
    /// RoleAdministration::change for administrator revalidation.
    pub async fn assign_role(
        &self,
        tenant: AuthorizationBoundary,
        principal: EntityIdentity,
        role: RoleId,
    ) -> laravel::Result<()> {
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("role_assigned"),
                async |tx| change_role(tx, tenant, principal, role, true).await,
            )
            .await
    }

    /// Trusted bootstrap/maintenance operation.
    pub async fn revoke_role(
        &self,
        tenant: AuthorizationBoundary,
        principal: EntityIdentity,
        role: RoleId,
    ) -> laravel::Result<()> {
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("role_revoked"),
                async |tx| change_role(tx, tenant, principal, role, false).await,
            )
            .await
    }

    /// Trusted bootstrap/maintenance ONLY. Never expose to an administrator
    /// request or derive the authority from ordinary role assignment.
    pub async fn grant_role_administration(
        &self,
        boundary: AuthorizationBoundary,
        actor: EntityIdentity,
        role: RoleId,
        mode: RoleAdminMode,
    ) -> laravel::Result<()> {
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("role_administration_granted"),
                async |tx| {
                    change_role_administration_on(tx, boundary, actor, role, Some(mode)).await
                },
            )
            .await
    }

    /// Trusted maintenance only. Revocation and revision commit together.
    pub async fn revoke_role_administration(
        &self,
        boundary: AuthorizationBoundary,
        actor: EntityIdentity,
        role: RoleId,
    ) -> laravel::Result<()> {
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("role_administration_revoked"),
                async |tx| change_role_administration_on(tx, boundary, actor, role, None).await,
            )
            .await
    }

    /// Declare an unordered mutually exclusive role pair. Reject the entire
    /// change if any current effective role set or role hierarchy conflicts.
    /// This is trusted policy administration, not a delegated capability.
    pub async fn exclude_roles(
        &self,
        boundary: AuthorizationBoundary,
        left: RoleId,
        right: RoleId,
    ) -> laravel::Result<()> {
        let key = boundary.key();
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("role_excluded"),
                async |tx| exclude_roles_on(tx, key, left, right).await,
            )
            .await
    }

    /// Remove an exclusion pair through trusted configuration.
    pub async fn remove_role_exclusion(
        &self,
        boundary: AuthorizationBoundary,
        left: RoleId,
        right: RoleId,
    ) -> laravel::Result<()> {
        let key = boundary.key();
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("role_exclusion_removed"),
                async |tx| remove_exclusion_on(tx, key, left, right).await,
            )
            .await
    }

    pub async fn grant_role_permission(
        &self,
        boundary: AuthorizationBoundary,
        role: RoleId,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        if self.catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }

        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("role_permission_granted"),
                async |tx| {
                    change_role_permission(tx, boundary, &self.catalog, role, ability, true).await
                },
            )
            .await
    }

    pub async fn revoke_role_permission(
        &self,
        boundary: AuthorizationBoundary,
        role: RoleId,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        if self.catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }

        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("role_permission_revoked"),
                async |tx| {
                    change_role_permission(tx, boundary, &self.catalog, role, ability, false).await
                },
            )
            .await
    }

    pub async fn grant_direct_permission(
        &self,
        tenant: AuthorizationBoundary,
        principal: EntityIdentity,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        self.set_direct_permission(tenant, principal, ability, PermissionEffect::Allow)
            .await
    }

    pub async fn deny_direct_permission(
        &self,
        tenant: AuthorizationBoundary,
        principal: EntityIdentity,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        self.set_direct_permission(tenant, principal, ability, PermissionEffect::Deny)
            .await
    }

    async fn set_direct_permission(
        &self,
        boundary: AuthorizationBoundary,
        principal: EntityIdentity,
        ability: R::Ability,
        effect: PermissionEffect,
    ) -> laravel::Result<()> {
        if self.catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }

        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("direct_permission_changed"),
                async |tx| {
                    change_direct_permission(
                        tx,
                        boundary,
                        &self.catalog,
                        principal,
                        ability,
                        Some(effect),
                    )
                    .await
                },
            )
            .await
    }

    pub async fn revoke_direct_permission(
        &self,
        boundary: AuthorizationBoundary,
        principal: EntityIdentity,
        ability: R::Ability,
    ) -> laravel::Result<()> {
        if self.catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }

        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("direct_revoked"),
                async |tx| {
                    change_direct_permission(tx, boundary, &self.catalog, principal, ability, None)
                        .await
                },
            )
            .await
    }
}

fn ordered_pair(left: RoleId, right: RoleId) -> laravel::Result<(i64, i64)> {
    if left == right {
        return Err(abort_with(422, "A role cannot conflict with itself"));
    }
    Ok((left.get().min(right.get()), left.get().max(right.get())))
}

/// Check all assignments after a hierarchy or policy change, including roles
/// that would be intrinsically contradictory even before assignment.
async fn check_all_role_conflicts(tx: &mut AnyTransaction<'_>, key: &str) -> laravel::Result<()> {
    let conflict=db::query!(tx,"SELECT EXISTS (
        SELECT 1 FROM authority_role_conflicts c
        JOIN authority_role_closure l ON l.boundary_key=c.boundary_key AND l.descendant_role_id=c.first_role_id
        JOIN authority_role_closure r ON r.boundary_key=c.boundary_key AND r.descendant_role_id=c.second_role_id
        WHERE c.boundary_key={key} AND l.ancestor_role_id=r.ancestor_role_id
        UNION ALL
        SELECT 1 FROM authority_role_conflicts c
        JOIN authority_role_closure l ON l.boundary_key=c.boundary_key AND l.descendant_role_id=c.first_role_id
        JOIN authority_principal_roles a ON a.boundary_key=c.boundary_key AND a.role_id=l.ancestor_role_id
        JOIN authority_role_closure r ON r.boundary_key=c.boundary_key AND r.descendant_role_id=c.second_role_id
        JOIN authority_principal_roles b ON b.boundary_key=c.boundary_key AND b.role_id=r.ancestor_role_id
            AND b.principal_type=a.principal_type AND b.principal_key=a.principal_key
        WHERE c.boundary_key={key})").scalar::<bool>().await?;
    if conflict != Some(false) {
        return Err(abort_with(409, "Separation of duties conflict"));
    }
    Ok(())
}

pub(crate) async fn change_role(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    principal: EntityIdentity,
    role: RoleId,
    assign: bool,
) -> laravel::Result<()> {
    let key = boundary.key();
    let principal_type = principal.entity_type();
    let principal_key = principal.id().key();
    let role_id = role.get();
    require_identity(tx, boundary, principal, Eligibility::Principal).await?;
    require_role(tx, &key, role).await?;
    if !assign {
        db::query!(
            tx,
            "DELETE FROM authority_principal_roles
            WHERE boundary_key={key} AND principal_type={principal_type}
                AND principal_key={principal_key} AND role_id={role_id}"
        )
        .statement()
        .await?;
        return Ok(());
    }
    let eligible=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_roles r
        WHERE r.boundary_key={key} AND r.id={role_id}
        AND (r.unrestricted OR EXISTS (SELECT 1 FROM authority_role_entity_types t
            WHERE t.boundary_key=r.boundary_key AND t.role_id=r.id AND t.entity_type={principal_type})))")
        .scalar::<bool>().await?;
    if eligible != Some(true) {
        return Err(abort_with(403, "Entity type is not eligible for this role"));
    }
    db::query!(
        tx,
        "INSERT INTO authority_principal_roles (boundary_key,principal_type,principal_key,role_id)
        VALUES ({key},{principal_type},{principal_key},{role_id}) ON CONFLICT DO NOTHING"
    )
    .insert()
    .await?;
    // Only the affected principal needs to be examined for assignment.
    let conflict=db::query!(tx,"WITH effective AS (
        SELECT DISTINCT c.descendant_role_id AS role_id
        FROM authority_principal_roles a JOIN authority_role_closure c
            ON c.boundary_key=a.boundary_key AND c.ancestor_role_id=a.role_id
        WHERE a.boundary_key={key} AND a.principal_type={principal_type} AND a.principal_key={principal_key}
    )
    SELECT EXISTS (SELECT 1 FROM authority_role_conflicts c
        JOIN effective l ON l.role_id=c.first_role_id JOIN effective r ON r.role_id=c.second_role_id
        WHERE c.boundary_key={key})").scalar::<bool>().await?;
    if conflict != Some(false) {
        return Err(abort_with(409, "Separation of duties conflict"));
    }
    Ok(())
}

pub(crate) async fn change_role_permission<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    catalog: &PermissionCatalog<R>,
    role: RoleId,
    ability: R::Ability,
    grant: bool,
) -> laravel::Result<()> {
    let permission_key = catalog
        .key_for(ability)
        .ok_or_else(|| abort_with(422, "Ability has no registered permission key"))?;
    let key = boundary.key();
    require_role(tx, &key, role).await?;
    let permission_id = permission_id(tx, &key, catalog.resource_key(), permission_key).await?;
    let role_id = role.get();
    if grant {
        db::query!(
            tx,
            "INSERT INTO authority_role_permissions (boundary_key,role_id,permission_id)
            VALUES ({key},{role_id},{permission_id}) ON CONFLICT DO NOTHING"
        )
        .insert()
        .await?;
    } else {
        db::query!(
            tx,
            "DELETE FROM authority_role_permissions
            WHERE boundary_key={key} AND role_id={role_id} AND permission_id={permission_id}"
        )
        .statement()
        .await?;
    }
    Ok(())
}

pub(crate) async fn change_direct_permission<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    catalog: &PermissionCatalog<R>,
    principal: EntityIdentity,
    ability: R::Ability,
    effect: Option<PermissionEffect>,
) -> laravel::Result<()> {
    let permission_key = catalog
        .key_for(ability)
        .ok_or_else(|| abort_with(422, "Ability has no registered permission key"))?;
    let key = boundary.key();
    require_identity(tx, boundary, principal, Eligibility::Principal).await?;
    let permission_id = permission_id(tx, &key, catalog.resource_key(), permission_key).await?;
    let principal_type = principal.entity_type();
    let principal_key = principal.id().key();
    if let Some(effect) = effect {
        let effect = match effect {
            PermissionEffect::Allow => 1_i16,
            PermissionEffect::Deny => 2_i16,
        };
        db::query!(
            tx,
            "INSERT INTO authority_principal_permissions
            (boundary_key,principal_type,principal_key,permission_id,effect)
            VALUES ({key},{principal_type},{principal_key},{permission_id},{effect})
            ON CONFLICT (boundary_key,principal_type,principal_key,permission_id)
            DO UPDATE SET effect=EXCLUDED.effect"
        )
        .insert()
        .await?;
    } else {
        db::query!(
            tx,
            "DELETE FROM authority_principal_permissions
            WHERE boundary_key={key} AND principal_type={principal_type}
                AND principal_key={principal_key} AND permission_id={permission_id}"
        )
        .statement()
        .await?;
    }
    Ok(())
}

pub(crate) async fn create_role_on(
    tx: &mut AnyTransaction<'_>,
    boundary_key: String,
    role_key: String,
    types: Option<&[&str]>,
) -> laravel::Result<RoleId> {
    let unrestricted = types.is_none();
    if !valid_role_key(&role_key)
        || types.is_some_and(|t| {
            t.is_empty()
                || t.len() > 256
                || t.iter().collect::<std::collections::BTreeSet<_>>().len() != t.len()
        })
    {
        return Err(abort_with(422, "Invalid role definition"));
    }

    let row = db::query!(
        tx,
        "INSERT INTO authority_roles (boundary_key, role_key, unrestricted)
                 VALUES ({boundary_key}, {role_key}, {unrestricted})
                 RETURNING id, role_key"
    )
    .insert_returning_as::<RoleRow>()
    .await?
    .ok_or_else(|| abort_with(500, "Role insert returned no ID"))?;
    let role_id = row.id;
    if let Some(types) = types {
        for entity_type in types {
            let entity_type = *entity_type;
            let added=db::query!(tx, "INSERT INTO authority_role_entity_types (boundary_key,role_id,entity_type)
                        SELECT {boundary_key},{role_id},{entity_type}
                        WHERE EXISTS (SELECT 1 FROM authority_entity_types WHERE boundary_key={boundary_key}
                           AND entity_type={entity_type} AND principal)
                        RETURNING role_id").scalar::<i64>().await?;
            if added != Some(role_id) {
                return Err(abort_with(422, "Role type is not an eligible principal"));
            }
        }
    }
    db::query!(
        tx,
        "INSERT INTO authority_role_closure
                    (boundary_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
                 VALUES ({boundary_key}, {role_id}, {role_id}, 0, 0)"
    )
    .insert()
    .await?;
    Ok(RoleId(role_id))
}

pub(crate) async fn delete_role_on(
    tx: &mut AnyTransaction<'_>,
    boundary_key: String,
    role: RoleId,
) -> laravel::Result<()> {
    let role_id = role.get();

    require_role(tx, &boundary_key, role).await?;
    db::query!(
        tx,
        "DELETE FROM authority_roles WHERE boundary_key = {boundary_key} AND id = {role_id}"
    )
    .statement()
    .await?;
    rebuild_role_closure(tx, &boundary_key).await?;
    Ok(())
}

pub(crate) async fn inherit_role_on(
    tx: &mut AnyTransaction<'_>,
    boundary_key: String,
    role: RoleId,
    inherited_role: RoleId,
) -> laravel::Result<()> {
    if role == inherited_role {
        return Err(abort_with(422, "A role cannot inherit itself"));
    }
    let role_id = role.get();
    let inherited_role_id = inherited_role.get();

    require_role(tx, &boundary_key, role).await?;
    require_role(tx, &boundary_key, inherited_role).await?;

    let compatible = db::query!(
        tx,
        "SELECT EXISTS (
                SELECT 1 FROM authority_roles parent CROSS JOIN authority_roles child
                WHERE parent.boundary_key={boundary_key} AND child.boundary_key={boundary_key}
                  AND parent.id={role_id} AND child.id={inherited_role_id}
                  AND (child.unrestricted OR (NOT parent.unrestricted AND NOT EXISTS (
                     SELECT 1 FROM authority_role_entity_types p
                     WHERE p.boundary_key={boundary_key} AND p.role_id={role_id}
                     AND NOT EXISTS (SELECT 1 FROM authority_role_entity_types c
                       WHERE c.boundary_key={boundary_key} AND c.role_id={inherited_role_id}
                         AND c.entity_type=p.entity_type)
                  ))) )"
    )
    .scalar::<bool>()
    .await?;
    if compatible != Some(true) {
        return Err(abort_with(
            422,
            "Inherited role restricts eligible entity types",
        ));
    }

    let would_cycle = db::query!(
        tx,
        "SELECT EXISTS (
                    SELECT 1 FROM authority_role_closure
                    WHERE boundary_key = {boundary_key}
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
                 WHERE ancestors.boundary_key = {boundary_key}
                   AND ancestors.descendant_role_id = {role_id}
                   AND descendants.boundary_key = {boundary_key}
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
                    (boundary_key, role_id, inherited_role_id)
                 VALUES ({boundary_key}, {role_id}, {inherited_role_id})
                 ON CONFLICT DO NOTHING"
    )
    .insert()
    .await?;

    db::query!(
        tx,
        "INSERT INTO authority_role_closure
                    (boundary_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
                 SELECT {boundary_key}, ancestors.ancestor_role_id,
                        descendants.descendant_role_id,
                        (ancestors.min_depth + 1 + descendants.min_depth)::SMALLINT,
                        (ancestors.max_depth + 1 + descendants.max_depth)::SMALLINT
                 FROM authority_role_closure ancestors
                 CROSS JOIN authority_role_closure descendants
                 WHERE ancestors.boundary_key = {boundary_key}
                   AND ancestors.descendant_role_id = {role_id}
                   AND descendants.boundary_key = {boundary_key}
                   AND descendants.ancestor_role_id = {inherited_role_id}
                 ON CONFLICT (boundary_key, ancestor_role_id, descendant_role_id)
                 DO UPDATE SET
                    min_depth = LEAST(authority_role_closure.min_depth, EXCLUDED.min_depth),
                    max_depth = GREATEST(authority_role_closure.max_depth, EXCLUDED.max_depth)"
    )
    .insert()
    .await?;
    check_all_role_conflicts(tx, &boundary_key).await
}

pub(crate) async fn revoke_inheritance_on(
    tx: &mut AnyTransaction<'_>,
    boundary_key: String,
    role: RoleId,
    inherited_role: RoleId,
) -> laravel::Result<()> {
    let role_id = role.get();
    let inherited_role_id = inherited_role.get();

    require_role(tx, &boundary_key, role).await?;
    require_role(tx, &boundary_key, inherited_role).await?;
    db::query!(
        tx,
        "DELETE FROM authority_role_inheritance
                 WHERE boundary_key = {boundary_key}
                   AND role_id = {role_id}
                   AND inherited_role_id = {inherited_role_id}"
    )
    .statement()
    .await?;
    rebuild_role_closure(tx, &boundary_key).await?;
    Ok(())
}

pub(crate) async fn exclude_roles_on(
    tx: &mut AnyTransaction<'_>,
    key: String,
    left: RoleId,
    right: RoleId,
) -> laravel::Result<()> {
    let (first, second) = ordered_pair(left, right)?;

    require_role(tx, &key, left).await?;
    require_role(tx, &key, right).await?;
    db::query!(
        tx,
        "INSERT INTO authority_role_conflicts (boundary_key,first_role_id,second_role_id)
                VALUES ({key},{first},{second}) ON CONFLICT DO NOTHING"
    )
    .insert()
    .await?;
    check_all_role_conflicts(tx, &key).await
}

pub(crate) async fn remove_exclusion_on(
    tx: &mut AnyTransaction<'_>,
    key: String,
    left: RoleId,
    right: RoleId,
) -> laravel::Result<()> {
    let (first, second) = ordered_pair(left, right)?;

    require_role(tx, &key, left).await?;
    require_role(tx, &key, right).await?;
    db::query!(
        tx,
        "DELETE FROM authority_role_conflicts
                WHERE boundary_key={key} AND first_role_id={first} AND second_role_id={second}"
    )
    .statement()
    .await?;
    Ok(())
}

// One shared native executor for trusted bootstrap and protected provisioning.
pub(crate) async fn change_role_administration_on(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    actor: EntityIdentity,
    role: RoleId,
    mode: Option<RoleAdminMode>,
) -> laravel::Result<()> {
    require_identity(tx, boundary, actor, Eligibility::Actor).await?;
    let key = boundary.key();
    require_role(tx, &key, role).await?;
    let principal_type = actor.entity_type();
    let principal_key = actor.id().key();
    let role_id = role.get();
    if let Some(mode) = mode {
        let mode = mode.code();
        db::query!(tx,"INSERT INTO authority_role_administrators (boundary_key,principal_type,principal_key,role_id,mode)
            VALUES ({key},{principal_type},{principal_key},{role_id},{mode})
            ON CONFLICT (boundary_key,principal_type,principal_key,role_id) DO UPDATE SET mode=EXCLUDED.mode").insert().await?;
    } else {
        db::query!(tx,"DELETE FROM authority_role_administrators WHERE boundary_key={key} AND principal_type={principal_type}
            AND principal_key={principal_key} AND role_id={role_id}").statement().await?;
    }
    Ok(())
}
