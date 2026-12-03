//! Tenant-scoped role and direct-permission administration.
use crate::RevisionStore;
use authority_core::{
    Identifier, PermissionCatalog, PermissionEffect, PrincipalId, Resource, TenantId,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};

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
    .unwrap_or(false);
    if !exists {
        return Err(abort_with(404, "Role not found in tenant"));
    }
    Ok(())
}

async fn permission_id(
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
            Ok(RoleId(row.id))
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
