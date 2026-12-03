//! Trusted resource-specific grants. Authorization remains in the SQL compiler.
use crate::{
    Authority, RelationshipSubject,
    rbac::permission_id,
    relationships::{id_parts, valid_relation},
    revision::require_identity,
};
use authority_core::{
    AuthorizationBoundary, Identifier, PermissionCatalog, PermissionEffect, Resource, ResourceId,
};
use laravel::{abort_with, db, time::Timestamp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantId(i64);
impl GrantId {
    pub fn from_raw(id: i64) -> Option<Self> {
        (id > 0).then_some(Self(id))
    }
    pub fn get(self) -> i64 {
        self.0
    }
}

/// Half-open validity window [starts_at, expires_at). None starts now / never expires.
#[derive(Debug, Clone, Copy)]
pub struct GrantTerms {
    pub effect: PermissionEffect,
    pub starts_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
}
impl GrantTerms {
    pub const fn allow() -> Self {
        Self {
            effect: PermissionEffect::Allow,
            starts_at: None,
            expires_at: None,
        }
    }
    pub const fn deny() -> Self {
        Self {
            effect: PermissionEffect::Deny,
            starts_at: None,
            expires_at: None,
        }
    }
}

#[derive(db::FromRow)]
struct InsertedGrant {
    id: i64,
}

/// The host must authorize the administrator, validate actual target ownership,
/// principal membership, permitted userset semantics and resource lifecycle.
/// A typed ID is not a proof of ownership. Never expose this as raw HTTP CRUD.
pub struct GrantStore<R: Resource> {
    authority: Authority,
    catalog: PermissionCatalog<R>,
}
impl<R: Resource> GrantStore<R> {
    pub fn new(authority: Authority, catalog: PermissionCatalog<R>) -> Self {
        Self { authority, catalog }
    }

    /// Issue a distinct immutable grant. Multiple grants may overlap; Deny wins.
    /// No implicit delegation or grant-administration rights are conferred.
    pub async fn issue(
        &self,
        tenant: AuthorizationBoundary,
        target: ResourceId<R>,
        ability: R::Ability,
        subject: RelationshipSubject,
        terms: GrantTerms,
    ) -> laravel::Result<GrantId> {
        let permission_key = self
            .catalog
            .key_for(ability)
            .filter(|_| self.catalog.grants_for(ability))
            .ok_or_else(|| abort_with(422, "Resource grants not enabled for ability"))?;
        let (identity, subject_relation, position) = subject.parts();
        if subject_relation.is_some_and(|r| !valid_relation(r)) {
            return Err(abort_with(422, "Invalid grant userset"));
        }
        let subject_type = identity.entity_type();
        let subject_key = identity.id().key();
        let (object_id_bigint, object_id_uuid) = id_parts(target.value().as_value())?;
        let boundary_key = tenant.key();
        let resource_key = self.catalog.resource_key();
        let effect = match terms.effect {
            PermissionEffect::Allow => 1_i16,
            PermissionEffect::Deny => 2_i16,
        };
        let GrantTerms {
            starts_at,
            expires_at,
            ..
        } = terms;
        self.authority.revisions().mutate(tenant, async |tx| {
            require_identity(tx, tenant, identity, position).await?;
            let permission_id = permission_id(tx, &boundary_key, resource_key, permission_key).await?;
            let row = db::query!(tx,
                "INSERT INTO authority_resource_grants (
                    boundary_key, permission_id, object_id_bigint, object_id_uuid,
                    subject_type, subject_key, subject_relation, effect, starts_at, expires_at)
                 SELECT {boundary_key}, {permission_id}, {object_id_bigint}, {object_id_uuid},
                    {subject_type}, {subject_key}, {subject_relation}, {effect},
                    COALESCE({starts_at}::timestamptz, statement_timestamp()), {expires_at}::timestamptz
                 WHERE {expires_at}::timestamptz IS NULL OR
                    ({expires_at}::timestamptz > statement_timestamp() AND
                     {expires_at}::timestamptz > COALESCE({starts_at}::timestamptz, statement_timestamp()))
                 RETURNING id")
                .insert_returning_as::<InsertedGrant>().await?
                .ok_or_else(|| abort_with(422, "Invalid or expired grant validity window"))?;
            Ok(GrantId(row.id))
        }).await
    }

    /// Irreversible soft revocation. Scoped by tenant and resource namespace.
    /// Unknown/already revoked grants return an error and roll back the revision.
    pub async fn revoke(&self, tenant: AuthorizationBoundary, id: GrantId) -> laravel::Result<()> {
        let boundary_key = tenant.key();
        let resource_key = self.catalog.resource_key();
        let id = id.get();
        self.authority
            .revisions()
            .mutate(tenant, async |tx| {
                let revoked = db::query!(
                    tx,
                    "UPDATE authority_resource_grants g SET revoked_at = statement_timestamp()
                 WHERE g.boundary_key = {boundary_key} AND g.id = {id} AND g.revoked_at IS NULL
                   AND EXISTS (SELECT 1 FROM authority_permissions p
                       WHERE p.boundary_key = g.boundary_key AND p.id = g.permission_id
                         AND p.resource_key = {resource_key})
                 RETURNING g.id"
                )
                .scalar::<i64>()
                .await?;
                if revoked.is_none() {
                    return Err(abort_with(404, "Active grant not found"));
                }
                Ok(())
            })
            .await
    }
}
