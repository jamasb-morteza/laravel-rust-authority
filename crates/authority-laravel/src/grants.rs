//! Trusted resource-specific grants. Authorization remains in the SQL compiler.
use crate::{
    Authority, RelationshipSubject, VersionedPolicy, lower,
    mutation::execute_select,
    rbac::permission_id,
    relationships::{id_parts, valid_relation},
    revision::{Eligibility, current_revision, require_identity},
    value_expr,
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, EntityIdentity, Identifier, PermissionCatalog,
    PermissionEffect, Resource, ResourceId,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col},
    time::Timestamp,
};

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
        self.issue_root(tenant, target, ability, subject, terms, DelegationDepth(0))
            .await
    }

    /// Trusted provisioning: explicitly grant bounded delegation authority.
    /// Root must be a finite direct Allow to an eligible actor. Ordinary grants
    /// are non-delegable; the capability is not implied by resource access.
    pub async fn issue_delegable(
        &self,
        boundary: AuthorizationBoundary,
        target: ResourceId<R>,
        ability: R::Ability,
        recipient: EntityIdentity,
        terms: GrantTerms,
        depth: DelegationDepth,
    ) -> laravel::Result<GrantId> {
        if depth.0 == 0 || !self.catalog.delegation_for(ability) {
            return Err(abort_with(
                422,
                "Delegation requires explicit ability opt-in and positive depth",
            ));
        }
        self.issue_root(
            boundary,
            target,
            ability,
            RelationshipSubject::principal(recipient),
            terms,
            depth,
        )
        .await
    }

    async fn issue_root(
        &self,
        boundary: AuthorizationBoundary,
        target: ResourceId<R>,
        ability: R::Ability,
        subject: RelationshipSubject,
        terms: GrantTerms,
        depth: DelegationDepth,
    ) -> laravel::Result<GrantId> {
        if self.catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }

        let request = RootGrant {
            target,
            ability,
            subject,
            terms,
            depth,
        };
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::maintenance("grant_issued"),
                async |tx| issue_root(tx, boundary, &self.catalog, request).await,
            )
            .await
    }

    /// Irreversible soft revocation. Scoped by tenant and resource namespace.
    /// Unknown/already revoked grants return an error and roll back the revision.
    pub async fn revoke(&self, tenant: AuthorizationBoundary, id: GrantId) -> laravel::Result<()> {
        self.authority
            .revisions()
            .mutate_recorded(
                tenant,
                crate::audit::AuditMeta::maintenance("grant_revoked"),
                async |tx| revoke_grant(tx, tenant, self.catalog.resource_key(), id).await,
            )
            .await
    }
}

/// Maximum number of remaining child edges, never an unbounded chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationDepth(i16);
impl DelegationDepth {
    pub fn new(depth: u8) -> Option<Self> {
        (depth <= 4).then_some(Self(i16::from(depth)))
    }
    pub const fn get(self) -> i16 {
        self.0
    }
}

/// Exact resource and recipient; ability is the owning versioned policy's
/// ability. A child always grants Allow, starts now, and has finite expiry.
pub struct DelegationRequest<R: Resource> {
    pub parent: GrantId,
    pub target: ResourceId<R>,
    pub recipient: EntityIdentity,
    pub expires_at: Timestamp,
    pub remaining: DelegationDepth,
}

pub(crate) struct RootGrant<R: Resource> {
    pub(crate) target: ResourceId<R>,
    pub(crate) ability: R::Ability,
    pub(crate) subject: RelationshipSubject,
    pub(crate) terms: GrantTerms,
    pub(crate) depth: DelegationDepth,
}

pub(crate) async fn issue_root<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    tenant: AuthorizationBoundary,
    catalog: &PermissionCatalog<R>,
    request: RootGrant<R>,
) -> laravel::Result<GrantId> {
    let RootGrant {
        target,
        ability,
        subject,
        terms,
        depth,
    } = request;
    let remaining_depth = depth.0;
    let permission_key = catalog
        .key_for(ability)
        .filter(|_| catalog.grants_for(ability))
        .ok_or_else(|| abort_with(422, "Resource grants not enabled for ability"))?;
    let (identity, subject_relation, position) = subject.parts();
    if subject_relation.is_some_and(|r| !valid_relation(r)) {
        return Err(abort_with(422, "Invalid grant userset"));
    }
    let subject_type = identity.entity_type();
    let subject_key = identity.id().key();
    let (object_id_bigint, object_id_uuid) = id_parts(target.value().as_value())?;
    let boundary_key = tenant.key();
    let resource_key = catalog.resource_key();
    let effect = match terms.effect {
        PermissionEffect::Allow => 1_i16,
        PermissionEffect::Deny => 2_i16,
    };
    let GrantTerms {
        starts_at,
        expires_at,
        ..
    } = terms;
    require_identity(tx, tenant, identity, position).await?;
    let target_key = target.value().revision_key();
    let retired=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_identity_lifecycle
        WHERE boundary_key={boundary_key} AND entity_type={resource_key} AND entity_key={target_key} AND state=3)").scalar::<bool>().await?;
    if retired != Some(false) {
        return Err(abort_with(403, "Grant target retired"));
    }

    if remaining_depth > 0 {
        if subject_relation.is_some() || effect != 1 || expires_at.is_none() {
            return Err(abort_with(
                422,
                "Delegation requires a finite direct Allow grant",
            ));
        }
        require_identity(tx, tenant, identity, Eligibility::Delegator).await?;
        require_identity(tx, tenant, identity, Eligibility::DelegationRecipient).await?;
    }
    let permission_id = permission_id(tx, &boundary_key, resource_key, permission_key).await?;
    let row = db::query!(tx,
                "INSERT INTO authority_resource_grants (
                    boundary_key, permission_id, object_id_bigint, object_id_uuid,
                    subject_type, subject_key, subject_relation, effect, starts_at, expires_at, remaining_depth)
                 SELECT {boundary_key}, {permission_id}, {object_id_bigint}, {object_id_uuid},
                    {subject_type}, {subject_key}, {subject_relation}, {effect},
                    COALESCE({starts_at}::timestamptz, statement_timestamp()), {expires_at}::timestamptz, {remaining_depth}
                 WHERE {expires_at}::timestamptz IS NULL OR
                    ({expires_at}::timestamptz > statement_timestamp() AND
                     {expires_at}::timestamptz > COALESCE({starts_at}::timestamptz, statement_timestamp()))
                 RETURNING id")
                .insert_returning_as::<InsertedGrant>().await?
                .ok_or_else(|| abort_with(422, "Invalid or expired grant validity window"))?;
    Ok(GrantId(row.id))
}

pub(crate) async fn revoke_grant(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    resource_key: &str,
    id: GrantId,
) -> laravel::Result<()> {
    let boundary_key = boundary.key();
    let id = id.get();
    let revoked = db::query!(
        tx,
        "WITH RECURSIVE affected(id) AS (
        SELECT g.id FROM authority_resource_grants g
        JOIN authority_permissions p ON p.boundary_key=g.boundary_key AND p.id=g.permission_id
        WHERE g.boundary_key={boundary_key} AND g.id={id} AND g.revoked_at IS NULL
            AND p.resource_key={resource_key} AND p.permission_key NOT LIKE 'dynamic.%'
        UNION
        SELECT g.id FROM authority_resource_grants g JOIN affected a ON g.parent_grant_id=a.id
        WHERE g.boundary_key={boundary_key}
    ) UPDATE authority_resource_grants g SET revoked_at=statement_timestamp()
       WHERE g.boundary_key={boundary_key} AND g.revoked_at IS NULL
         AND g.id IN (SELECT id FROM affected) RETURNING g.id"
    )
    .select()
    .await?;
    if revoked.is_empty() {
        return Err(abort_with(404, "Active grant not found"));
    }
    Ok(())
}

impl<R: Resource> VersionedPolicy<R> {
    /// Issue one attenuated child of an active explicitly delegable grant.
    /// The host verifies current identities, actual resource ownership/scope
    /// and independence of the recipient, on the same writer transaction.
    /// Existing descendants depend on the explicit parent grant chain, not
    /// a cached decision. A policy publication revokes all descendants.
    pub async fn delegate_grant<F>(
        &self,
        context: &AuthorizationContext,
        request: DelegationRequest<R>,
        verify: F,
    ) -> laravel::Result<GrantId>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &DelegationRequest<R>,
        ) -> laravel::Result<bool>,
    {
        let authority = self.authority();
        authority.validate_context(context)?;
        let boundary = context.boundary();
        let actor = context.actor();
        if request.recipient.boundary() != boundary
            || request.recipient == actor
            || request.recipient == context.principal()
        {
            return Err(abort_with(403, "Invalid delegation recipient"));
        }
        let permission_key = self
            .permission_catalog()
            .filter(|catalog| catalog.delegation_for(self.ability()))
            .and_then(|catalog| catalog.key_for(self.ability()))
            .ok_or_else(|| abort_with(422, "Delegation requires a delegation-enabled policy"))?;
        let key = boundary.key();
        let version = self.version();
        let plan = self.bind(context)?;
        let connection = authority.connection(boundary)?;
        authority.revisions().mutate_recorded(boundary, crate::audit::AuditMeta::guarded("grant_delegated", actor, Some((R::AUTHORITY_KEY,request.target.value().revision_key()))),async |tx| {
            let revision=current_revision(tx,boundary,version).await?;
            require_identity(tx,boundary,actor,Eligibility::Delegator).await?;
            require_identity(tx,boundary,request.recipient,Eligibility::DelegationRecipient).await?;
            let remaining=request.remaining.0;
            if remaining>0 {
                require_identity(tx,boundary,request.recipient,Eligibility::Delegator).await?;
            }
            if !verify(tx,context,&request).await? {
                return Err(abort_with(403,"Delegation denied"));
            }
            let authorized=connection.table(R::TABLE)
                .filter(col(R::ID_FIELD).eq(value_expr(request.target.value().as_value())))
                .filter(lower(&connection,plan.predicate()) & self.fence(&connection,context,revision))
                .select([R::ID_FIELD]);
            // Same native compiler and transaction as protected mutations.
            // Re-evaluate after a row lock wait, including active Deny rules.
            if execute_select(tx,&authorized.clone().lock_for_update().to_sql()?).await?.len()!=1 ||
                execute_select(tx,&authorized.clone().to_sql()?).await?.len()!=1 {
                return Err(abort_with(403,"Delegator has no current resource access"));
            }
            let (target_bigint,target_uuid)=id_parts(request.target.value().as_value())?;
            let permission_id=permission_id(tx,&key,R::AUTHORITY_KEY,permission_key).await?;
            let parent=request.parent.get();
            let parent_scope=connection.table("authority_resource_grants")
                .filter(col("boundary_key").eq(key.as_str()))
                .filter(col("id").eq(parent))
                .filter(col("parent_grant_id").is_null() | valid_delegation_chain())
                .select(["id"]).to_sql()?;
            if execute_select(tx,&parent_scope).await?.len()!=1 {
                return Err(abort_with(403,"Parent delegation chain is not currently valid"));
            }

            let issuer_type=actor.entity_type();
            let issuer_key=actor.id().key();
            let subject_type=request.recipient.entity_type();
            let subject_key=request.recipient.id().key();
            let expiry=request.expires_at;
            // Parent scope, issuer, validity and budget must all match at
            // INSERT. Immutable ancestry cannot be repointed. Reject returning
            // a grant to any ancestor principal, even with a smaller budget.
            let row=db::query!(tx,"WITH RECURSIVE chain AS (
                SELECT id,parent_grant_id,subject_type,subject_key,depth,revoked_at,starts_at,expires_at
                FROM authority_resource_grants WHERE boundary_key={key} AND id={parent}
                UNION ALL
                SELECT g.id,g.parent_grant_id,g.subject_type,g.subject_key,g.depth,g.revoked_at,g.starts_at,g.expires_at
                FROM authority_resource_grants g JOIN chain c ON g.id=c.parent_grant_id
                WHERE g.boundary_key={key}
            ) INSERT INTO authority_resource_grants (
                boundary_key,permission_id,object_id_bigint,object_id_uuid,subject_type,subject_key,
                effect,starts_at,expires_at,parent_grant_id,issuer_type,issuer_key,depth,remaining_depth)
              SELECT g.boundary_key,g.permission_id,g.object_id_bigint,g.object_id_uuid,
                {subject_type},{subject_key},1,statement_timestamp(),{expiry},g.id,
                {issuer_type},{issuer_key},g.depth+1,{remaining}
              FROM authority_resource_grants g
              WHERE g.boundary_key={key} AND g.id={parent} AND g.permission_id={permission_id}
                AND g.object_id_bigint IS NOT DISTINCT FROM {target_bigint}
                AND g.object_id_uuid IS NOT DISTINCT FROM {target_uuid}
                AND g.subject_type={issuer_type} AND g.subject_key={issuer_key}
                AND g.subject_relation IS NULL AND g.effect=1
                AND g.remaining_depth>{remaining} AND g.depth<4
                AND g.revoked_at IS NULL AND g.starts_at<=statement_timestamp()
                AND {expiry}>statement_timestamp() AND {expiry}<=g.expires_at
                AND (SELECT COUNT(*) FROM chain)=g.depth+1
                AND NOT EXISTS (SELECT 1 FROM chain WHERE revoked_at IS NOT NULL
                    OR starts_at>statement_timestamp() OR expires_at IS NULL OR expires_at<{expiry}
                    OR (subject_type={subject_type} AND subject_key={subject_key}))
              RETURNING id").insert_returning_as::<InsertedGrant>().await?
                .ok_or_else(||abort_with(403,"Parent grant does not authorize delegation"))?;
            let child_scope=connection.table("authority_resource_grants")
                .filter(col("boundary_key").eq(key.as_str()))
                .filter(col("id").eq(row.id))
                .filter(valid_delegation_chain())
                .select(["id"]).to_sql()?;
            if execute_select(tx,&child_scope).await?.len()!=1 ||
                execute_select(tx,&authorized.to_sql()?).await?.len()!=1 {
                return Err(abort_with(403,"Delegation authority changed"));
            }
            Ok(GrantId(row.id))
        }).await
    }
}

/// Fixed, correlated PostgreSQL predicate. The recursive part follows only
/// the at-most-four immutable ancestor edges of this grant, not the domain
/// graph. It verifies the complete chain and live Deny facts for every issuer.
/// No caller SQL, interpolated values or final authorization decisions.
pub(crate) fn valid_delegation_chain() -> db::Condition {
    db::raw!("EXISTS (
        WITH RECURSIVE ancestor_chain AS (
            SELECT p.* FROM authority_resource_grants p
            WHERE p.boundary_key=authority_resource_grants.boundary_key
              AND p.id=authority_resource_grants.parent_grant_id
              AND p.permission_id=authority_resource_grants.permission_id
              AND p.object_id_bigint IS NOT DISTINCT FROM authority_resource_grants.object_id_bigint
              AND p.object_id_uuid IS NOT DISTINCT FROM authority_resource_grants.object_id_uuid
              AND p.subject_type=authority_resource_grants.issuer_type
              AND p.subject_key=authority_resource_grants.issuer_key
              AND p.depth=authority_resource_grants.depth-1
              AND p.remaining_depth>authority_resource_grants.remaining_depth
              AND p.expires_at>=authority_resource_grants.expires_at
              AND p.starts_at<=authority_resource_grants.starts_at
            UNION ALL
            SELECT p.* FROM authority_resource_grants p
            JOIN ancestor_chain c ON p.boundary_key=c.boundary_key AND p.id=c.parent_grant_id
            WHERE p.permission_id=c.permission_id
              AND p.object_id_bigint IS NOT DISTINCT FROM c.object_id_bigint
              AND p.object_id_uuid IS NOT DISTINCT FROM c.object_id_uuid
              AND p.subject_type=c.issuer_type AND p.subject_key=c.issuer_key
              AND p.depth=c.depth-1 AND p.remaining_depth>c.remaining_depth
              AND p.expires_at>=c.expires_at AND p.starts_at<=c.starts_at
        )
        SELECT 1
        WHERE authority_resource_grants.depth BETWEEN 1 AND 4
          AND (SELECT COUNT(*) FROM ancestor_chain)=authority_resource_grants.depth
          AND EXISTS (SELECT 1 FROM ancestor_chain c WHERE c.depth=0 AND c.parent_grant_id IS NULL)
          AND NOT EXISTS (
            SELECT 1 FROM ancestor_chain c
            WHERE c.revoked_at IS NOT NULL OR c.effect<>1 OR c.subject_relation IS NOT NULL
              OR c.starts_at>statement_timestamp()
              OR c.expires_at IS NULL OR c.expires_at<=statement_timestamp()
              OR NOT EXISTS (
                SELECT 1 FROM authority_entity_types t
                WHERE t.boundary_key=c.boundary_key AND t.entity_type=c.subject_type
                  AND t.id_kind=c.subject_id_kind AND t.actor AND t.principal AND t.delegator AND t.delegation_recipient
              )
              OR NOT EXISTS (
                SELECT 1 FROM authority_identity_lifecycle l
                WHERE l.boundary_key=c.boundary_key AND l.entity_type=c.subject_type
                    AND l.entity_key=c.subject_key AND l.state=1
              )
              OR EXISTS (
                SELECT 1 FROM authority_principal_permissions d
                WHERE d.boundary_key=c.boundary_key AND d.permission_id=c.permission_id
                  AND d.principal_type=c.subject_type AND d.principal_key=c.subject_key AND d.effect=2
              )
              OR EXISTS (
                SELECT 1 FROM authority_resource_grants d
                WHERE d.boundary_key=c.boundary_key AND d.permission_id=c.permission_id
                  AND d.object_id_bigint IS NOT DISTINCT FROM c.object_id_bigint
                  AND d.object_id_uuid IS NOT DISTINCT FROM c.object_id_uuid
                  AND d.effect=2 AND d.revoked_at IS NULL
                  AND d.starts_at<=statement_timestamp()
                  AND (d.expires_at IS NULL OR d.expires_at>statement_timestamp())
                  AND (
                    (d.subject_relation IS NULL AND d.subject_type=c.subject_type AND d.subject_key=c.subject_key)
                    OR EXISTS (
                        SELECT 1 FROM authority_relationship_tuples t
                        WHERE t.boundary_key=c.boundary_key AND t.subject_type=c.subject_type
                          AND t.subject_key=c.subject_key AND t.subject_relation IS NULL
                          AND (
                            (t.object_type=d.subject_type AND t.object_key=d.subject_key AND t.relation_key=d.subject_relation)
                            OR EXISTS (
                                SELECT 1 FROM authority_relationship_closure rel
                                WHERE rel.boundary_key=c.boundary_key
                                  AND rel.source_type=t.object_type AND rel.source_key=t.object_key
                                  AND rel.source_relation=t.relation_key
                                  AND rel.target_type=d.subject_type AND rel.target_key=d.subject_key
                                  AND rel.target_relation=d.subject_relation
                            )
                          )
                    )
                  )
              )
          )
    )").into()
}
