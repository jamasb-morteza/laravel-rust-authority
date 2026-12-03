//! Guarded changes to authorization facts. Uses a separately configured native
//! versioned administrative policy, the same writer and the same store internals.
use crate::{
    DelegationDepth, GrantId, GrantTerms, RelationshipSubject, RoleId, VersionedPolicy,
    grants::{RootGrant, issue_root, revoke_grant},
    lower,
    mutation::execute_select,
    rbac::{change_direct_permission, change_role_permission},
    relationships::change_relationship,
    revision::{Eligibility, current_revision, require_identity},
    value_expr,
};
use authority_core::{
    AuthorizationContext, EntityIdentity, Identifier, PermissionCatalog, PermissionEffect,
    Resource, ResourceId,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col},
};

/// The exact command effect a trusted administrative policy may authorize.
/// Commands distinguish Allow, Deny and revocation. Allow may replace an
/// existing Deny; the host verifier must authorize that escalation explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactAdminAction {
    DirectAllow,
    DirectDeny,
    DirectRevoke,
    RolePermissionGrant,
    RolePermissionRevoke,
    RelationshipGrant,
    RelationshipRevoke,
    GrantAllow,
    GrantDeny,
    GrantRevoke,
}

impl FactAdminAction {
    fn audit_key(self) -> &'static str {
        match self {
            Self::DirectAllow => "direct_allowed",
            Self::DirectDeny => "direct_denied",
            Self::DirectRevoke => "direct_revoked",
            Self::RolePermissionGrant => "role_permission_granted",
            Self::RolePermissionRevoke => "role_permission_revoked",
            Self::RelationshipGrant => "relationship_granted",
            Self::RelationshipRevoke => "relationship_revoked",
            Self::GrantAllow => "grant_allowed",
            Self::GrantDeny => "grant_denied",
            Self::GrantRevoke => "grant_revoked",
        }
    }
}

/// A typed, bounded authorization fact change. No SQL or arbitrary mutation
/// closure supplied by the requester. Grant issuance is non-delegable.
pub enum FactChange<R: Resource> {
    DirectPermission {
        principal: EntityIdentity,
        ability: R::Ability,
        effect: Option<PermissionEffect>,
    },
    RolePermission {
        role: RoleId,
        ability: R::Ability,
        grant: bool,
    },
    Relationship {
        subject: RelationshipSubject,
        relation: &'static str,
        object: EntityIdentity,
        grant: bool,
    },
    IssueGrant {
        target: ResourceId<R>,
        ability: R::Ability,
        subject: RelationshipSubject,
        terms: GrantTerms,
    },
    RevokeGrant {
        id: GrantId,
    },
}
impl<R: Resource> Copy for FactChange<R> {}
impl<R: Resource> Clone for FactChange<R> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource> FactChange<R> {
    pub fn action(&self) -> FactAdminAction {
        use FactAdminAction::*;
        match self {
            Self::DirectPermission {
                effect: Some(PermissionEffect::Allow),
                ..
            } => DirectAllow,
            Self::DirectPermission {
                effect: Some(PermissionEffect::Deny),
                ..
            } => DirectDeny,
            Self::DirectPermission { effect: None, .. } => DirectRevoke,
            Self::RolePermission { grant: true, .. } => RolePermissionGrant,
            Self::RolePermission { grant: false, .. } => RolePermissionRevoke,
            Self::Relationship { grant: true, .. } => RelationshipGrant,
            Self::Relationship { grant: false, .. } => RelationshipRevoke,
            Self::IssueGrant { terms, .. } => match terms.effect {
                PermissionEffect::Allow => GrantAllow,
                PermissionEffect::Deny => GrantDeny,
            },
            Self::RevokeGrant { .. } => GrantRevoke,
        }
    }
}

/// The result exposes only the new ID for issuance, never a reusable proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactChangeResult {
    Changed,
    Issued(GrantId),
}

/// A protected administrative command interface. A is the application's
/// administrative target resource (e.g. organization or management record);
/// R is the resource catalog whose facts may change. The host chooses the
/// exact administrative ability, action and target mapping at configuration.
/// Ordinary access to R does not imply administration authority.
pub struct FactAdministration<A: Resource, R: Resource> {
    policy: VersionedPolicy<A>,
    catalog: PermissionCatalog<R>,
    action: FactAdminAction,
}

impl<A: Resource, R: Resource> FactAdministration<A, R> {
    pub fn new(
        policy: VersionedPolicy<A>,
        catalog: PermissionCatalog<R>,
        action: FactAdminAction,
    ) -> laravel::Result<Self> {
        if catalog.dynamic_version().is_some() {
            return Err(abort_with(
                422,
                "Dynamic catalog requires published registry",
            ));
        }
        policy.authority().validate_resource::<R>()?;
        Ok(Self {
            policy,
            catalog,
            action,
        })
    }

    /// Revalidate the exact administrative target with the shared policy IR
    /// on the transaction, then invoke a trusted host verifier and the same
    /// validated fact mutation used by the maintenance stores.
    ///
    /// The verifier must check current identity/membership and actual target
    /// mapping, affected principals, contextual attenuation, all indirect
    /// self-escalation paths (role holders, usersets, removal of denies),
    /// and any approval requirement. An admin target row is not itself proof
    /// of authority to grant a boundary-wide permission. Use this transaction
    /// and the same boundary lock discipline. No authorization fact mutation
    /// or external effects in the verifier.
    pub async fn change<F>(
        &self,
        context: &AuthorizationContext,
        admin_target: ResourceId<A>,
        change: FactChange<R>,
        verify: F,
    ) -> laravel::Result<FactChangeResult>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            ResourceId<A>,
            &FactChange<R>,
        ) -> laravel::Result<bool>,
    {
        if change.action() != self.action {
            return Err(abort_with(403, "Administrative action is not configured"));
        }
        let authority = self.policy.authority();
        authority.validate_context(context)?;
        let boundary = context.boundary();
        let actor = context.actor();
        let check_target = |target: EntityIdentity| {
            if target.boundary() != boundary || target == actor || target == context.principal() {
                Err(abort_with(403, "Invalid administrative target"))
            } else {
                Ok(())
            }
        };
        match change {
            FactChange::DirectPermission { principal, .. } => check_target(principal)?,
            FactChange::Relationship {
                subject, object, ..
            } => {
                check_target(subject.parts().0)?;
                check_target(object)?;
                if object.entity_type() != R::AUTHORITY_KEY {
                    return Err(abort_with(
                        403,
                        "Relationship object is outside configured resource",
                    ));
                }
            }
            FactChange::IssueGrant { subject, .. } => check_target(subject.parts().0)?,
            _ => {}
        }
        let connection = authority.connection(boundary)?;
        let plan = self.policy.bind(context)?;
        authority.revisions().mutate_recorded(boundary, crate::audit::AuditMeta::guarded(self.action.audit_key(), actor, Some((A::AUTHORITY_KEY,admin_target.value().revision_key()))),async |tx| {
            let revision=current_revision(tx,boundary,self.policy.version()).await?;
            require_identity(tx,boundary,actor,Eligibility::Actor).await?;
            let authorized=connection.table(A::TABLE)
                .filter(col(A::ID_FIELD).eq(value_expr(admin_target.value().as_value())))
                .filter(lower(&connection,plan.predicate()) & self.policy.fence(&connection,context,revision))
                .select([A::ID_FIELD]);
            if execute_select(tx,&authorized.clone().lock_for_update().to_sql()?).await?.len()!=1 {
                return Err(abort_with(403,"Administrative policy denied"));
            }
            if !verify(tx,context,admin_target,&change).await? ||
                execute_select(tx,&authorized.to_sql()?).await?.len()!=1 {
                return Err(abort_with(403,"Administrative policy denied"));
            }
            match change {
                FactChange::DirectPermission{principal,ability,effect}=>{
                    change_direct_permission(tx,boundary,&self.catalog,principal,ability,effect).await?;
                },
                FactChange::RolePermission{role,ability,grant}=>{
                    // Direct or inherited self-benefiting role edits are not
                    // allowed through this protected route. Host must check
                    // other identities controlled by the actor as well.
                    let key=boundary.key();
                    let role_id=role.get();
                    let principal_type=actor.entity_type();
                    let principal_key=actor.id().key();
                    let self_change=db::query!(tx,"SELECT EXISTS (
                        SELECT 1 FROM authority_principal_roles a
                        JOIN authority_role_closure c ON c.boundary_key=a.boundary_key AND c.ancestor_role_id=a.role_id
                        WHERE a.boundary_key={key} AND a.principal_type={principal_type}
                            AND a.principal_key={principal_key} AND c.descendant_role_id={role_id})").scalar::<bool>().await?;
                    if self_change!=Some(false) { return Err(abort_with(403,"Self-benefiting role changes are not allowed")); }
                    change_role_permission(tx,boundary,&self.catalog,role,ability,grant).await?;
                },
                FactChange::Relationship{subject,relation,object,grant}=>{
                    change_relationship(tx,boundary,subject,relation,object,grant).await?;
                },
                FactChange::IssueGrant{target,ability,subject,terms}=>{
                    let id=issue_root(tx,boundary,&self.catalog,RootGrant {
                        target,ability,subject,terms,depth:DelegationDepth::new(0).expect("zero depth is valid")
                    }).await?;
                    return Ok(FactChangeResult::Issued(id));
                },
                FactChange::RevokeGrant{id}=>{
                    let key=boundary.key();
                    let grant_id=id.get();
                    let principal_type=actor.entity_type();
                    let principal_key=actor.id().key();
                    // Revoking one's own direct Deny could escalate access.
                    let self_change=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_resource_grants
                        WHERE boundary_key={key} AND id={grant_id} AND subject_type={principal_type}
                          AND subject_key={principal_key} AND subject_relation IS NULL)").scalar::<bool>().await?;
                    if self_change!=Some(false) {return Err(abort_with(403,"Self-targeted grant changes are not allowed"));}
                    revoke_grant(tx,boundary,self.catalog.resource_key(),id).await?;
                },
            }
            Ok(FactChangeResult::Changed)
        }).await
    }
}
