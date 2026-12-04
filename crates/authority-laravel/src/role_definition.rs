//! Guarded role-definition changes reuse the existing RBAC graph executors.
use crate::{
    ApprovalPolicy, ApprovalTicket, ApprovalUse, RoleId, VersionedPolicy,
    approval::{self, Command},
    audit::AuditMeta,
    rbac,
    revision::current_revision,
};
use authority_core::{AuthorizationContext, EntityIdentity, Identifier, Resource, ResourceId};
use laravel::{abort_with, db::AnyTransaction};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleDefinitionAction {
    Create,
    Delete,
    Inherit,
    RevokeInheritance,
    Exclude,
    RemoveExclusion,
}
impl RoleDefinitionAction {
    fn audit_key(self) -> &'static str {
        match self {
            Self::Create => "role_created",
            Self::Delete => "role_deleted",
            Self::Inherit => "role_inherited",
            Self::RevokeInheritance => "role_inheritance_revoked",
            Self::Exclude => "role_excluded",
            Self::RemoveExclusion => "role_exclusion_removed",
        }
    }
}

/// Exact command, with the original immutable entity-type eligibility contract.
#[derive(Debug, Clone, Copy)]
pub enum RoleDefinitionChange<'a> {
    Create {
        key: &'a str,
        principal_types: Option<&'a [&'a str]>,
    },
    Delete(RoleId),
    Inherit {
        role: RoleId,
        inherited: RoleId,
    },
    RevokeInheritance {
        role: RoleId,
        inherited: RoleId,
    },
    Exclude {
        first: RoleId,
        second: RoleId,
    },
    RemoveExclusion {
        first: RoleId,
        second: RoleId,
    },
}
impl RoleDefinitionChange<'_> {
    pub fn action(self) -> RoleDefinitionAction {
        use RoleDefinitionAction as A;
        match self {
            Self::Create { .. } => A::Create,
            Self::Delete(_) => A::Delete,
            Self::Inherit { .. } => A::Inherit,
            Self::RevokeInheritance { .. } => A::RevokeInheritance,
            Self::Exclude { .. } => A::Exclude,
            Self::RemoveExclusion { .. } => A::RemoveExclusion,
        }
    }
    fn roles(self) -> [Option<RoleId>; 2] {
        match self {
            Self::Create { .. } => [None, None],
            Self::Delete(r) => [Some(r), None],
            Self::Inherit { role, inherited } | Self::RevokeInheritance { role, inherited } => {
                [Some(role), Some(inherited)]
            }
            Self::Exclude { first, second } | Self::RemoveExclusion { first, second } => {
                [Some(first), Some(second)]
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleDefinitionResult {
    Created(RoleId),
    Changed,
}

/// Fixed action, two separately configured row policies. No ticketless
/// mutation path. Raw RBAC maintenance APIs remain trusted-only.
pub struct RoleDefinitionAdministration<A: Resource> {
    policy: VersionedPolicy<A>,
    approval: ApprovalPolicy<A>,
    action: RoleDefinitionAction,
}
impl<A: Resource> RoleDefinitionAdministration<A> {
    pub fn new(
        policy: VersionedPolicy<A>,
        approval: ApprovalPolicy<A>,
        action: RoleDefinitionAction,
    ) -> laravel::Result<Self> {
        approval.compatible(&policy)?;
        Ok(Self {
            policy,
            approval,
            action,
        })
    }
    fn command(
        &self,
        target: ResourceId<A>,
        change: RoleDefinitionChange<'_>,
    ) -> laravel::Result<Command> {
        if self.action != change.action() {
            return Err(abort_with(403, "Role definition action mismatch"));
        }
        let mut c = Command::new("role_definition");
        c.push(A::AUTHORITY_KEY);
        c.push(target.value().revision_key());
        c.push(self.action.audit_key());
        if let RoleDefinitionChange::Create {
            key,
            principal_types,
        } = change
        {
            if !rbac::valid_role_key(key)
                || principal_types.is_some_and(|t| {
                    t.is_empty()
                        || t.len() > 256
                        || t.iter().collect::<std::collections::BTreeSet<_>>().len() != t.len()
                        || t.iter().any(|s| s.len() > 63)
                })
            {
                return Err(abort_with(422, "Invalid role definition"));
            }
            c.push(key);
            c.boolean(principal_types.is_some());
            if let Some(types) = principal_types {
                c.integer(types.len() as i64);
                for t in types {
                    c.push(t);
                }
            }
        } else {
            let [first, second] = change.roles();
            if first == second {
                return Err(abort_with(422, "Role definitions must differ"));
            }
            for role in [first, second].into_iter().flatten() {
                c.integer(role.get());
            }
        }
        Ok(c)
    }

    /// The host verifies real-person independence, exact role/anchor scope
    /// and all indirect effects (usersets, aliases, other role holders,
    /// removal of deny or separation constraints). No writes in verifier.
    pub async fn approve_change<F>(
        &self,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        target: ResourceId<A>,
        change: RoleDefinitionChange<'_>,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            RoleDefinitionChange<'_>,
        ) -> laravel::Result<bool>,
    {
        let command = self.command(target, change)?;
        approval::issue(
            self.policy.authority(),
            self.policy.version(),
            &self.approval.workflow,
            requester,
            approver,
            &command,
            ttl,
            async |tx, revision| {
                if !approval::guard(tx, &self.policy, requester, target, revision, true).await?
                    || !self.approval.guard(tx, approver, target, revision).await?
                    || !unaffected(tx, requester.actor(), approver.actor(), change).await?
                    || !verify(tx, requester, approver, target, change).await?
                {
                    return Ok(false);
                }
                Ok(
                    approval::guard(tx, &self.policy, requester, target, revision, false).await?
                        && self.approval.guard(tx, approver, target, revision).await?,
                )
            },
        )
        .await
    }

    pub async fn change_approved<F>(
        &self,
        requester: &AuthorizationContext,
        target: ResourceId<A>,
        change: RoleDefinitionChange<'_>,
        ticket: ApprovalUse,
        verify: F,
    ) -> laravel::Result<RoleDefinitionResult>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            RoleDefinitionChange<'_>,
        ) -> laravel::Result<bool>,
    {
        let command = self.command(target, change)?;
        let authority = self.policy.authority();
        authority.validate_context(requester)?;
        let b = requester.boundary();
        if ticket.approver.boundary() != b {
            return Err(abort_with(403, "Role definition boundary mismatch"));
        }
        authority
            .revisions()
            .mutate_recorded(
                b,
                AuditMeta::guarded(
                    self.action.audit_key(),
                    requester.actor(),
                    Some((A::AUTHORITY_KEY, target.value().revision_key())),
                ),
                async |tx| {
                    let revision = current_revision(tx, b, self.policy.version()).await?;
                    if !approval::guard(tx, &self.policy, requester, target, revision, true).await?
                        || !self
                            .approval
                            .guard(tx, &ticket.approver, target, revision)
                            .await?
                        || !unaffected(tx, requester.actor(), ticket.approver.actor(), change)
                            .await?
                        || !verify(tx, requester, &ticket.approver, target, change).await?
                        || !approval::guard(tx, &self.policy, requester, target, revision, false)
                            .await?
                        || !self
                            .approval
                            .guard(tx, &ticket.approver, target, revision)
                            .await?
                    {
                        return Err(abort_with(403, "Role definition approval denied"));
                    }
                    approval::consume(
                        tx,
                        authority,
                        self.policy.version(),
                        &self.approval.workflow,
                        requester,
                        ticket,
                        &command,
                        revision,
                    )
                    .await?;
                    let key = b.key();
                    match change {
                        RoleDefinitionChange::Create {
                            key: role_key,
                            principal_types,
                        } => {
                            let role =
                                rbac::create_role_on(tx, key, role_key.to_owned(), principal_types)
                                    .await?;
                            return Ok(RoleDefinitionResult::Created(role));
                        }
                        RoleDefinitionChange::Delete(role) => {
                            rbac::delete_role_on(tx, key, role).await?
                        }
                        RoleDefinitionChange::Inherit { role, inherited } => {
                            rbac::inherit_role_on(tx, key, role, inherited).await?
                        }
                        RoleDefinitionChange::RevokeInheritance { role, inherited } => {
                            rbac::revoke_inheritance_on(tx, key, role, inherited).await?
                        }
                        RoleDefinitionChange::Exclude { first, second } => {
                            rbac::exclude_roles_on(tx, key, first, second).await?
                        }
                        RoleDefinitionChange::RemoveExclusion { first, second } => {
                            rbac::remove_exclusion_on(tx, key, first, second).await?
                        }
                    }
                    Ok(RoleDefinitionResult::Changed)
                },
            )
            .await
    }
}

async fn unaffected(
    tx: &mut AnyTransaction<'_>,
    requester: EntityIdentity,
    approver: EntityIdentity,
    change: RoleDefinitionChange<'_>,
) -> laravel::Result<bool> {
    for role in change.roles().into_iter().flatten() {
        rbac::require_role(tx, &requester.boundary().key(), role).await?;
        // Conservative: neither participant may effectively hold either role.
        if !approval::unaffected_role(tx, requester, role).await?
            || !approval::unaffected_role(tx, approver, role).await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}
