//! Independently approved provisioning of exact-role administrative capabilities.
use crate::{
    ApprovalPolicy, ApprovalTicket, ApprovalUse, RoleAdminMode, RoleId, VersionedPolicy,
    approval::{self, Command},
    audit::{self, AuditMeta},
    rbac,
    revision::{Eligibility, current_revision, require_identity},
};
use authority_core::{AuthorizationContext, EntityIdentity, Identifier, Resource, ResourceId};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};

/// Fixed host-configured operation; do not select policy from request input.
/// Grant is an exact mode replacement, not an additive capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityAction {
    Grant(RoleAdminMode),
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityChange {
    pub recipient: EntityIdentity,
    pub role: RoleId,
    pub action: CapabilityAction,
}

/// Independent provisioning is not itself a delegated role administration
/// capability. Two separately configured row policies and host scope checks
/// are always required. Bootstrap remains explicitly trusted.
pub struct CapabilityAdministration<A: Resource> {
    policy: VersionedPolicy<A>,
    approval: ApprovalPolicy<A>,
    action: CapabilityAction,
}
impl<A: Resource> CapabilityAdministration<A> {
    pub fn new(
        policy: VersionedPolicy<A>,
        approval: ApprovalPolicy<A>,
        action: CapabilityAction,
    ) -> laravel::Result<Self> {
        approval.compatible(&policy)?;
        Ok(Self {
            policy,
            approval,
            action,
        })
    }
    fn command(&self, anchor: ResourceId<A>, change: CapabilityChange) -> laravel::Result<Command> {
        if self.action != change.action {
            return Err(abort_with(403, "Capability action mismatch"));
        }
        let mut c = Command::new("capability_administration");
        c.push(A::AUTHORITY_KEY);
        c.push(anchor.value().revision_key());
        c.identity(change.recipient);
        c.integer(change.role.get());
        match change.action {
            CapabilityAction::Grant(mode) => {
                c.push("grant");
                c.integer(i64::from(mode.code()));
            }
            CapabilityAction::Revoke => c.push("revoke"),
        }
        Ok(c)
    }
    pub async fn approve_change<F>(
        &self,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        anchor: ResourceId<A>,
        change: CapabilityChange,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            CapabilityChange,
        ) -> laravel::Result<bool>,
    {
        let command = self.command(anchor, change)?;
        approval::issue(
            self.policy.authority(),
            self.policy.version(),
            &self.approval.workflow,
            requester,
            approver,
            &command,
            ttl,
            async |tx, revision| {
                if !eligible(tx, requester, approver, change).await?
                    || !approval::guard(tx, &self.policy, requester, anchor, revision, true).await?
                    || !self.approval.guard(tx, approver, anchor, revision).await?
                    || !verify(tx, requester, approver, anchor, change).await?
                {
                    return Ok(false);
                }
                Ok(eligible(tx, requester, approver, change).await?
                    && approval::guard(tx, &self.policy, requester, anchor, revision, false)
                        .await?
                    && self.approval.guard(tx, approver, anchor, revision).await?)
            },
        )
        .await
    }
    pub async fn change_approved<F>(
        &self,
        requester: &AuthorizationContext,
        anchor: ResourceId<A>,
        change: CapabilityChange,
        ticket: ApprovalUse,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            CapabilityChange,
        ) -> laravel::Result<bool>,
    {
        let command = self.command(anchor, change)?;
        let a = self.policy.authority();
        a.validate_context(requester)?;
        let b = requester.boundary();
        if ticket.approver.boundary() != b {
            return Err(abort_with(403, "Capability boundary mismatch"));
        }
        let (action, mode) = match change.action {
            CapabilityAction::Grant(mode) => ("role_administration_granted", Some(mode)),
            CapabilityAction::Revoke => ("role_administration_revoked", None),
        };
        a.revisions()
            .mutate_recorded(
                b,
                AuditMeta::guarded(
                    action,
                    requester.actor(),
                    Some((A::AUTHORITY_KEY, anchor.value().revision_key())),
                ),
                async |tx| {
                    let revision = current_revision(tx, b, self.policy.version()).await?;
                    if !eligible(tx, requester, &ticket.approver, change).await?
                        || !approval::guard(tx, &self.policy, requester, anchor, revision, true)
                            .await?
                        || !self
                            .approval
                            .guard(tx, &ticket.approver, anchor, revision)
                            .await?
                        || !verify(tx, requester, &ticket.approver, anchor, change).await?
                        || !eligible(tx, requester, &ticket.approver, change).await?
                        || !approval::guard(tx, &self.policy, requester, anchor, revision, false)
                            .await?
                        || !self
                            .approval
                            .guard(tx, &ticket.approver, anchor, revision)
                            .await?
                    {
                        return Err(abort_with(403, "Capability approval denied"));
                    }
                    approval::consume(
                        tx,
                        a,
                        self.policy.version(),
                        &self.approval.workflow,
                        requester,
                        ticket,
                        &command,
                        revision,
                    )
                    .await?;
                    audit::record_target(tx, b, change.recipient).await?;
                    rbac::change_role_administration_on(tx, b, change.recipient, change.role, mode)
                        .await
                },
            )
            .await
    }
}

// Separate provisioning authorities cannot provision themselves, each other,
// or capabilities for a role they effectively hold. Recipient must already
// hold the exact eligible role and be active for grant; revocation must also
// work for suspended recipients and former role holders.
async fn eligible(
    tx: &mut AnyTransaction<'_>,
    requester: &AuthorizationContext,
    approver: &AuthorizationContext,
    change: CapabilityChange,
) -> laravel::Result<bool> {
    let b = requester.boundary();
    let recipient = change.recipient;
    let role = change.role;
    if recipient.boundary() != b
        || approver.boundary() != b
        || [
            requester.actor(),
            requester.principal(),
            approver.actor(),
            approver.principal(),
        ]
        .contains(&recipient)
    {
        return Ok(false);
    }
    require_identity(tx, b, recipient, Eligibility::Actor).await?;
    let key = b.key();
    rbac::require_role(tx, &key, role).await?;
    if !approval::unaffected_role(tx, requester.actor(), role).await?
        || !approval::unaffected_role(tx, approver.actor(), role).await?
    {
        return Ok(false);
    }
    if matches!(change.action, CapabilityAction::Revoke) {
        return Ok(true);
    }
    let kind = recipient.entity_type();
    let id = recipient.id().key();
    let active = db::query!(
        tx,
        "SELECT EXISTS(SELECT 1 FROM authority_identity_lifecycle
        WHERE boundary_key={key} AND entity_type={kind} AND entity_key={id} AND state=1)"
    )
    .scalar::<bool>()
    .await?;
    Ok(active == Some(true)
        && crate::administration::eligible_administrator(tx, b, recipient, role).await?)
}
