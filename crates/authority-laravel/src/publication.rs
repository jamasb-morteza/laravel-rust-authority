//! Guarded publication uses the existing version advance and audit transaction.
use crate::{
    ApprovalPolicy, ApprovalTicket, ApprovalUse, VersionedPolicy,
    approval::{self, Command},
    audit::AuditMeta,
    revision::{advance_policy_version, current_revision},
};
use authority_core::{AuthorizationContext, Identifier, Resource, ResourceId};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};

/// Host-owned static artifact identity. The package persists the approved
/// digest, not application code; deployment verification is host-owned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticRelease {
    pub version: i64,
    pub artifact_sha256: [u8; 32],
}

/// A separately configured initiator and independent approval row policy,
/// both for the active version. A new release requires fresh configuration.
pub struct PublicationAdministration<A: Resource> {
    pub(crate) policy: VersionedPolicy<A>,
    pub(crate) approval: ApprovalPolicy<A>,
}
impl<A: Resource> PublicationAdministration<A> {
    pub fn new(policy: VersionedPolicy<A>, approval: ApprovalPolicy<A>) -> laravel::Result<Self> {
        approval.compatible(&policy)?;
        Ok(Self { policy, approval })
    }
    pub fn version(&self) -> i64 {
        self.policy.version()
    }

    pub(crate) fn command(
        &self,
        kind: &str,
        target: ResourceId<A>,
        release: StaticRelease,
    ) -> laravel::Result<Command> {
        if release.version <= self.version() {
            return Err(abort_with(422, "Invalid proposed policy version"));
        }
        let mut c = Command::new(kind);
        c.push(A::AUTHORITY_KEY);
        c.push(target.value().revision_key());
        c.integer(self.version());
        c.integer(release.version);
        // Fixed-length encoding; no debug representations of arbitrary types.
        for byte in release.artifact_sha256 {
            c.integer(i64::from(byte));
        }
        Ok(c)
    }

    pub(crate) async fn approve_command<F>(
        &self,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        target: ResourceId<A>,
        command: &Command,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, i64) -> laravel::Result<bool>,
    {
        approval::issue(
            self.policy.authority(),
            self.version(),
            &self.approval.workflow,
            requester,
            approver,
            command,
            ttl,
            async |tx, revision| {
                if !approval::guard(tx, &self.policy, requester, target, revision, true).await?
                    || !self.approval.guard(tx, approver, target, revision).await?
                    || !verify(tx, revision).await?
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

    // Keep all security inputs explicit at the transaction boundary.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn consume_command<F>(
        &self,
        tx: &mut AnyTransaction<'_>,
        requester: &AuthorizationContext,
        target: ResourceId<A>,
        ticket: ApprovalUse,
        command: &Command,
        revision: i64,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<bool>,
    {
        if ticket.approver.boundary() != requester.boundary()
            || !approval::guard(tx, &self.policy, requester, target, revision, true).await?
            || !self
                .approval
                .guard(tx, &ticket.approver, target, revision)
                .await?
            || !verify(tx).await?
            || !approval::guard(tx, &self.policy, requester, target, revision, false).await?
            || !self
                .approval
                .guard(tx, &ticket.approver, target, revision)
                .await?
        {
            return Err(abort_with(403, "Policy publication denied"));
        }
        approval::consume(
            tx,
            self.policy.authority(),
            self.version(),
            &self.approval.workflow,
            requester,
            ticket,
            command,
            revision,
        )
        .await
    }

    /// The verifier checks the exact artifact and current host identities and
    /// independence. A digest alone does not prove which code is deployed.
    pub async fn approve_static<F>(
        &self,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        target: ResourceId<A>,
        release: StaticRelease,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            StaticRelease,
        ) -> laravel::Result<bool>,
    {
        let command = self.command("static_publication", target, release)?;
        self.approve_command(requester, approver, target, &command, ttl, async |tx, _| {
            require_no_dynamic_snapshot(tx, requester, self.version()).await?;
            verify(tx, requester, approver, target, release).await
        })
        .await
    }

    /// Publish only the approved static version and artifact identity.
    /// Existing dynamic releases require an explicit dynamic snapshot path.
    pub async fn publish_static<F>(
        &self,
        requester: &AuthorizationContext,
        target: ResourceId<A>,
        release: StaticRelease,
        ticket: ApprovalUse,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            StaticRelease,
        ) -> laravel::Result<bool>,
    {
        let command = self.command("static_publication", target, release)?;
        let authority = self.policy.authority();
        authority.validate_context(requester)?;
        let boundary = requester.boundary();
        authority
            .revisions()
            .mutate_recorded(
                boundary,
                AuditMeta::guarded(
                    "policy_published",
                    requester.actor(),
                    Some((A::AUTHORITY_KEY, target.value().revision_key())),
                ),
                async |tx| {
                    let revision = current_revision(tx, boundary, self.version()).await?;
                    require_no_dynamic_snapshot(tx, requester, self.version()).await?;
                    self.consume_command(
                        tx,
                        requester,
                        target,
                        ticket,
                        &command,
                        revision,
                        async |tx| verify(tx, requester, &ticket.approver, target, release).await,
                    )
                    .await?;
                    advance_policy_version(tx, boundary, Some(self.version()), release.version)
                        .await
                },
            )
            .await
    }
}

async fn require_no_dynamic_snapshot(
    tx: &mut AnyTransaction<'_>,
    ctx: &AuthorizationContext,
    version: i64,
) -> laravel::Result<()> {
    let key = ctx.boundary().key();
    let exists=db::query!(tx,"SELECT EXISTS(SELECT 1 FROM authority_dynamic_schemas WHERE boundary_key={key} AND policy_version={version})").scalar::<bool>().await?;
    if exists != Some(false) {
        return Err(abort_with(
            409,
            "Active dynamic snapshot requires explicit publication",
        ));
    }
    Ok(())
}
