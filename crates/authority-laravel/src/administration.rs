//! Narrow, explicitly delegated role assignment administration.
//! Trusted provisioning remains distinct from request-facing administration.
use crate::{
    ApprovalTicket, ApprovalUse, Authority, RoleId,
    approval::{self, Command},
    rbac::{change_role, require_role},
    revision::{Eligibility, require_identity},
};
use authority_core::{AuthorizationBoundary, AuthorizationContext, EntityIdentity};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};

/// Exact operation authorized by the host inside the transaction. This is not
/// a reusable proof or a capability to mutate role definitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleChange {
    Assign {
        principal: EntityIdentity,
        role: RoleId,
    },
    Revoke {
        principal: EntityIdentity,
        role: RoleId,
    },
}
impl RoleChange {
    fn parts(self) -> (EntityIdentity, RoleId, bool) {
        match self {
            Self::Assign { principal, role } => (principal, role, true),
            Self::Revoke { principal, role } => (principal, role, false),
        }
    }
}

/// Exact, mutually exclusive administrative positions for one actor/role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleAdminMode {
    /// May execute an exact-role assignment change after host verification.
    Manage,
    /// May execute only with an independent, current approval.
    ManageWithApproval,
    /// May approve but never initiate the assignment change.
    Approve,
}
impl RoleAdminMode {
    pub(crate) const fn code(self) -> i16 {
        match self {
            Self::Manage => 1,
            Self::ManageWithApproval => 2,
            Self::Approve => 3,
        }
    }

    fn from_code(code: i16) -> laravel::Result<Self> {
        match code {
            1 => Ok(Self::Manage),
            2 => Ok(Self::ManageWithApproval),
            3 => Ok(Self::Approve),
            _ => Err(abort_with(503, "Invalid administrative capability")),
        }
    }
}

/// Result of the trusted host verifier for the exact change. ApprovedBy
/// means the host verified a distinct current actor and the specific approval
/// record, including replay protection. Authority additionally checks the
/// approver's current independent role-approval capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleAdminDecision {
    /// Host verification failed or approval is unavailable.
    Denied,
    /// Verified current actor and target without a separate approval.
    Verified,
    /// Host-verified independent approver for this exact change.
    ApprovedBy(AuthorizationContext),
    /// A durable exact-command ticket, consumed in the mutation transaction.
    ApprovedWithTicket(ApprovalUse),
}

/// A guarded role-assignment interface tied to the host's immutable policy
/// release. Administrator capabilities are explicit, exact-role, non-inherited
/// and non-delegable. They do not themselves authorize access to resources.
pub struct RoleAdministration {
    authority: Authority,
    version: i64,
    durable_approval: bool,
}
impl RoleAdministration {
    pub fn new(authority: Authority, version: i64) -> laravel::Result<Self> {
        if version <= 0 {
            return Err(abort_with(422, "Invalid administrative policy version"));
        }
        Ok(Self {
            authority,
            version,
            durable_approval: false,
        })
    }

    /// Enforce package-owned single-use tickets for all changes through this
    /// configured service, including roles with the Manage capability.
    pub fn require_durable_approval(mut self) -> Self {
        self.durable_approval = true;
        self
    }

    /// The distinct approver reviews the exact role operation. Host verifier
    /// must establish actual independence, authentication and target scope.
    pub async fn approve_change<F>(
        &self,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        change: RoleChange,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            RoleChange,
        ) -> laravel::Result<bool>,
    {
        let (target, role, _) = change.parts();
        let boundary = requester.boundary();
        if target.boundary() != boundary
            || target == requester.actor()
            || target == approver.actor()
        {
            return Err(abort_with(403, "Independent role approval required"));
        }
        let command = role_command(change);
        approval::issue(
            &self.authority,
            self.version,
            "role_administration",
            requester,
            approver,
            &command,
            ttl,
            async |tx, _| {
                require_identity(tx, boundary, target, Eligibility::Principal).await?;
                require_role(tx, &boundary.key(), role).await?;
                if !matches!(
                    current_mode(tx, boundary, requester.actor(), role).await?,
                    Some(RoleAdminMode::Manage | RoleAdminMode::ManageWithApproval)
                ) || current_mode(tx, boundary, approver.actor(), role).await?
                    != Some(RoleAdminMode::Approve)
                {
                    return Ok(false);
                }
                verify(tx, requester, approver, change).await
            },
        )
        .await
    }

    /// Verify and change exactly one role assignment in the same root writer
    /// transaction. The trusted callback must verify current actor, target
    /// existence/membership, independence (including aliases controlled by
    /// the actor), contextual scope and any required approval, using this
    /// transaction and the same boundary lock discipline. It is not a request
    /// input. It must not change authorization facts or perform external
    /// effects. A host-owned approval record may be consumed atomically using
    /// the same transaction. No detached proof, role editing or capability issuance.
    ///
    /// An actor must currently hold the exact role (directly or by inheritance)
    /// and have no direct Deny for any permission inherited by that role.
    /// This conservative check concerns RBAC authority, not all contextual
    /// row/field decisions. Host verification must enforce those restrictions.
    pub async fn change<F>(
        &self,
        context: &AuthorizationContext,
        change: RoleChange,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            RoleChange,
        ) -> laravel::Result<RoleAdminDecision>,
    {
        self.authority.validate_context(context)?;
        let (target, role, assign) = change.parts();
        let boundary = context.boundary();
        let actor = context.actor();
        if target.boundary() != boundary || target == actor || target == context.principal() {
            return Err(abort_with(403, "Invalid administrative target"));
        }
        let key = boundary.key();
        let version = self.version;
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                crate::audit::AuditMeta::guarded(
                    if assign {
                        "role_assigned"
                    } else {
                        "role_revoked"
                    },
                    actor,
                    None,
                ),
                async |tx| {
                    let isolation = tx
                        .query("SHOW transaction_isolation")
                        .scalar::<String>()
                        .await?;
                    if tx.level() != 1 || isolation.as_deref() != Some("read committed") {
                        return Err(abort_with(
                            409,
                            "Administration requires a root READ COMMITTED transaction",
                        ));
                    }
                    require_identity(tx, boundary, target, Eligibility::Principal).await?;
                    require_role(tx, &key, role).await?;
                    let current = db::query!(
                        tx,
                        "SELECT EXISTS (SELECT 1 FROM authority_boundaries
                WHERE boundary_key={key} AND policy_version={version})"
                    )
                    .scalar::<bool>()
                    .await?;
                    if current != Some(true) {
                        return Err(abort_with(503, "Administrative policy version unavailable"));
                    }
                    crate::lifecycle::require_live_context(tx, context).await?;
                    let mode = current_mode(tx, boundary, actor, role).await?;
                    if !matches!(
                        mode,
                        Some(RoleAdminMode::Manage | RoleAdminMode::ManageWithApproval)
                    ) {
                        return Err(abort_with(403, "Role administration denied"));
                    }
                    match verify(tx, context, change).await? {
                        RoleAdminDecision::Verified
                            if !self.durable_approval && mode == Some(RoleAdminMode::Manage) => {}
                        RoleAdminDecision::ApprovedBy(approval) if !self.durable_approval => {
                            self.authority.validate_context(&approval)?;
                            crate::lifecycle::require_live_context(tx, &approval).await?;
                            let approver = approval.actor();
                            if approval.boundary() != boundary
                                || approver == actor
                                || approver == target
                                || current_mode(tx, boundary, approver, role).await?
                                    != Some(RoleAdminMode::Approve)
                            {
                                return Err(abort_with(403, "Independent role approval required"));
                            }
                            crate::audit::record_approver(tx, boundary, approver).await?;
                        }
                        RoleAdminDecision::ApprovedWithTicket(ticket) => {
                            let approver = ticket.approver.actor();
                            if ticket.approver.boundary() != boundary
                                || approver == target
                                || current_mode(tx, boundary, approver, role).await?
                                    != Some(RoleAdminMode::Approve)
                            {
                                return Err(abort_with(403, "Independent role approval required"));
                            }
                            let revision =
                                crate::revision::current_revision(tx, boundary, version).await?;
                            approval::consume(
                                tx,
                                &self.authority,
                                version,
                                "role_administration",
                                context,
                                ticket,
                                &role_command(change),
                                revision,
                            )
                            .await?;
                        }
                        _ => return Err(abort_with(403, "Role administration denied")),
                    }
                    crate::lifecycle::require_live_context(tx, context).await?;
                    change_role(tx, boundary, target, role, assign).await
                },
            )
            .await
    }
}

fn role_command(change: RoleChange) -> Command {
    let (target, role, assign) = change.parts();
    let mut command = Command::new("role_change");
    command.identity(target);
    command.integer(role.get());
    command.boolean(assign);
    command
}

// One shared check for the initiating administrator and any approver. No
// numerical role ranking or inferred administration authority from RBAC.
async fn current_mode(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    actor: EntityIdentity,
    role: RoleId,
) -> laravel::Result<Option<RoleAdminMode>> {
    let key = boundary.key();
    let principal_type = actor.entity_type();
    let principal_key = actor.id().key();
    let role_id = role.get();
    if !eligible_administrator(tx, boundary, actor, role).await? {
        return Ok(None);
    }
    let mode=db::query!(tx,"SELECT mode FROM authority_role_administrators
        WHERE boundary_key={key} AND principal_type={principal_type} AND principal_key={principal_key}
        AND role_id={role_id}").scalar::<i16>().await?;
    mode.map(RoleAdminMode::from_code).transpose()
}

/// Exact effective role eligibility, independent of administrative mode.
pub(crate) async fn eligible_administrator(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    actor: EntityIdentity,
    role: RoleId,
) -> laravel::Result<bool> {
    require_identity(tx, boundary, actor, Eligibility::Actor).await?;
    let key = boundary.key();
    let principal_type = actor.entity_type();
    let principal_key = actor.id().key();
    let role_id = role.get();
    let allowed=db::query!(tx,"SELECT EXISTS(SELECT 1 FROM authority_roles target_role
       WHERE target_role.boundary_key={key} AND target_role.id={role_id}
       AND (target_role.unrestricted OR EXISTS (SELECT 1 FROM authority_role_entity_types t
                      WHERE t.boundary_key={key} AND t.role_id={role_id} AND t.entity_type={principal_type}))
                  AND EXISTS (
                      SELECT 1 FROM authority_principal_roles a
                      JOIN authority_role_closure c ON c.boundary_key=a.boundary_key AND c.ancestor_role_id=a.role_id
                      JOIN authority_roles held ON held.boundary_key=a.boundary_key AND held.id=a.role_id
                      WHERE a.boundary_key={key} AND a.principal_type={principal_type}
                        AND a.principal_key={principal_key} AND c.descendant_role_id={role_id}
                        AND (held.unrestricted OR EXISTS (SELECT 1 FROM authority_role_entity_types t
                            WHERE t.boundary_key={key} AND t.role_id=held.id AND t.entity_type={principal_type})))
                  AND NOT EXISTS (
                      SELECT 1 FROM authority_role_closure c
                      JOIN authority_role_permissions p ON p.boundary_key=c.boundary_key AND p.role_id=c.descendant_role_id
                      JOIN authority_principal_permissions d ON d.boundary_key=p.boundary_key AND d.permission_id=p.permission_id
                      WHERE c.boundary_key={key} AND c.ancestor_role_id={role_id}
                        AND d.principal_type={principal_type} AND d.principal_key={principal_key} AND d.effect=2))").scalar::<bool>().await?;
    Ok(allowed == Some(true))
}
