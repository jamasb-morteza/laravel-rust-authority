//! Single-use, exact-command, revision-bound independent approvals.
//! Only typed administrative seams can create or consume tickets.
use crate::{
    Authority, GrantTerms, RelationshipSubject, VersionedPolicy, lifecycle::require_live_context,
    lower, mutation::execute_select, revision::current_revision, value_expr,
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, EntityIdentity, Identifier, PermissionEffect,
    Resource, ResourceId, Uuid,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col},
    time::Timestamp,
};

/// A ticket ID is not a bearer capability. Both verified contexts and the
/// exact typed operation are required again at execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalTicket(Uuid);
impl ApprovalTicket {
    pub fn from_id(id: Uuid) -> Self {
        Self(id)
    }
    pub fn id(self) -> Uuid {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalUse {
    pub ticket: ApprovalTicket,
    pub approver: AuthorizationContext,
}

/// Unambiguous length-framed UTF-8 input to PostgreSQL SHA-256. Only the
/// digest is persisted; never store the candidate policy or grant payload.
pub(crate) struct Command(String);
impl Command {
    pub(crate) fn new(kind: &str) -> Self {
        let mut c = Self(String::new());
        c.push("authority-approval-1");
        c.push(kind);
        c
    }
    pub(crate) fn push(&mut self, value: impl AsRef<str>) {
        use std::fmt::Write;
        let value = value.as_ref();
        write!(self.0, "{}:", value.len()).expect("String writes cannot fail");
        self.0.push_str(value);
    }
    pub(crate) fn integer(&mut self, n: i64) {
        self.push(n.to_string());
    }
    pub(crate) fn boolean(&mut self, b: bool) {
        self.push(if b { "true" } else { "false" });
    }
    pub(crate) fn identity(&mut self, id: EntityIdentity) {
        self.push(id.boundary().key());
        self.push(id.entity_type());
        self.push(id.id().key());
    }
    pub(crate) fn subject(&mut self, subject: RelationshipSubject) {
        let (id, relation, _) = subject.parts();
        self.identity(id);
        self.boolean(relation.is_some());
        if let Some(r) = relation {
            self.push(r);
        }
    }
    pub(crate) fn effect(&mut self, effect: Option<PermissionEffect>) {
        self.push(match effect {
            None => "revoke",
            Some(PermissionEffect::Allow) => "allow",
            Some(PermissionEffect::Deny) => "deny",
        });
    }
    pub(crate) fn terms(&mut self, terms: GrantTerms) {
        self.effect(Some(terms.effect));
        for date in [terms.starts_at, terms.expires_at] {
            self.boolean(date.is_some());
            if let Some(d) = date {
                self.push(d.to_string());
            }
        }
    }
}

fn verification(ctx: &AuthorizationContext) -> laravel::Result<(i64, i64)> {
    ctx.verification()
        .map(|v| (v.generation(), v.valid_until_unix()))
        .ok_or_else(|| abort_with(403, "Verified approval context required"))
}

fn validate_pair(
    authority: &Authority,
    requester: &AuthorizationContext,
    approver: &AuthorizationContext,
) -> laravel::Result<()> {
    authority.validate_context(requester)?;
    authority.validate_context(approver)?;
    if requester.boundary() != approver.boundary()
        || requester.actor() == approver.actor()
        || requester.actor() == approver.principal()
        || requester.principal() == approver.actor()
        || requester.principal() == approver.principal()
    {
        return Err(abort_with(403, "Independent approval required"));
    }
    Ok(())
}

/// Guarded issuance under the same boundary lock as fact writes, without
/// increasing the revision. The callback authorizes the exact command and
/// independently verifies host identities/scope. It must not write facts.
// Keep all security inputs explicit at the transaction boundary.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn issue<F>(
    authority: &Authority,
    version: i64,
    workflow: &str,
    requester: &AuthorizationContext,
    approver: &AuthorizationContext,
    command: &Command,
    ttl: u32,
    verify: F,
) -> laravel::Result<ApprovalTicket>
where
    F: AsyncFnOnce(&mut AnyTransaction<'_>, i64) -> laravel::Result<bool>,
{
    validate_pair(authority, requester, approver)?;
    if !crate::consumer::valid_consumer_key(workflow)
        || !(1..=900).contains(&ttl)
        || command.0.len() > 2_097_152
    {
        return Err(abort_with(422, "Invalid approval request"));
    }
    crate::consumer::require_transaction_free().await?;
    let boundary = requester.boundary();
    let conn = authority.connection(boundary)?;
    let key = boundary.key();
    let requester_type = requester.actor().entity_type();
    let requester_key = requester.actor().id().key();
    let approver_type = approver.actor().entity_type();
    let approver_key = approver.actor().id().key();
    let (requester_generation, requester_until) = verification(requester)?;
    let (approver_generation, approver_until) = verification(approver)?;
    let payload = &command.0;
    let ttl = i64::from(ttl);
    Box::pin(conn.transaction(async |tx| {
        current_revision(tx,boundary,version).await?;
        let revision=db::query!(tx,"SELECT revision FROM authority_boundaries
            WHERE boundary_key={key} AND policy_version={version} FOR UPDATE").scalar::<i64>().await?
            .ok_or_else(||abort_with(409,"Approval policy unavailable"))?;
        require_live_context(tx,requester).await?;
        require_live_context(tx,approver).await?;
        if !verify(tx,revision).await? {return Err(abort_with(403,"Approval denied"));}
        require_live_context(tx,requester).await?;
        require_live_context(tx,approver).await?;
        // Use one database-clock instant and bound lifetime by BOTH sessions.
        let id=db::query!(tx,"WITH instant AS (SELECT clock_timestamp() AS now)
            INSERT INTO authority_approvals(boundary_key,reviewed_revision,policy_version,workflow_key,
                command_digest,requester_type,requester_key,requester_generation,approver_type,approver_key,
                approver_generation,approved_at,expires_at)
            SELECT {key},{revision},{version},{workflow},sha256(convert_to({payload},'UTF8')),
                {requester_type},{requester_key},{requester_generation},{approver_type},{approver_key},
                {approver_generation},now,LEAST(now+{ttl}*interval '1 second',to_timestamp({requester_until}),to_timestamp({approver_until}))
            FROM instant WHERE now<to_timestamp({requester_until}) AND now<to_timestamp({approver_until})
            RETURNING id").scalar::<Uuid>().await?
            .ok_or_else(||abort_with(403,"Approval context expired"))?;
        Ok(ApprovalTicket(id))
    })).await
}

/// Must be called in the existing recorded mutation after its revision bump.
/// A failed mutation rolls consumption back; a successful one is terminal.
// Keep all security inputs explicit at the transaction boundary.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume(
    tx: &mut AnyTransaction<'_>,
    authority: &Authority,
    version: i64,
    workflow: &str,
    requester: &AuthorizationContext,
    approval: ApprovalUse,
    command: &Command,
    revision: i64,
) -> laravel::Result<()> {
    validate_pair(authority, requester, &approval.approver)?;
    require_live_context(tx, requester).await?;
    require_live_context(tx, &approval.approver).await?;
    let boundary = requester.boundary();
    let key = boundary.key();
    let prior = revision
        .checked_sub(1)
        .ok_or_else(|| abort_with(409, "Approval revision unavailable"))?;
    let id = approval.ticket.id();
    let requester_type = requester.actor().entity_type();
    let requester_key = requester.actor().id().key();
    let approver_type = approval.approver.actor().entity_type();
    let approver_key = approval.approver.actor().id().key();
    let (requester_generation, requester_until) = verification(requester)?;
    let (approver_generation, approver_until) = verification(&approval.approver)?;
    let payload = &command.0;
    if command.0.len() > 2_097_152 {
        return Err(abort_with(422, "Invalid approval command"));
    }
    let changed=db::query!(tx,"UPDATE authority_approvals SET consumed_revision={revision}
        WHERE id={id} AND boundary_key={key} AND reviewed_revision={prior} AND policy_version={version}
          AND workflow_key={workflow} AND command_digest=sha256(convert_to({payload},'UTF8'))
          AND requester_type={requester_type} AND requester_key={requester_key} AND requester_generation={requester_generation}
          AND approver_type={approver_type} AND approver_key={approver_key} AND approver_generation={approver_generation}
          AND consumed_revision IS NULL AND cancelled_at IS NULL AND expires_at>clock_timestamp()
          AND clock_timestamp()<to_timestamp({requester_until}) AND clock_timestamp()<to_timestamp({approver_until})").update().await?;
    if changed != 1 {
        return Err(abort_with(403, "Approval unavailable"));
    }
    crate::audit::record_approver(tx, boundary, approval.approver.actor()).await
}

/// Separate configured administrative row policy for approval. The workflow
/// key is host-owned, stable and unique for the configured purpose.
pub struct ApprovalPolicy<A: Resource> {
    pub(crate) workflow: String,
    pub(crate) policy: VersionedPolicy<A>,
}
impl<A: Resource> ApprovalPolicy<A> {
    pub fn new(workflow: &str, policy: VersionedPolicy<A>) -> laravel::Result<Self> {
        if !crate::consumer::valid_consumer_key(workflow) {
            return Err(abort_with(422, "Invalid approval workflow key"));
        }
        Ok(Self {
            workflow: workflow.to_owned(),
            policy,
        })
    }
    pub(crate) fn compatible(&self, initiator: &VersionedPolicy<A>) -> laravel::Result<()> {
        if self.policy.version() != initiator.version()
            || !std::sync::Arc::ptr_eq(
                &self.policy.authority().registry,
                &initiator.authority().registry,
            )
            || self.policy.authority().connection != initiator.authority().connection
        {
            return Err(abort_with(422, "Approval policy configuration mismatch"));
        }
        Ok(())
    }
    pub(crate) async fn guard(
        &self,
        tx: &mut AnyTransaction<'_>,
        ctx: &AuthorizationContext,
        target: ResourceId<A>,
        revision: i64,
    ) -> laravel::Result<bool> {
        guard(tx, &self.policy, ctx, target, revision, false).await
    }
}
pub(crate) async fn guard<A: Resource>(
    tx: &mut AnyTransaction<'_>,
    policy: &VersionedPolicy<A>,
    ctx: &AuthorizationContext,
    target: ResourceId<A>,
    revision: i64,
    lock: bool,
) -> laravel::Result<bool> {
    let plan = policy.bind(ctx)?;
    let conn = policy.authority().connection(ctx.boundary())?;
    let mut query = conn
        .table(A::TABLE)
        .filter(col(A::ID_FIELD).eq(value_expr(target.value().as_value())))
        .filter(lower(&conn, plan.predicate()) & policy.fence(&conn, ctx, revision))
        .select([A::ID_FIELD]);
    if lock {
        query = query.lock_for_update();
    }
    let sql = query.to_sql()?;
    if sql.bindings().len() > 32_000 || sql.text().len() > 2_097_152 {
        return Err(abort_with(422, "Approval scope exceeds complexity limit"));
    }
    Ok(execute_select(tx, &sql).await?.len() == 1)
}

// Direct self-benefit checks for role permissions and grant revocation.
// Indirect aliases, usersets and contextual authority still require host review.
pub(crate) async fn unaffected_role(
    tx: &mut AnyTransaction<'_>,
    actor: EntityIdentity,
    role: crate::RoleId,
) -> laravel::Result<bool> {
    let key = actor.boundary().key();
    let kind = actor.entity_type();
    let id = actor.id().key();
    let role = role.get();
    Ok(db::query!(tx,"SELECT EXISTS(SELECT 1 FROM authority_principal_roles a
        JOIN authority_role_closure c ON c.boundary_key=a.boundary_key AND c.ancestor_role_id=a.role_id
        WHERE a.boundary_key={key} AND a.principal_type={kind} AND a.principal_key={id} AND c.descendant_role_id={role})")
        .scalar::<bool>().await?==Some(false))
}

pub(crate) async fn unaffected_grant(
    tx: &mut AnyTransaction<'_>,
    actor: EntityIdentity,
    grant: crate::GrantId,
) -> laravel::Result<bool> {
    let key = actor.boundary().key();
    let kind = actor.entity_type();
    let id = actor.id().key();
    let grant = grant.get();
    Ok(db::query!(tx,"SELECT EXISTS(SELECT 1 FROM authority_resource_grants
        WHERE boundary_key={key} AND id={grant} AND subject_type={kind} AND subject_key={id} AND subject_relation IS NULL)")
        .scalar::<bool>().await?==Some(false))
}

/// Trusted reader (not a public endpoint). Candidate payloads are not stored.
#[derive(Debug, Clone, db::FromRow)]
pub struct ApprovalRecord {
    pub id: Uuid,
    pub workflow_key: String,
    pub reviewed_revision: i64,
    pub policy_version: i64,
    pub requester_type: String,
    pub requester_key: String,
    pub approver_type: String,
    pub approver_key: String,
    pub approved_at: Timestamp,
    pub expires_at: Timestamp,
    pub consumed_revision: Option<i64>,
    pub cancelled_at: Option<Timestamp>,
    pub cancelled_by_type: Option<String>,
    pub cancelled_by_key: Option<String>,
}
impl Authority {
    pub async fn approval_record(
        &self,
        boundary: AuthorizationBoundary,
        ticket: ApprovalTicket,
    ) -> laravel::Result<Option<ApprovalRecord>> {
        let conn = self.connection(boundary)?.outside_transaction();
        let key = boundary.key();
        let id = ticket.id();
        db::query!(conn,"SELECT id,workflow_key,reviewed_revision,policy_version,requester_type,requester_key,approver_type,approver_key,
            approved_at,expires_at,consumed_revision,cancelled_at,cancelled_by_type,cancelled_by_key FROM authority_approvals
            WHERE boundary_key={key} AND id={id}").use_write_connection().select_one_as::<ApprovalRecord>().await
    }

    /// Either original participant can cancel an unused ticket with a live
    /// context. Serialize cancellation with issuance/consumption. No revision
    /// bump; cancellation grants no rights.
    pub async fn cancel_approval(
        &self,
        ctx: &AuthorizationContext,
        ticket: ApprovalTicket,
    ) -> laravel::Result<()> {
        self.validate_context(ctx)?;
        crate::consumer::require_transaction_free().await?;
        let b = ctx.boundary();
        let key = b.key();
        let id = ticket.id();
        let kind = ctx.actor().entity_type();
        let actor = ctx.actor().id().key();
        let conn = self.connection(b)?;
        conn.transaction(async |tx|{
            let version=db::query!(tx,"SELECT policy_version FROM authority_boundaries WHERE boundary_key={key} FOR UPDATE").scalar::<i64>().await?
                .ok_or_else(||abort_with(403,"Approval unavailable"))?;
            current_revision(tx,b,version).await?;
            require_live_context(tx,ctx).await?;
            let changed=db::query!(tx,"UPDATE authority_approvals SET cancelled_at=clock_timestamp(),cancelled_by_type={kind},cancelled_by_key={actor}
                WHERE boundary_key={key} AND id={id} AND consumed_revision IS NULL AND cancelled_at IS NULL
                AND ((requester_type={kind} AND requester_key={actor}) OR (approver_type={kind} AND approver_key={actor}))").update().await?;
            if changed!=1 {return Err(abort_with(403,"Approval unavailable"));}
            Ok(())
        }).await
    }
}
