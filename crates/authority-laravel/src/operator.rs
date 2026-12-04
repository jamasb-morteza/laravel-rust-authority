//! Guarded operator diagnostics. Trusted host configuration, exact row scope,
//! independent approval for simulations, durable audit before disclosure.
use crate::{
    ApprovalTicket, ApprovalUse, Authority, InspectionRow, PolicyImpact, VersionedPolicy,
    approval::{self, Command},
    inspector,
    lifecycle::require_live_context,
    lower,
    mutation::execute_select,
    value_expr,
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, Identifier, Plan, Resource, ResourceId, Rule, Uuid,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col},
    time::Timestamp,
};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAction {
    Inspect,
    Simulate,
    Impact,
}
impl OperatorAction {
    fn key(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Simulate => "simulate",
            Self::Impact => "impact",
        }
    }
}

/// Candidate inputs are exact typed rules or a bounded dynamic manifest.
/// No arbitrary closures that return diagnostics or publish changes.
pub enum OperatorRequest<'a, R: Resource> {
    Inspect,
    Simulate(&'a [Rule<R>]),
    Impact(&'a [Rule<R>]),
    #[cfg(feature = "dynamic-policy")]
    SimulateManifest(&'a str),
    #[cfg(feature = "dynamic-policy")]
    ImpactManifest(&'a str),
}
impl<R: Resource> OperatorRequest<'_, R> {
    pub fn action(&self) -> OperatorAction {
        match self {
            Self::Inspect => OperatorAction::Inspect,
            Self::Simulate(_) => OperatorAction::Simulate,
            Self::Impact(_) => OperatorAction::Impact,
            #[cfg(feature = "dynamic-policy")]
            Self::SimulateManifest(_) => OperatorAction::Simulate,
            #[cfg(feature = "dynamic-policy")]
            Self::ImpactManifest(_) => OperatorAction::Impact,
        }
    }
}

/// Summary-only impact does not disclose row reports or IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorImpact {
    pub newly_allowed: usize,
    pub newly_denied: usize,
    pub unchanged_allowed: usize,
    pub unchanged_denied: usize,
    pub unavailable: usize,
    pub proposed_conflicts: usize,
}
pub enum OperatorReport<I> {
    Inspection(Vec<InspectionRow<I>>),
    Simulation(PolicyImpact<I>),
    Impact(OperatorImpact),
}

#[cfg(feature = "dynamic-policy")]
type ManifestCompiler<R> =
    fn(&crate::DynamicPolicy<R>, &AuthorizationContext, &str) -> laravel::Result<Plan<R>>;

/// Fixed target, exact action, independently configured operator row policy
/// and optional approval row policy. Never derive these from request data.
pub struct GuardedOperator<'a, R: Resource> {
    workflow_key: &'a str,
    target: &'a VersionedPolicy<R>,
    operator: &'a VersionedPolicy<R>,
    approver: Option<&'a VersionedPolicy<R>>,
    action: OperatorAction,
    durable_approval: bool,
    #[cfg(feature = "dynamic-policy")]
    dynamic: Option<&'a crate::DynamicPolicy<R>>,
    // The dynamic constructor installs only a trusted, typed candidate compiler.
    #[cfg(feature = "dynamic-policy")]
    compile_manifest: Option<ManifestCompiler<R>>,
}

impl<'a, R: Resource> GuardedOperator<'a, R> {
    pub fn new(
        workflow_key: &'a str,
        target: &'a VersionedPolicy<R>,
        operator: &'a VersionedPolicy<R>,
        action: OperatorAction,
        approver: Option<&'a VersionedPolicy<R>>,
    ) -> laravel::Result<Self> {
        let compatible = |policy: &VersionedPolicy<R>| {
            std::sync::Arc::ptr_eq(&target.authority().registry, &policy.authority().registry)
                && target.authority().connection == policy.authority().connection
                && target.version() == policy.version()
        };
        if !crate::consumer::valid_consumer_key(workflow_key)
            || !compatible(operator)
            || std::ptr::eq(target, operator)
            || (action != OperatorAction::Inspect && approver.is_none())
            || approver.is_some_and(|p| {
                !compatible(p) || std::ptr::eq(p, target) || std::ptr::eq(p, operator)
            })
        {
            return Err(abort_with(422, "Invalid operator policy configuration"));
        }
        Ok(Self {
            workflow_key,
            target,
            operator,
            approver,
            action,
            durable_approval: false,
            #[cfg(feature = "dynamic-policy")]
            dynamic: None,
            #[cfg(feature = "dynamic-policy")]
            compile_manifest: None,
        })
    }

    #[cfg(feature = "dynamic-policy")]
    pub fn dynamic(
        workflow_key: &'a str,
        target: &'a crate::DynamicPolicy<R>,
        operator: &'a VersionedPolicy<R>,
        action: OperatorAction,
        approver: Option<&'a VersionedPolicy<R>>,
    ) -> laravel::Result<Self>
    where
        R: authority_core::DynamicResource,
    {
        let mut workflow = Self::new(
            workflow_key,
            target.operator_policy(),
            operator,
            action,
            approver,
        )?;
        workflow.dynamic = Some(target);
        workflow.compile_manifest = Some(crate::DynamicPolicy::<R>::operator_candidate);
        Ok(workflow)
    }

    /// Enforce durable single-use approvals on this configured workflow.
    pub fn require_durable_approval(mut self) -> laravel::Result<Self> {
        if self.approver.is_none() {
            return Err(abort_with(422, "Independent approval policy required"));
        }
        self.durable_approval = true;
        Ok(self)
    }

    fn validate_request(
        &self,
        operator: &AuthorizationContext,
        ids: &[ResourceId<R>],
        request: &OperatorRequest<'_, R>,
    ) -> laravel::Result<()> {
        self.operator.authority().validate_context(operator)?;
        if request.action() != self.action
            || ids.is_empty()
            || ids.len() > 128
            || ids
                .iter()
                .map(|id| id.value())
                .collect::<HashSet<_>>()
                .len()
                != ids.len()
        {
            return Err(abort_with(422, "Invalid operator request"));
        }
        #[cfg(feature = "dynamic-policy")]
        if self
            .dynamic
            .is_some_and(|d| d.operator_scope().0 != operator.boundary())
        {
            return Err(abort_with(403, "Operator boundary mismatch"));
        }
        Ok(())
    }

    fn command(
        &self,
        subject: &AuthorizationContext,
        ids: &[ResourceId<R>],
        request: &OperatorRequest<'_, R>,
    ) -> laravel::Result<Command> {
        let mut c = Command::new("operator_read");
        c.push(self.action.key());
        c.push(R::AUTHORITY_KEY);
        // Workflow key is trusted configuration identifying the fixed target ability.
        c.identity(subject.actor());
        c.identity(subject.principal());
        let v = subject
            .verification()
            .ok_or_else(|| abort_with(403, "Verified subject required"))?;
        c.integer(v.generation());
        c.integer(v.valid_until_unix());
        c.authentication(v.method());
        c.integer(ids.len() as i64);
        for id in ids {
            c.push(id.value().revision_key());
        }
        if let Some((field, object)) = self.object() {
            c.push(field);
            c.push(object);
        }
        #[cfg(feature = "dynamic-policy")]
        if let Some(d) = self.dynamic {
            c.push(d.logical_ability());
        }
        match request {
            OperatorRequest::Inspect => {}
            OperatorRequest::Simulate(rules) | OperatorRequest::Impact(rules) => {
                // Validate first; all rules must target the fixed ability.
                // Structural framing is explicit, never based on enum discriminants.
                if rules.iter().any(|r| r.ability != self.target.ability()) {
                    return Err(abort_with(422, "Candidate must target configured ability"));
                }
                self.candidate(subject, request)?;
                c.integer(rules.len() as i64);
                for rule in *rules {
                    c.push(match rule.effect {
                        authority_core::Effect::Allow => "allow",
                        authority_core::Effect::Deny => "deny",
                        authority_core::Effect::Require => "require",
                    });
                    c.expression(&rule.when)?;
                }
            }
            #[cfg(feature = "dynamic-policy")]
            OperatorRequest::SimulateManifest(source) | OperatorRequest::ImpactManifest(source) => {
                self.candidate(subject, request)?;
                c.push(source);
            }
        }
        Ok(c)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn approve<F>(
        &self,
        operator: &AuthorizationContext,
        subject: &AuthorizationContext,
        approver: &AuthorizationContext,
        ids: &[ResourceId<R>],
        request: OperatorRequest<'_, R>,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        R::Id: db::Decode,
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            Option<&AuthorizationContext>,
            &[ResourceId<R>],
            &OperatorRequest<'_, R>,
        ) -> laravel::Result<bool>,
    {
        self.validate_request(operator, ids, &request)?;
        let authority = self.operator.authority();
        authority.validate_context(subject)?;
        if !self.durable_approval
            || subject.boundary() != operator.boundary()
            || !independent(approver, subject)
        {
            return Err(abort_with(403, "Independent operator approval required"));
        }
        let command = self.command(subject, ids, &request)?;
        let conn = authority.connection(operator.boundary())?;
        approval::issue(
            authority,
            self.target.version(),
            self.workflow_key,
            operator,
            approver,
            &command,
            ttl,
            async |tx, revision| {
                if !subject_live(tx, &conn, subject).await?
                    || !self
                        .guard(tx, &conn, self.operator, operator, ids, revision, true)
                        .await?
                    || !self
                        .approval_guard(tx, &conn, Some(approver), ids, revision)
                        .await?
                    || !verify(tx, operator, subject, Some(approver), ids, &request).await?
                {
                    return Ok(false);
                }
                Ok(subject_live(tx, &conn, subject).await?
                    && self
                        .guard(tx, &conn, self.operator, operator, ids, revision, false)
                        .await?
                    && self
                        .approval_guard(tx, &conn, Some(approver), ids, revision)
                        .await?)
            },
        )
        .await
    }

    fn object(&self) -> Option<(&'static str, &str)> {
        #[cfg(feature = "dynamic-policy")]
        if let Some(dynamic) = self.dynamic {
            let (_, field, object) = dynamic.operator_scope();
            return Some((field, object));
        }
        None
    }

    fn candidate(
        &self,
        subject: &AuthorizationContext,
        request: &OperatorRequest<'_, R>,
    ) -> laravel::Result<Option<Plan<R>>> {
        match request {
            OperatorRequest::Inspect => Ok(None),
            OperatorRequest::Simulate(rules) | OperatorRequest::Impact(rules) => {
                if rules.len() > 256 {
                    return Err(abort_with(422, "Candidate exceeds rule limit"));
                }
                if self.object().is_some() {
                    return Err(abort_with(422, "Dynamic candidate requires manifest"));
                }
                self.target
                    .bind_candidate(subject, rules.to_vec())
                    .map(Some)
            }
            #[cfg(feature = "dynamic-policy")]
            OperatorRequest::SimulateManifest(source) | OperatorRequest::ImpactManifest(source) => {
                let (Some(dynamic), Some(compile)) = (self.dynamic, self.compile_manifest) else {
                    return Err(abort_with(
                        422,
                        "Manifest requires dynamic operator workflow",
                    ));
                };
                compile(dynamic, subject, source).map(Some)
            }
        }
    }

    /// The verifier is trusted READ-ONLY host code: check authentication,
    /// membership, exact subject/IDs/candidate/action and operation-bound
    /// approval (including real-person independence). No writes or external
    /// effects. No detached permit. The transaction locks the boundary and
    /// all authorized target rows; successful audit commits before disclosure.
    pub async fn run<F>(
        &self,
        operator: &AuthorizationContext,
        subject: &AuthorizationContext,
        approval: Option<&AuthorizationContext>,
        ids: &[ResourceId<R>],
        request: OperatorRequest<'_, R>,
        verify: F,
    ) -> laravel::Result<OperatorReport<R::Id>>
    where
        R::Id: db::Decode,
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            Option<&AuthorizationContext>,
            &[ResourceId<R>],
            &OperatorRequest<'_, R>,
        ) -> laravel::Result<bool>,
    {
        self.run_inner(operator, subject, approval, ids, request, None, verify)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_approved<F>(
        &self,
        operator: &AuthorizationContext,
        subject: &AuthorizationContext,
        ticket: ApprovalUse,
        ids: &[ResourceId<R>],
        request: OperatorRequest<'_, R>,
        verify: F,
    ) -> laravel::Result<OperatorReport<R::Id>>
    where
        R::Id: db::Decode,
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            Option<&AuthorizationContext>,
            &[ResourceId<R>],
            &OperatorRequest<'_, R>,
        ) -> laravel::Result<bool>,
    {
        self.run_inner(
            operator,
            subject,
            Some(&ticket.approver),
            ids,
            request,
            Some(ticket),
            verify,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_inner<F>(
        &self,
        operator: &AuthorizationContext,
        subject: &AuthorizationContext,
        approval: Option<&AuthorizationContext>,
        ids: &[ResourceId<R>],
        request: OperatorRequest<'_, R>,
        ticket: Option<ApprovalUse>,
        verify: F,
    ) -> laravel::Result<OperatorReport<R::Id>>
    where
        R::Id: db::Decode,
        F: AsyncFnOnce(
            &mut AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            Option<&AuthorizationContext>,
            &[ResourceId<R>],
            &OperatorRequest<'_, R>,
        ) -> laravel::Result<bool>,
    {
        if self.durable_approval != ticket.is_some() {
            return Err(abort_with(403, "Durable operator approval required"));
        }
        let authority = self.operator.authority();
        authority.validate_context(operator)?;
        let boundary = operator.boundary();
        if request.action() != self.action
            || ids.is_empty()
            || ids.len() > 128
            || ids
                .iter()
                .map(|id| id.value())
                .collect::<HashSet<_>>()
                .len()
                != ids.len()
        {
            return Err(abort_with(422, "Invalid operator request"));
        }
        #[cfg(feature = "dynamic-policy")]
        if self
            .dynamic
            .is_some_and(|d| d.operator_scope().0 != boundary)
        {
            return Err(abort_with(403, "Operator boundary mismatch"));
        }
        let connection = authority.connection(boundary)?;
        // No joining a host transaction: never disclose before audit commit.
        crate::consumer::require_transaction_free().await?;
        let key = boundary.key();
        let version = self.target.version();
        let result = Box::pin(connection.transaction(async |tx| {
            let revision = crate::revision::current_revision(tx,boundary,version).await?;
            // Lock the same boundary row that all revisioned writes update.
            // Re-read after acquiring the lock: no stale version/revision.
            let locked = db::query!(tx,"SELECT revision FROM authority_boundaries WHERE boundary_key={key} AND policy_version={version} FOR UPDATE").scalar::<i64>().await?;
            let Some(revision) = locked.filter(|r| *r>=revision) else { return Err(abort_with(503,"Operator policy unavailable")); };
            require_live_context(tx,operator).await?;
            let valid_subject = subject.boundary()==boundary && authority.validate_context(subject).is_ok();
            let valid_approval = match (self.approver, approval) {
                (None,None) => true,
                (Some(_),Some(a)) => a.boundary()==boundary && authority.validate_context(a).is_ok()
                    && independent(a,operator) && independent(a,subject),
                _ => false,
            };
            let allowed = valid_subject && valid_approval &&
                self.guard(tx,&connection,self.operator,operator,ids,revision,true).await? &&
                self.approval_guard(tx,&connection,approval,ids,revision).await?;
            if !allowed {
                self.audit(tx,operator,None,None,ids,revision).await?;
                return Ok(None);
            }
            if !subject_live(tx,&connection,subject).await? {
                self.audit(tx,operator,None,None,ids,revision).await?;
                return Ok(None);
            }
            if !verify(tx,operator,subject,approval,ids,&request).await? ||
                !self.guard(tx,&connection,self.operator,operator,ids,revision,false).await? ||
                !self.approval_guard(tx,&connection,approval,ids,revision).await?
            {
                self.audit(tx,operator,None,None,ids,revision).await?;
                return Ok(None);
            }
            let candidate = self.candidate(subject,&request)?;
            let rows = inspector::inspect_on(self.target,subject,ids,candidate.as_ref(),self.object(),Some(tx)).await?;
            // Recheck temporal predicates after potentially expensive inspection.
            if !subject_live(tx,&connection,subject).await? ||
                !self.guard(tx,&connection,self.operator,operator,ids,revision,false).await? ||
                !self.approval_guard(tx,&connection,approval,ids,revision).await?
            {
                self.audit(tx,operator,None,None,ids,revision).await?;
                return Ok(None);
            }
            let audit_id=self.audit(tx,operator,Some(subject),approval,ids,revision).await?;
            if let Some(ticket)=ticket {
                let command=self.command(subject,ids,&request)?;
                if !approval::consume_read(tx,authority,version,self.workflow_key,operator,ticket,&command,revision,audit_id).await? {
                    return Err(abort_with(403,"Approval unavailable"));
                }
            }
            let report = match self.action {
                OperatorAction::Inspect => OperatorReport::Inspection(rows.into_iter().map(|r| InspectionRow{id:r.id,report:r.current}).collect()),
                OperatorAction::Simulate => OperatorReport::Simulation(inspector::summarize(rows)),
                OperatorAction::Impact => {
                    let i=inspector::summarize(rows);
                    OperatorReport::Impact(OperatorImpact{newly_allowed:i.newly_allowed,newly_denied:i.newly_denied,unchanged_allowed:i.unchanged_allowed,unchanged_denied:i.unchanged_denied,unavailable:i.unavailable,proposed_conflicts:i.proposed_conflicts})
                }
            };
            Ok(Some(report))
        })).await?;
        result.ok_or_else(|| abort_with(403, "Operator authorization denied"))
    }

    async fn approval_guard(
        &self,
        tx: &mut AnyTransaction<'_>,
        connection: &db::AnyConnection,
        approval: Option<&AuthorizationContext>,
        ids: &[ResourceId<R>],
        revision: i64,
    ) -> laravel::Result<bool>
    where
        R::Id: db::Decode,
    {
        match (self.approver, approval) {
            (None, None) => Ok(true),
            (Some(p), Some(a)) => self.guard(tx, connection, p, a, ids, revision, false).await,
            _ => Ok(false),
        }
    }

    // These arguments are the exact transaction-bound row guard, not caller SQL.
    #[allow(clippy::too_many_arguments)]
    async fn guard(
        &self,
        tx: &mut AnyTransaction<'_>,
        connection: &db::AnyConnection,
        policy: &VersionedPolicy<R>,
        context: &AuthorizationContext,
        ids: &[ResourceId<R>],
        revision: i64,
        lock: bool,
    ) -> laravel::Result<bool>
    where
        R::Id: db::Decode,
    {
        let plan = policy.bind(context)?;
        let mut query = connection
            .table(R::TABLE)
            .filter(db::any(ids.iter().map(|id| {
                col(R::ID_FIELD).eq(value_expr(id.value().as_value()))
            })))
            .filter(
                lower(connection, plan.predicate()) & policy.fence(connection, context, revision),
            )
            .select([R::ID_FIELD])
            .order_by(R::ID_FIELD);
        if let Some((field, object)) = self.object() {
            query = query.filter(col(field).eq(object.to_owned()));
        }
        if lock {
            query = query.lock_for_update();
        }
        let sql = query.to_sql()?;
        if sql.bindings().len() > 32_000 || sql.text().len() > 2_097_152 {
            return Err(abort_with(422, "Operator scope exceeds complexity limit"));
        }
        let rows = execute_select(tx, &sql).await?;
        // Exact set, no partial disclosure; duplicate physical IDs fail closed.
        let mut found = HashSet::new();
        for row in &rows {
            found.insert(row.try_get::<R::Id>(0usize)?);
        }
        Ok(rows.len() == ids.len()
            && found.len() == ids.len()
            && ids.iter().all(|id| found.contains(&id.value())))
    }

    async fn audit(
        &self,
        tx: &mut AnyTransaction<'_>,
        operator: &AuthorizationContext,
        subject: Option<&AuthorizationContext>,
        approval: Option<&AuthorizationContext>,
        ids: &[ResourceId<R>],
        revision: i64,
    ) -> laravel::Result<i64> {
        let key = operator.boundary().key();
        let version = self.target.version();
        let action = self.action.key();
        let workflow_key = self.workflow_key;
        let outcome = if subject.is_some() {
            "allowed"
        } else {
            "denied"
        };
        let actor = operator.actor();
        let actor_type = actor.entity_type();
        let actor_key = actor.id().key();
        let subject_type = subject.map(|s| s.actor().entity_type());
        let subject_key = subject.map(|s| s.actor().id().key());
        let approver_type = approval.map(|a| a.actor().entity_type());
        let approver_key = approval.map(|a| a.actor().id().key());
        let resource_type = R::AUTHORITY_KEY;
        let object_key = self.object().map(|(_, object)| object);
        #[cfg(feature = "dynamic-policy")]
        let logical_ability = self.dynamic.map(|d| d.logical_ability());
        #[cfg(not(feature = "dynamic-policy"))]
        let logical_ability: Option<&str> = None;
        let requested_count = ids.len() as i32;
        let resource_keys = subject.map(|_| {
            ids.iter()
                .map(|id| id.value().revision_key())
                .collect::<Vec<_>>()
                .join(",")
        });
        let correlation_id = self.operator.authority().audit_correlation;
        db::query!(tx,"INSERT INTO authority_operator_audit(boundary_key,revision,policy_version,workflow_key,action,outcome,actor_type,actor_key,subject_type,subject_key,approver_type,approver_key,resource_type,object_key,logical_ability,requested_count,resource_keys,correlation_id) VALUES ({key},{revision},{version},{workflow_key},{action},{outcome},{actor_type},{actor_key},{subject_type},{subject_key},{approver_type},{approver_key},{resource_type},{object_key},{logical_ability},{requested_count},{resource_keys},{correlation_id}) RETURNING id").scalar::<i64>().await?.ok_or_else(||abort_with(503,"Operator audit unavailable"))
    }
}

// A stale subject is a known denial, not a database failure. The actor
// has already been authenticated and may safely be attributed to the audit.
async fn subject_live(
    tx: &mut AnyTransaction<'_>,
    connection: &db::AnyConnection,
    subject: &AuthorizationContext,
) -> laravel::Result<bool> {
    let query = connection
        .table("authority_boundaries")
        .filter(col("boundary_key").eq(subject.boundary().key()))
        .filter(crate::lifecycle::context_fence(connection, subject))
        .select(["revision"]);
    Ok(execute_select(tx, &query.to_sql()?).await?.len() == 1)
}

fn independent(a: &AuthorizationContext, b: &AuthorizationContext) -> bool {
    a.actor() != b.actor()
        && a.actor() != b.principal()
        && a.principal() != b.actor()
        && a.principal() != b.principal()
}

/// Trusted administrative audit reader, not a public endpoint.
#[derive(Debug, Clone, db::FromRow)]
pub struct OperatorAuditEvent {
    pub id: i64,
    pub revision: i64,
    pub policy_version: i64,
    pub workflow_key: String,
    pub action: String,
    pub outcome: String,
    pub actor_type: String,
    pub actor_key: String,
    pub subject_type: Option<String>,
    pub subject_key: Option<String>,
    pub approver_type: Option<String>,
    pub approver_key: Option<String>,
    pub resource_type: String,
    pub object_key: Option<String>,
    pub logical_ability: Option<String>,
    pub requested_count: i32,
    pub resource_keys: Option<String>,
    pub correlation_id: Option<Uuid>,
    pub occurred_at: Timestamp,
}
impl Authority {
    /// Trusted operator audit maintenance. Host independently authorizes access.
    pub async fn operator_audit_after(
        &self,
        boundary: AuthorizationBoundary,
        after: i64,
        limit: u32,
    ) -> laravel::Result<Vec<OperatorAuditEvent>> {
        if after < 0 || !(1..=500).contains(&limit) {
            return Err(abort_with(422, "Invalid operator audit page"));
        }
        let conn = self.connection(boundary)?.outside_transaction();
        let key = boundary.key();
        let limit = i64::from(limit);
        db::query!(conn,"SELECT id,revision,policy_version,workflow_key,action,outcome,actor_type,actor_key,subject_type,subject_key,approver_type,approver_key,resource_type,object_key,logical_ability,requested_count,resource_keys,correlation_id,occurred_at FROM authority_operator_audit WHERE boundary_key={key} AND id>{after} ORDER BY id LIMIT {limit}").use_write_connection().select_as::<OperatorAuditEvent>().await
    }
}
