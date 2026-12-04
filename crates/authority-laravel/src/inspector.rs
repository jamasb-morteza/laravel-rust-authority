//! Trusted, read-only diagnostics against the authoritative native writer.
//! Reports are not capabilities and must never be exposed as public denials.
use crate::{
    MetricOperation, PermissionPath, VersionedPolicy, lifecycle, lower, metrics::measure,
    permission_path, value_expr,
};
use authority_core::{
    AuthorizationContext, Decision, Explanation, Identifier, PermissionEffect, Plan, Reason,
    Resource, ResourceId, Rule,
};
use laravel::{
    abort_with,
    db::{self, col},
};
use std::collections::{HashMap, HashSet};

const MAX_IDS: usize = 128;
const FLAGS: usize = 13;

/// Live mapped-permission evidence, not an independently effective Allow.
/// Mandatory predicates and explicit Deny still take precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionPaths {
    pub catalog_present: bool,
    pub direct_allow: bool,
    pub direct_deny: bool,
    pub role_allow: bool,
    pub relationship_allow: bool,
    pub grant_allow: bool,
    pub grant_deny: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionReport {
    pub policy_version: i64,
    pub revision: i64,
    pub explanation: Explanation,
    pub valid_attributes: Option<bool>,
    pub allow_matched: Option<bool>,
    pub deny_matched: Option<bool>,
    pub required_satisfied: Option<bool>,
    pub permission_paths: Option<PermissionPaths>,
}
impl DecisionReport {
    /// Observable overlap of effective Allow and Deny paths on this row.
    /// Not a proof of global policy satisfiability or privilege escalation.
    pub fn conflict(&self) -> bool {
        self.permission_paths
            .as_ref()
            .is_none_or(|p| p.catalog_present)
            && self.allow_matched == Some(true)
            && self.deny_matched == Some(true)
    }
}

#[derive(Debug, Clone)]
pub struct InspectionRow<I> {
    pub id: I,
    /// None deliberately conflates missing/out-of-scope/stale/retired
    /// or expired context. Database failures remain errors.
    pub report: Option<DecisionReport>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactKind {
    NewlyAllowed,
    NewlyDenied,
    UnchangedAllowed,
    UnchangedDenied,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct ImpactRow<I> {
    pub id: I,
    pub current: Option<DecisionReport>,
    pub proposed: Option<DecisionReport>,
    pub change: ImpactKind,
}
#[derive(Debug, Clone)]
pub struct PolicyImpact<I> {
    pub rows: Vec<ImpactRow<I>>,
    pub newly_allowed: usize,
    pub newly_denied: usize,
    pub unchanged_allowed: usize,
    pub unchanged_denied: usize,
    pub unavailable: usize,
    pub proposed_conflicts: usize,
}

impl<R: Resource> VersionedPolicy<R>
where
    R::Id: db::Decode,
{
    /// Trusted operator API: inspect the actual current policy for exact
    /// IDs (1..128 unique). Authorize the inspector separately in the host.
    pub async fn inspect_many(
        &self,
        context: &AuthorizationContext,
        ids: &[ResourceId<R>],
    ) -> laravel::Result<Vec<InspectionRow<R::Id>>> {
        inspect(self, context, ids, None, None).await.map(|rows| {
            rows.into_iter()
                .map(|r| InspectionRow {
                    id: r.id,
                    report: r.current,
                })
                .collect()
        })
    }

    /// Compare a trusted, unpublished static rule set with the current
    /// policy using the same ability, catalog, facts and statement snapshot.
    /// Does not simulate fact changes, issue proofs or publish anything.
    pub async fn simulate(
        &self,
        context: &AuthorizationContext,
        ids: &[ResourceId<R>],
        rules: Vec<Rule<R>>,
    ) -> laravel::Result<PolicyImpact<R::Id>> {
        let candidate = self.bind_candidate(context, rules)?;
        let rows = inspect(self, context, ids, Some(&candidate), None).await?;
        Ok(summarize(rows))
    }
}

pub(crate) fn summarize<I>(rows: Vec<ImpactRow<I>>) -> PolicyImpact<I> {
    let mut impact = PolicyImpact {
        rows,
        newly_allowed: 0,
        newly_denied: 0,
        unchanged_allowed: 0,
        unchanged_denied: 0,
        unavailable: 0,
        proposed_conflicts: 0,
    };
    for row in &impact.rows {
        match row.change {
            ImpactKind::NewlyAllowed => impact.newly_allowed += 1,
            ImpactKind::NewlyDenied => impact.newly_denied += 1,
            ImpactKind::UnchangedAllowed => impact.unchanged_allowed += 1,
            ImpactKind::UnchangedDenied => impact.unchanged_denied += 1,
            ImpactKind::Unavailable => impact.unavailable += 1,
        }
        if row.proposed.as_ref().is_some_and(DecisionReport::conflict) {
            impact.proposed_conflicts += 1;
        }
    }
    impact
}

pub(crate) async fn inspect<R: Resource>(
    policy: &VersionedPolicy<R>,
    context: &AuthorizationContext,
    ids: &[ResourceId<R>],
    candidate: Option<&Plan<R>>,
    object: Option<(&'static str, &str)>,
) -> laravel::Result<Vec<ImpactRow<R::Id>>>
where
    R::Id: db::Decode,
{
    inspect_on(policy, context, ids, candidate, object, None).await
}

pub(crate) async fn inspect_on<R: Resource>(
    policy: &VersionedPolicy<R>,
    context: &AuthorizationContext,
    ids: &[ResourceId<R>],
    candidate: Option<&Plan<R>>,
    object: Option<(&'static str, &str)>,
    transaction: Option<&mut db::AnyTransaction<'_>>,
) -> laravel::Result<Vec<ImpactRow<R::Id>>>
where
    R::Id: db::Decode,
{
    if ids.is_empty()
        || ids.len() > MAX_IDS
        || ids
            .iter()
            .map(|id| id.value())
            .collect::<HashSet<_>>()
            .len()
            != ids.len()
    {
        return Err(abort_with(422, "Inspection requires 1 to 128 distinct IDs"));
    }
    let plan = policy.bind(context)?;
    let boundary = context.boundary();
    let connection = policy.authority().connection(boundary)?;
    let connection = if transaction.is_some() {
        connection
    } else {
        connection.outside_transaction()
    };
    let state = connection
        .table("authority_boundaries")
        .filter(col("boundary_key").eq(boundary.key()))
        .filter(col("policy_version").eq(policy.version()));
    // All flags and both candidate/current predicates use the very same
    // statement and snapshot, with revision selected from that snapshot.
    let mut query = connection
        .table(R::TABLE)
        .filter(db::any(ids.iter().map(|id| {
            col(R::ID_FIELD).eq(value_expr(id.value().as_value()))
        })))
        .filter(db::exists(state.clone()))
        .filter(lifecycle::context_fence(&connection, context))
        .filter(lifecycle::resource_fence::<R>(&connection, boundary))
        .use_write_connection();
    if let Some(tenant) = R::TENANT_FIELD {
        let tenant_id = boundary
            .tenant()
            .ok_or_else(|| abort_with(403, "Inspection boundary mismatch"))?;
        query = query.filter(col(tenant).eq(value_expr(tenant_id.as_value())));
    }
    if let Some((field, object)) = object {
        query = query.filter(col(field).eq(object.to_owned()));
    }
    let mut columns = vec![
        db::Selection::from(R::ID_FIELD),
        state.select(["revision"]).alias("inspection_revision"),
    ];
    append_flags(&mut columns, &connection, &plan, "current");
    if let Some(candidate) = candidate {
        append_flags(&mut columns, &connection, candidate, "proposed");
    }
    let sql = query.select(columns).to_sql()?;
    if sql.bindings().len() > 32_000 || sql.text().len() > 2_097_152 {
        return Err(abort_with(
            422,
            "Inspection statement exceeds complexity limit",
        ));
    }
    let rows = if let Some(tx) = transaction {
        measure(
            policy.authority().metrics(),
            MetricOperation::InspectorSql,
            crate::mutation::execute_select(tx, &sql),
        )
        .await?
    } else {
        let mut statement = connection
            .query(db::sqlx::AssertSqlSafe(sql.text().to_owned()))
            .use_write_connection();
        for binding in sql.bindings() {
            statement = statement.bind(binding.clone());
        }
        measure(
            policy.authority().metrics(),
            MetricOperation::InspectorSql,
            statement.select(),
        )
        .await?
    };
    let mut found = HashMap::new();
    for row in rows {
        let id = row.try_get::<R::Id>(0usize)?;
        let revision = row.try_get::<i64>(1usize)?;
        let current = decode(&row, 2, policy.version(), revision)?;
        let proposed = if candidate.is_some() {
            Some(decode(&row, 2 + FLAGS, policy.version(), revision)?)
        } else {
            None
        };
        if found.insert(id, (current, proposed)).is_some() {
            return Err(abort_with(503, "Ambiguous inspection identity"));
        }
    }
    Ok(ids
        .iter()
        .map(|id| {
            let id = id.value();
            let (current, proposed) = match found.remove(&id) {
                Some((current, proposed)) => (Some(current), proposed),
                None => (None, None),
            };
            let change = match (&current, &proposed) {
                (Some(c), Some(p)) => match (
                    c.explanation.decision.allowed(),
                    p.explanation.decision.allowed(),
                ) {
                    (false, true) => ImpactKind::NewlyAllowed,
                    (true, false) => ImpactKind::NewlyDenied,
                    (true, true) => ImpactKind::UnchangedAllowed,
                    (false, false) => ImpactKind::UnchangedDenied,
                },
                _ => ImpactKind::Unavailable,
            };
            ImpactRow {
                id,
                current,
                proposed,
                change,
            }
        })
        .collect())
}

fn append_flags<R: Resource>(
    columns: &mut Vec<db::Selection>,
    connection: &db::AnyConnection,
    plan: &Plan<R>,
    prefix: &str,
) {
    let d = plan.diagnostics();
    for (name, predicate) in [
        ("decision", plan.predicate()),
        ("valid", &d.valid_attributes),
        ("allow", d.allow),
        ("deny", d.deny),
        ("required", d.constraints),
    ] {
        columns.push(db::expr(lower(connection, predicate)).alias(format!("{prefix}_{name}")));
    }
    let paths = [
        ("catalog", PermissionPath::Catalog, PermissionEffect::Allow),
        (
            "direct_allow",
            PermissionPath::Direct,
            PermissionEffect::Allow,
        ),
        (
            "direct_deny",
            PermissionPath::Direct,
            PermissionEffect::Deny,
        ),
        ("role_allow", PermissionPath::Role, PermissionEffect::Allow),
        (
            "relationship_allow",
            PermissionPath::Relationship,
            PermissionEffect::Allow,
        ),
        (
            "grant_allow",
            PermissionPath::Grant,
            PermissionEffect::Allow,
        ),
        ("grant_deny", PermissionPath::Grant, PermissionEffect::Deny),
    ];
    columns.push(db::expr(d.mapped_permission.is_some()).alias(format!("{prefix}_mapped")));
    for (name, path, effect) in paths {
        let condition = d
            .mapped_permission
            .map(|check| {
                let mut check = check.clone();
                check.effect = effect;
                permission_path(connection, &check, path)
            })
            .unwrap_or_else(|| db::expr(false).into());
        columns.push(db::expr(condition).alias(format!("{prefix}_{name}")));
    }
}
fn decode(
    row: &db::AnyRow,
    start: usize,
    policy_version: i64,
    revision: i64,
) -> laravel::Result<DecisionReport> {
    let effective = row.try_get::<Option<bool>>(start)?;
    let valid_attributes = row.try_get::<Option<bool>>(start + 1)?;
    let allow_matched = row.try_get::<Option<bool>>(start + 2)?;
    let deny_matched = row.try_get::<Option<bool>>(start + 3)?;
    let required_satisfied = row.try_get::<Option<bool>>(start + 4)?;
    let permission_paths = if row.try_get::<bool>(start + 5)? {
        Some(PermissionPaths {
            catalog_present: row.try_get(start + 6)?,
            direct_allow: row.try_get(start + 7)?,
            direct_deny: row.try_get(start + 8)?,
            role_allow: row.try_get(start + 9)?,
            relationship_allow: row.try_get(start + 10)?,
            grant_allow: row.try_get(start + 11)?,
            grant_deny: row.try_get(start + 12)?,
        })
    } else {
        None
    };
    // Actual final predicate is authoritative, not a reconstructed
    // decision from flags. SQL UNKNOWN always fails closed.
    let (decision, reason) = if effective == Some(true) {
        (Decision::Allowed, Reason::Allowed)
    } else if valid_attributes != Some(true) {
        (Decision::Indeterminate, Reason::MissingOrInvalidAttribute)
    } else if permission_paths
        .as_ref()
        .is_some_and(|p| !p.catalog_present)
    {
        (
            Decision::Indeterminate,
            Reason::ExternalAuthorizationRequired,
        )
    } else if deny_matched == Some(true) {
        (Decision::Denied, Reason::ExplicitDeny)
    } else if required_satisfied == Some(false) {
        (Decision::Denied, Reason::RequiredConstraint)
    } else if deny_matched.is_none() || required_satisfied.is_none() || allow_matched.is_none() {
        (Decision::Indeterminate, Reason::MissingOrInvalidAttribute)
    } else if allow_matched == Some(false) {
        (Decision::Denied, Reason::NoApplicableAllow)
    } else {
        // No path can turn an unexplained false predicate into an Allow.
        (Decision::Indeterminate, Reason::MissingOrInvalidAttribute)
    };
    Ok(DecisionReport {
        policy_version,
        revision,
        explanation: Explanation { decision, reason },
        valid_attributes,
        allow_matched,
        deny_matched,
        required_satisfied,
        permission_paths,
    })
}
