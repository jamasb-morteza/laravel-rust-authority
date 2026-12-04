//! Durable, transaction-coupled security fact auditing and native event relay.
use crate::Authority;
use authority_core::{AuthorizationBoundary, EntityIdentity, Uuid};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
    time::Timestamp,
};

/// A committed change envelope. IDs are pseudonymous, not anonymous.
/// Only trusted audit readers may access these records.
#[derive(Debug, Clone, db::FromRow)]
pub struct AuditEvent {
    pub boundary_key: String,
    pub revision: i64,
    pub policy_version: i64,
    pub action: String,
    pub actor_type: Option<String>,
    pub actor_key: Option<String>,
    pub approver_type: Option<String>,
    pub approver_key: Option<String>,
    pub resource_type: Option<String>,
    pub resource_key: Option<String>,
    pub target_type: Option<String>,
    pub target_key: Option<String>,
    pub correlation_id: Option<Uuid>,
    pub affected_resources: String,
    pub occurred_at: Timestamp,
}

/// An actual changed security fact; JSON is opaque historical data, never
/// executable policy input. Host model values are not captured.
#[derive(Debug, Clone, db::FromRow)]
pub struct AuditChange {
    pub id: i64,
    pub revision: i64,
    pub fact_table: String,
    pub operation: String,
    pub before_fact: Option<String>,
    pub after_fact: Option<String>,
}

/// Minimal internal Laravel event. Consumers deduplicate by boundary/revision.
/// Sensitive fact snapshots and actor identifiers are not sent to listeners.
#[derive(Debug, Clone)]
pub struct AuthorizationRevisionChanged {
    pub boundary_key: String,
    pub revision: i64,
    pub policy_version: i64,
    pub action: String,
}

/// Trusted maintenance/worker interface, not a request-facing endpoint.
/// Host must authorize audit inspection and event relay independently.
pub struct AuditStore {
    authority: Authority,
}
impl AuditStore {
    pub(crate) fn new(authority: Authority) -> Self {
        Self { authority }
    }

    /// Page committed envelopes, strictly ascending per boundary. Start at -1
    /// for the provisioning event (revision zero). Max 500 per call.
    pub async fn events_after(
        &self,
        boundary: AuthorizationBoundary,
        after: i64,
        limit: u32,
    ) -> laravel::Result<Vec<AuditEvent>> {
        if after < -1 || limit == 0 || limit > 500 {
            return Err(abort_with(422, "Invalid audit page"));
        }
        let key = boundary.key();
        let limit = i64::from(limit);
        let conn = self.authority.connection(boundary)?.outside_transaction();
        db::query!(
            conn,
            "SELECT boundary_key,revision,policy_version,action,actor_type,actor_key,
            approver_type,approver_key,resource_type,resource_key,target_type,target_key,correlation_id,affected_resources::text AS affected_resources,occurred_at
            FROM authority_audit_events WHERE boundary_key={key} AND revision>{after}
            ORDER BY revision LIMIT {limit}"
        )
        .use_write_connection()
        .select_as::<AuditEvent>()
        .await
    }

    /// Exact revision, paginated actual fact changes. No unrestricted builder.
    pub async fn changes_after(
        &self,
        boundary: AuthorizationBoundary,
        revision: i64,
        after: i64,
        limit: u32,
    ) -> laravel::Result<Vec<AuditChange>> {
        if revision < 0 || after < 0 || limit == 0 || limit > 500 {
            return Err(abort_with(422, "Invalid audit change page"));
        }
        let key = boundary.key();
        let limit = i64::from(limit);
        let conn = self.authority.connection(boundary)?.outside_transaction();
        db::query!(conn,"SELECT id,revision,fact_table,operation,before_fact::text AS before_fact,after_fact::text AS after_fact
            FROM authority_audit_changes WHERE boundary_key={key} AND revision={revision} AND id>{after}
            ORDER BY id LIMIT {limit}").use_write_connection().select_as::<AuditChange>().await
    }

    /// Run in a native Laravel application scope, OUTSIDE a database
    /// transaction. Dispatch a page of committed revision events. Caller
    /// persists the returned cursor only after success; replay is at-least-once
    /// and listener failure leaves audit rows intact. No exactly-once claim.
    pub async fn dispatch_after(
        &self,
        boundary: AuthorizationBoundary,
        after: i64,
        limit: u32,
    ) -> laravel::Result<i64> {
        crate::consumer::require_transaction_free().await?;
        let mut cursor = after;
        for event in self.events_after(boundary, after, limit).await? {
            laravel::event::dispatch(AuthorizationRevisionChanged {
                boundary_key: event.boundary_key,
                revision: event.revision,
                policy_version: event.policy_version,
                action: event.action,
            })
            .await?;
            cursor = event.revision;
        }
        Ok(cursor)
    }
}

pub(crate) struct AuditMeta {
    pub action: &'static str,
    pub actor: Option<EntityIdentity>,
    pub resource: Option<(&'static str, String)>,
}
impl AuditMeta {
    pub(crate) fn maintenance(action: &'static str) -> Self {
        Self {
            action,
            actor: None,
            resource: None,
        }
    }
    pub(crate) fn guarded(
        action: &'static str,
        actor: EntityIdentity,
        resource: Option<(&'static str, String)>,
    ) -> Self {
        Self {
            action,
            actor: Some(actor),
            resource,
        }
    }
}

pub(crate) async fn begin_event(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    revision: i64,
    version: i64,
    meta: AuditMeta,
    correlation_id: Option<Uuid>,
) -> laravel::Result<()> {
    if meta.actor.is_some_and(|actor| actor.boundary() != boundary) {
        return Err(abort_with(403, "Invalid audit actor boundary"));
    }
    let key = boundary.key();
    let action = meta.action;
    let actor_type = meta.actor.map(|actor| actor.entity_type());
    let actor_key = meta.actor.map(|actor| actor.id().key());
    let (resource_type, resource_key) = match meta.resource {
        Some((kind, id)) => (Some(kind), Some(id)),
        None => (None, None),
    };
    db::query!(tx,"INSERT INTO authority_audit_events
        (boundary_key,revision,policy_version,action,actor_type,actor_key,resource_type,resource_key,correlation_id)
        VALUES ({key},{revision},{version},{action},{actor_type},{actor_key},{resource_type},{resource_key},{correlation_id})").insert().await?;
    Ok(())
}

pub(crate) async fn record_approver(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    approver: EntityIdentity,
) -> laravel::Result<()> {
    let key = boundary.key();
    let approver_type = approver.entity_type();
    let approver_key = approver.id().key();
    let updated=db::query!(tx,"UPDATE authority_audit_events e SET approver_type={approver_type},approver_key={approver_key}
        FROM authority_boundaries b WHERE b.boundary_key={key} AND e.boundary_key=b.boundary_key
          AND e.revision=b.revision AND e.transaction_key=pg_current_xact_id()::text").update().await?;
    if updated != 1 {
        return Err(abort_with(503, "Audit event unavailable"));
    }
    Ok(())
}

pub(crate) async fn record_target(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    target: EntityIdentity,
) -> laravel::Result<()> {
    if target.boundary() != boundary {
        return Err(abort_with(403, "Invalid audit target boundary"));
    }
    let key = boundary.key();
    let target_type = target.entity_type();
    let target_key = target.id().key();
    let updated = db::query!(
        tx,
        "UPDATE authority_audit_events e SET target_type={target_type},target_key={target_key}
        FROM authority_boundaries b WHERE b.boundary_key={key} AND e.boundary_key=b.boundary_key
          AND e.revision=b.revision AND e.transaction_key=pg_current_xact_id()::text"
    )
    .update()
    .await?;
    if updated != 1 {
        return Err(abort_with(503, "Audit event unavailable"));
    }
    Ok(())
}

/// Record exact IDs for bounded bulk operations, without domain values.
pub(crate) async fn record_batch_resource(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    resource_type: &str,
    resource_key: &str,
) -> laravel::Result<()> {
    let key = boundary.key();
    let updated=db::query!(tx,"UPDATE authority_audit_events e
        SET affected_resources=e.affected_resources || jsonb_build_array(jsonb_build_object('type',{resource_type}::text,'key',{resource_key}::text))
        FROM authority_boundaries b WHERE b.boundary_key={key} AND e.boundary_key=b.boundary_key
          AND e.revision=b.revision AND e.transaction_key=pg_current_xact_id()::text
          AND jsonb_array_length(e.affected_resources)<64").update().await?;
    if updated != 1 {
        return Err(abort_with(503, "Batch audit event unavailable"));
    }
    Ok(())
}
