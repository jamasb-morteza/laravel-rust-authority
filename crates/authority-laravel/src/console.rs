//! Explicitly enabled native Laravel commands for trusted host operators.
use crate::Authority;
use authority_core::{AuthorizationBoundary, BoundaryMode, IdKind, SecurityId, Uuid};
use laravel::{
    abort_with,
    console::{Commands, Console, command},
    db,
};

fn boundary(
    authority: &Authority,
    tenant: Option<String>,
) -> laravel::Result<AuthorizationBoundary> {
    let invalid = || {
        abort_with(
            422,
            "Supply the exact native tenant ID for this configuration",
        )
    };
    let id = match (authority.registry().config().mode(), tenant) {
        (BoundaryMode::Standalone, None) => None,
        (BoundaryMode::Tenant(IdKind::BigInt), Some(s)) => {
            let value = s.parse::<i64>().map_err(|_| invalid())?;
            if value.to_string() != s {
                return Err(invalid());
            }
            Some(SecurityId::BigInt(value))
        }
        (BoundaryMode::Tenant(IdKind::Uuid), Some(s)) => {
            let value = Uuid::parse_str(&s).map_err(|_| invalid())?;
            if value.to_string() != s {
                return Err(invalid());
            }
            Some(SecurityId::Uuid(value))
        }
        _ => return Err(invalid()),
    };
    authority.boundary(id)
}

/// Show the configured identity registry (does not query persisted facts).
#[command("authority:registry")]
async fn registry(console: &mut Console) -> laravel::Result<()> {
    let a = Authority::current().await?;
    console.line(format!("Mode: {:?}", a.registry().config().mode()));
    for e in a.registry().entries() {
        console.line(format!("{} {:?} actor={} principal={} resource={} relationship_node={} delegator={} delegation_recipient={}",
            e.alias,e.id_kind,e.eligibility.actor,e.eligibility.principal,e.eligibility.resource,
            e.eligibility.relationship_node,e.eligibility.delegator,e.eligibility.delegation_recipient));
    }
    Ok(())
}

/// Show the exact current writer revision and policy version.
#[command("authority:status")]
async fn status(
    /// Native tenant ID (required for tenant mode, forbidden for standalone).
    #[arg(long)]
    tenant: Option<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    let a = Authority::current().await?;
    let b = boundary(&a, tenant)?;
    let status = a.revisions().status(b).await?;
    console.line(format!("Policy version: {}", status.policy_version));
    console.line(format!("Revision: {}", status.revision));
    Ok(())
}

/// Page committed revision envelopes without actor, resource or fact data.
#[command("authority:audit")]
async fn audit(
    /// Native tenant ID.
    #[arg(long)]
    tenant: Option<String>,
    /// Exclusive cursor; -1 includes initialization.
    #[arg(long,default_value_t=-1,allow_hyphen_values=true)]
    after: i64,
    /// Maximum number of events (1..500).
    #[arg(long, default_value_t = 50)]
    limit: u32,
    console: &mut Console,
) -> laravel::Result<()> {
    let a = Authority::current().await?;
    let b = boundary(&a, tenant)?;
    // Verify provisioned boundary; an empty page is not a missing database.
    a.revisions().status(b).await?;
    let events = a.audit().events_after(b, after, limit).await?;
    let mut cursor = after;
    for event in events {
        console.line(format!(
            "revision={} version={} action={}",
            event.revision, event.policy_version, event.action
        ));
        cursor = event.revision;
    }
    console.line(format!("Next cursor: {cursor}"));
    Ok(())
}
/// Page role definitions for one boundary; no member or permission facts.
#[command("authority:roles")]
async fn roles(
    #[arg(long)] tenant: Option<String>,
    #[arg(long, default_value_t = 0)] after: i64,
    #[arg(long, default_value_t = 50)] limit: u32,
    console: &mut Console,
) -> laravel::Result<()> {
    if after < 0 || !(1..=500).contains(&limit) {
        return Err(abort_with(422, "Invalid role page"));
    }
    let a = Authority::current().await?;
    let b = boundary(&a, tenant)?;
    a.revisions().status(b).await?;
    let key = b.key();
    let conn = a.connection(b)?.outside_transaction();
    let limit = i64::from(limit);
    let rows=db::query!(conn,"SELECT id,role_key FROM authority_roles WHERE boundary_key={key} AND id>{after} ORDER BY id LIMIT {limit}")
        .use_write_connection().select().await?;
    let mut cursor = after;
    for row in rows {
        cursor = row.try_get::<i64>("id")?;
        console.line(format!(
            "id={} role={}",
            cursor,
            row.try_get::<String>("role_key")?
        ));
    }
    console.line(format!("Next cursor: {cursor}"));
    Ok(())
}

/// Verify current writer metadata and the registered identity type contract.
/// This is a bounded health probe, not a complete security audit.
#[command("authority:health")]
async fn health(#[arg(long)] tenant: Option<String>, console: &mut Console) -> laravel::Result<()> {
    let a = Authority::current().await?;
    let b = boundary(&a, tenant)?;
    let key = b.key();
    let conn = a.connection(b)?.outside_transaction();
    let head = db::query!(
        conn,
        "SELECT EXISTS(SELECT 1 FROM authority_boundaries b
        JOIN authority_audit_events e ON e.boundary_key=b.boundary_key
          AND e.revision=b.revision AND e.policy_version=b.policy_version
        WHERE b.boundary_key={key})"
    )
    .use_write_connection()
    .scalar::<bool>()
    .await?;
    if head != Some(true) {
        return Err(abort_with(
            503,
            "Missing boundary or inconsistent audit head",
        ));
    }
    let rows=db::query!(conn,"SELECT entity_type,id_kind,principal,actor,resource,relationship_node,delegator,delegation_recipient
        FROM authority_entity_types WHERE boundary_key={key} ORDER BY entity_type LIMIT 257").use_write_connection().select().await?;
    let entries = a.registry().entries();
    if rows.len() != entries.len() {
        return Err(abort_with(503, "Identity registry drift"));
    }
    for row in rows {
        let alias = row.try_get::<String>("entity_type")?;
        let e = a
            .registry()
            .entity_type(&alias)
            .map_err(|_| abort_with(503, "Identity registry drift"))?;
        let kind = match e.id_kind {
            IdKind::BigInt => 1_i16,
            IdKind::Uuid => 2_i16,
        };
        if row.try_get::<i16>("id_kind")? != kind
            || row.try_get::<bool>("principal")? != e.eligibility.principal
            || row.try_get::<bool>("actor")? != e.eligibility.actor
            || row.try_get::<bool>("resource")? != e.eligibility.resource
            || row.try_get::<bool>("relationship_node")? != e.eligibility.relationship_node
            || row.try_get::<bool>("delegator")? != e.eligibility.delegator
            || row.try_get::<bool>("delegation_recipient")? != e.eligibility.delegation_recipient
        {
            return Err(abort_with(503, "Identity registry drift"));
        }
    }
    console.line("Writer and audit head: OK");
    console.line("Identity registry: OK");
    Ok(())
}

/// List current dynamic logical objects, without manifest source or facts.
#[cfg(feature = "dynamic-policy")]
#[command("authority:policies")]
async fn policies(
    #[arg(long)] tenant: Option<String>,
    #[arg(long, default_value_t = 0)] offset: i64,
    #[arg(long, default_value_t = 50)] limit: u32,
    console: &mut Console,
) -> laravel::Result<()> {
    if !(0..=100_000).contains(&offset) || !(1..=500).contains(&limit) {
        return Err(abort_with(422, "Invalid policy page"));
    }
    let a = Authority::current().await?;
    let b = boundary(&a, tenant)?;
    a.revisions().status(b).await?;
    let key = b.key();
    let conn = a.connection(b)?.outside_transaction();
    let limit = i64::from(limit);
    let rows=db::query!(conn,"SELECT s.resource_type,s.object_key,s.policy_version
        FROM authority_dynamic_schemas s JOIN authority_boundaries b
          ON b.boundary_key=s.boundary_key AND b.policy_version=s.policy_version
        WHERE s.boundary_key={key} ORDER BY s.resource_type,s.object_key LIMIT {limit} OFFSET {offset}")
        .use_write_connection().select().await?;
    for row in &rows {
        console.line(format!(
            "resource={} object={} version={}",
            row.try_get::<String>("resource_type")?,
            row.try_get::<String>("object_key")?,
            row.try_get::<i64>("policy_version")?
        ));
    }
    console.line(format!("Next offset: {}", offset + rows.len() as i64));
    Ok(())
}

pub(crate) fn register(commands: &mut Commands) {
    commands
        .add::<registry>()
        .add::<status>()
        .add::<audit>()
        .add::<roles>()
        .add::<health>();
    #[cfg(feature = "dynamic-policy")]
    commands.add::<policies>();
}
