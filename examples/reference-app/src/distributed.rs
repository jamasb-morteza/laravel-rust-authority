//! K05: same authoritative PostgreSQL and shared Redis, separate OS worker.
use super::*;

struct Record;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
}
impl Resource for Record {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "reference_distributed_records";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "object_kind",
            kind: Kind::Text,
        },
        Field {
            name: "amount",
            kind: Kind::Integer,
        },
    ];
}
impl DynamicResource for Record {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        (name == "view").then_some(Ability::View)
    }
}
const SOURCE: &str = "object records discriminator object_kind; field amount integer amount;
    ability read view; permission read; read_field read amount allow when true;";
fn configuration() -> Result<(Authority, AuthorizationBoundary)> {
    let a = authority(
        "reference_distributed",
        BoundaryMode::Tenant(IdKind::BigInt),
        &[(Record::AUTHORITY_KEY, IdKind::BigInt)],
    )?;
    let b = a.boundary(Some(1_i64.into()))?;
    Ok((a, b))
}
fn registry(a: &Authority) -> Result<DynamicSchemaRegistry> {
    Ok(a.dynamic_schemas()
        .with_manifest_cache(ManifestCacheConfig::new(
            "reference_manifest",
            "reference",
            60,
            100,
        )?))
}
pub async fn revoke_worker() -> Result<()> {
    let (a, b) = configuration()?;
    // Trusted offline maintenance command, never public route.
    let read = registry(&a)?
        .load::<Record>(b, "records", "read", 16)
        .await?;
    read.change_direct_permission(actor(&a, b, 1)?, Some(PermissionEffect::Deny))
        .await?;
    Ok(())
}
pub async fn run() -> Result<()> {
    let (a, b) = configuration()?;
    a.revisions().initialize(b, 1).await?;
    let ctx = enroll(&a, b, 1).await?;
    let conn = db::connection(CONNECTION)?;
    conn.query("CREATE TABLE reference_distributed_records(id BIGINT NOT NULL,tenant_id BIGINT NOT NULL,object_kind TEXT NOT NULL,amount BIGINT NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    conn.query("INSERT INTO reference_distributed_records VALUES(1,1,'records',100)")
        .statement()
        .await?;
    let registry = registry(&a)?;
    registry
        .publish(b, 1, 2, &[registry.prepare::<Record>(SOURCE)?])
        .await?;
    let read = registry.load::<Record>(b, "records", "read", 16).await?;
    read.change_direct_permission(ctx.actor(), Some(PermissionEffect::Allow))
        .await?;
    let scope = read.query(&ctx).await?;
    assert_eq!(scope.count().await?, 1);
    // Confirm an actual Redis-backed native store is reachable. Policy
    // correctness itself must not depend on this check.
    let cache = laravel::cache::store("reference_manifest")?;
    cache
        .put("reference_probe", 1_i64, std::time::Duration::from_secs(60))
        .await?;
    assert_eq!(cache.get::<i64>("reference_probe").await?, Some(1));
    let exe = std::env::current_exe().map_err(|_| invalid())?;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .arg("revoke-distributed")
            .output()
    })
    .await
    .map_err(|_| invalid())?
    .map_err(|_| invalid())?;
    assert!(output.status.success(), "separate revocation worker failed");
    assert_eq!(scope.count().await?, 0);
    assert_eq!(read.query(&ctx).await?.count().await?, 0);
    let fresh = registry.load::<Record>(b, "records", "read", 16).await?;
    assert_eq!(fresh.query(&ctx).await?.count().await?, 0);

    // Durable delivery uses a committed cursor; failed handlers retry
    // the same event. Keep the fixture consumer strictly bounded.
    let consumer = RevisionConsumer::new(a.clone(), b, "reference_worker", 10)?;
    consumer.register().await?;
    assert_eq!(consumer.checkpoint().await?, -1);
    assert!(
        consumer
            .deliver_next(async |_| Err(laravel::abort_with(503, "fixture retry")))
            .await
            .is_err()
    );
    assert_eq!(consumer.checkpoint().await?, -1);
    let events = a.audit().events_after(b, -1, 100).await?;
    assert!(!events.is_empty() && events.len() < 100);
    for expected in &events {
        assert_eq!(
            consumer
                .deliver_next(async |event| {
                    assert_eq!(event.revision, expected.revision);
                    assert_eq!(event.boundary_key, b.key());
                    Ok(())
                })
                .await?,
            Delivery::Delivered(expected.revision)
        );
    }
    let restarted = RevisionConsumer::new(a.clone(), b, "reference_worker", 10)?;
    assert_eq!(
        restarted.checkpoint().await?,
        events.last().unwrap().revision
    );
    assert_eq!(
        restarted
            .deliver_next(async |_| -> Result<()> { panic!("outbox should be empty") })
            .await?,
        Delivery::Idle
    );
    Ok(())
}
