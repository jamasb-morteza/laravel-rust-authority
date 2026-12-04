//! K04: RoxiRM-inspired logical objects on a trusted typed backing table.
use super::*;

struct Record;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
    Update,
}
impl Resource for Record {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "reference_crm_records";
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
            name: "number_slot",
            kind: Kind::Integer,
        },
        Field {
            name: "text_slot",
            kind: Kind::Text,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
impl DynamicResource for Record {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        match name {
            "view" => Some(Ability::View),
            "update" => Some(Ability::Update),
            _ => None,
        }
    }
}
const INVOICES: &str = "object invoices discriminator object_kind;
    field total integer number_slot; field note text text_slot; field closed boolean locked;
    ability read view; ability edit update; permission read; permission edit;
    read_field read total allow when true;
    read_field read note allow when closed == false;
    write_field edit total allow when closed == false;
    write_field edit total require when total <= 400;";
const TICKETS: &str = "object tickets discriminator object_kind;
    field priority integer number_slot;
    ability read view; permission read; read_field read priority allow when true;";
const CONTACTS: &str = "object contacts discriminator object_kind;
    field name text text_slot;
    ability read view; read_field read name allow when true;";

pub async fn run() -> Result<()> {
    let a = authority(
        "reference_crm",
        BoundaryMode::Tenant(IdKind::BigInt),
        &[(Record::AUTHORITY_KEY, IdKind::BigInt)],
    )?;
    let b = a.boundary(Some(1_i64.into()))?;
    let foreign = a.boundary(Some(2_i64.into()))?;
    a.revisions().initialize(b, 1).await?;
    a.revisions().initialize(foreign, 1).await?;
    let manager = enroll(&a, b, 1).await?;
    let other = enroll(&a, foreign, 1).await?;
    let conn = db::connection(CONNECTION)?;
    conn.query("CREATE TABLE reference_crm_records(id BIGINT NOT NULL,tenant_id BIGINT NOT NULL,object_kind TEXT NOT NULL,number_slot BIGINT,text_slot TEXT,locked BOOLEAN,PRIMARY KEY(tenant_id,id))").statement().await?;
    conn.query(
        "INSERT INTO reference_crm_records VALUES
        (1,1,'invoices',100,'Visible',false),(2,1,'invoices',200,'Hidden',true),
        (3,1,'tickets',3,'Ticket',false),(4,1,'contacts',0,'Contact',false),
        (1,2,'invoices',900,'Foreign',false)",
    )
    .statement()
    .await?;
    let registry = a.dynamic_schemas();
    registry
        .publish(
            b,
            1,
            2,
            &[
                registry.prepare::<Record>(INVOICES)?,
                registry.prepare::<Record>(TICKETS)?,
            ],
        )
        .await?;
    let read = registry.load::<Record>(b, "invoices", "read", 16).await?;
    let edit = registry.load::<Record>(b, "invoices", "edit", 16).await?;
    let ticket = registry.load::<Record>(b, "tickets", "read", 16).await?;
    assert_eq!(read.query(&manager).await?.count().await?, 0);
    // Trusted provisioning, not an endpoint accepting arbitrary actor IDs.
    read.change_direct_permission(manager.actor(), Some(PermissionEffect::Allow))
        .await?;
    edit.change_direct_permission(manager.actor(), Some(PermissionEffect::Allow))
        .await?;
    assert_eq!(
        read.query(&manager).await?.ids_after(None, 10).await?,
        vec![1, 2]
    );
    assert_eq!(ticket.query(&manager).await?.count().await?, 0);
    assert!(read.query(&other).await.is_err());
    let row = read
        .read_fields(&manager, ResourceId::new(2), &["total", "note"])
        .await?
        .unwrap();
    assert_eq!(row.fields["note"], FieldVisibility::Hidden);
    assert_eq!(
        row.fields["total"],
        FieldVisibility::Visible(Some(TransitionValue::Integer(200)))
    );
    let search = SearchRequest {
        filters: vec![SearchFilter::Contains {
            field: "note".into(),
            text: "Hidden".into(),
        }],
        sort: vec![],
    };
    assert_eq!(read.search(&manager, &search).await?.count().await?, 0);
    let update = edit.into_mutation(&["total"])?;
    let total = |value| vec![("total".into(), DynamicValue::Integer(value))];
    assert!(
        update
            .update(&manager, ResourceId::new(2), total(300), verify)
            .await
            .is_err()
    );
    assert!(
        update
            .update(&manager, ResourceId::new(3), total(300), verify)
            .await
            .is_err()
    );
    assert!(
        update
            .update(&manager, ResourceId::new(1), total(401), verify)
            .await
            .is_err()
    );
    update
        .update(&manager, ResourceId::new(1), total(350), verify)
        .await?;
    assert_eq!(
        read.read_fields(&manager, ResourceId::new(1), &["total"])
            .await?
            .unwrap()
            .fields["total"],
        FieldVisibility::Visible(Some(TransitionValue::Integer(350)))
    );
    let candidate = format!("{INVOICES} deny read when total >= 300;");
    let impact = read
        .simulate_manifest(
            &manager,
            &[ResourceId::new(1), ResourceId::new(2), ResourceId::new(3)],
            &candidate,
        )
        .await?;
    assert_eq!(impact.newly_denied, 1);
    assert_eq!(impact.unchanged_allowed, 1);
    assert_eq!(impact.unavailable, 1);
    assert_eq!(read.query(&manager).await?.count().await?, 2);

    // Add a new logical object without changing existing permission-bearing
    // manifests. Retention uses an exact revision-fenced preview.
    let stale = read.query(&manager).await?;
    let preview = registry
        .preview_retention(
            b,
            2,
            3,
            vec![
                registry.prepare::<Record>(INVOICES)?,
                registry.prepare::<Record>(TICKETS)?,
                registry.prepare::<Record>(CONTACTS)?,
            ],
        )
        .await?;
    registry.publish_retained(preview).await?;
    assert_eq!(stale.count().await?, 0);
    let current = registry.load::<Record>(b, "invoices", "read", 16).await?;
    assert_eq!(current.query(&manager).await?.count().await?, 2);
    assert_eq!(
        registry
            .load::<Record>(b, "tickets", "read", 16)
            .await?
            .query(&manager)
            .await?
            .count()
            .await?,
        0
    );
    // New object has no implicit row Allow.
    assert_eq!(
        registry
            .load::<Record>(b, "contacts", "read", 16)
            .await?
            .query(&manager)
            .await?
            .count()
            .await?,
        0
    );
    Ok(())
}
