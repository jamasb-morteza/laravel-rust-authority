//! K02: shared-DB SaaS, UUID tenants, tenant-local IDs and inherited RBAC.
use super::*;
struct Invoice;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
}
impl Resource for Invoice {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "reference_invoices";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Uuid);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "total",
            kind: Kind::Integer,
        },
        Field {
            name: "internal_cost",
            kind: Kind::Integer,
        },
    ];
}
pub async fn run() -> Result<()> {
    let a = authority(
        "reference_saas",
        BoundaryMode::Tenant(IdKind::Uuid),
        &[(Invoice::AUTHORITY_KEY, IdKind::BigInt)],
    )?;
    let first = Uuid::from_u128(1);
    let second = Uuid::from_u128(2);
    let b = a.boundary(Some(first.into()))?;
    let foreign = a.boundary(Some(second.into()))?;
    assert!(a.boundary(None).is_err());
    a.revisions().initialize(b, 1).await?;
    a.revisions().initialize(foreign, 1).await?;
    let alice = enroll(&a, b, 1).await?;
    let other = enroll(&a, foreign, 1).await?;
    let conn = db::connection(CONNECTION)?;
    conn.query("CREATE TABLE reference_invoices(id BIGINT NOT NULL,tenant_id UUID NOT NULL,total BIGINT NOT NULL,internal_cost BIGINT NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    db::query!(conn,"INSERT INTO reference_invoices VALUES(1,{first},100,60),(2,{first},200,120),(1,{second},900,500)").statement().await?;
    let catalog = checked(PermissionCatalog::<Invoice>::new(vec![Permission::new(
        Ability::Read,
        "invoices.read",
    )]))?;
    let rbac = a.rbac(catalog.clone());
    rbac.provision(b).await?;
    rbac.provision(foreign).await?;
    let reader = rbac.create_role(b, "invoice_reader").await?;
    let manager = rbac.create_role(b, "manager").await?;
    rbac.grant_role_permission(b, reader, Ability::Read).await?;
    rbac.inherit_role(b, manager, reader).await?;
    rbac.assign_role(b, alice.actor(), manager).await?;
    assert!(
        rbac.assign_role(foreign, other.actor(), manager)
            .await
            .is_err()
    );
    let read = || a.policy_with_permissions(1, Ability::Read, vec![], catalog.clone(), 8);
    assert_eq!(
        read()?.query(&alice).await?.ids_after(None, 10).await?,
        vec![1, 2]
    );
    assert_eq!(read()?.query(&other).await?.count().await?, 0);
    rbac.grant_direct_permission(foreign, other.actor(), Ability::Read)
        .await?;
    let total = TypedField::<Invoice, i64>::new("total");
    let internal_cost = TypedField::<Invoice, i64>::new("internal_cost");
    let projection = FieldProjection::new(
        read()?,
        vec![
            FieldRule::new(total, vec![Rule::allow(Ability::Read, TypedExpr::always())])?,
            FieldRule::new(internal_cost, vec![])?,
        ],
    )?;
    let row = projection.read(&alice, ResourceId::new(1)).await?.unwrap();
    assert_eq!(
        row.fields["total"],
        FieldVisibility::Visible(Some(TransitionValue::Integer(100)))
    );
    assert_eq!(row.fields["internal_cost"], FieldVisibility::Hidden);
    assert_eq!(
        projection
            .read(&other, ResourceId::new(1))
            .await?
            .unwrap()
            .fields["total"],
        FieldVisibility::Visible(Some(TransitionValue::Integer(900)))
    );
    let request = SearchRequest {
        filters: vec![],
        sort: vec![],
    };
    assert_eq!(
        projection
            .search(&alice, &request)
            .await?
            .integer_summary("total")
            .await?
            .sum
            .as_deref(),
        Some("300")
    );
    let hidden = SearchRequest {
        filters: vec![SearchFilter::Compare {
            field: "internal_cost".into(),
            op: Compare::Eq,
            value: TransitionValue::Integer(60),
        }],
        sort: vec![],
    };
    assert_eq!(projection.search(&alice, &hidden).await?.count().await?, 0);
    let policy = read()?;
    let stale = policy.query(&alice).await?;
    rbac.deny_direct_permission(b, alice.actor(), Ability::Read)
        .await?;
    assert_eq!(stale.count().await?, 0);
    assert_eq!(policy.query(&alice).await?.count().await?, 0);
    assert_eq!(policy.query(&other).await?.count().await?, 1);
    // Optional RLS consumer: separate non-owner login via the fixture's
    // private Unix socket, with only read permissions. The production host
    // must keep owner credentials out of its runtime.
    conn.query("CREATE ROLE authority_reference_runtime LOGIN")
        .statement()
        .await?;
    conn.query("GRANT USAGE ON SCHEMA public TO authority_reference_runtime")
        .statement()
        .await?;
    conn.query("GRANT SELECT ON public.reference_invoices,public.reference_members,public.authority_boundaries,public.authority_entity_types,public.authority_identity_lifecycle,public.authority_permissions,public.authority_principal_permissions,public.authority_principal_roles,public.authority_role_closure,public.authority_roles,public.authority_role_permissions,public.authority_role_entity_types TO authority_reference_runtime").statement().await?;
    let runtime = Authority::new(a.registry().clone(), "reference_rls")?;
    let rls = RlsTenantPolicy::<Invoice>::new(runtime.clone(), "authority_reference_runtime")?;
    rls.install(CONNECTION, b).await?;
    assert!(rls.inspect(b).await?.safe());
    let runtime_connection = db::connection("reference_rls")?;
    assert_eq!(
        runtime_connection
            .query("SELECT count(*) FROM public.reference_invoices")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    // Narrow the same mapped Read ability; preserve RBAC and explicit
    // Deny. The additional mandatory total constraint cannot add access.
    let low_value = runtime.policy_with_permissions::<Invoice>(
        1,
        Ability::Read,
        vec![Rule::require(Ability::Read, total.lt(500))],
        catalog.clone(),
        8,
    )?;
    let auditor = enroll(&a, b, 3).await?;
    assert!(
        rls.authorized_ids(&low_value, &auditor, None, 10, verify)
            .await?
            .is_empty()
    );
    rbac.grant_direct_permission(b, auditor.actor(), Ability::Read)
        .await?;
    assert!(
        rls.authorized_ids(&low_value, &alice, None, 10, verify)
            .await?
            .is_empty()
    );
    assert_eq!(
        rls.authorized_ids(&low_value, &auditor, None, 10, verify)
            .await?,
        vec![1, 2]
    );
    assert!(
        rls.authorized_ids(&low_value, &other, None, 10, verify)
            .await?
            .is_empty()
    );
    assert_eq!(
        runtime_connection
            .query("SELECT count(*) FROM public.reference_invoices")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    Ok(())
}
