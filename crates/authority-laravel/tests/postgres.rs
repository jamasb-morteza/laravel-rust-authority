use authority_core::*;
use authority_laravel::{
    Authority, AuthorityServiceProvider, GrantStore, GrantTerms, ObjectRef, RbacStore,
    RelationshipStore, RelationshipSubject, RevisionStore, RoleId, VersionedPolicy, query,
};
use laravel::testing::MakesConsoleRequests;
use laravel::{
    Application,
    auth::{Access, Authenticatable, Authorizable, RememberToken, policy},
    config::{Env, database::ConnectionConfig},
    db,
    hash::PasswordHash,
};

#[derive(Clone, Debug, Authenticatable)]
struct Member {
    id: u64,
    tenant_id: i64,
    password: Option<PasswordHash>,
    remember_token: Option<RememberToken>,
}
struct File {
    id: i64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
}
impl Resource for File {
    type Ability = Ability;
    type Id = i64;
    type Tenant = i64;
    type Principal = i64;
    const TABLE: &'static str = "authority_test_files";
    const TENANT_FIELD: &'static str = "tenant_id";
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
            name: "owner_id",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
fn rules() -> Vec<Rule<File>> {
    vec![
        Rule {
            ability: Ability::View,
            effect: Effect::Allow,
            when: Expr::Eq("owner_id", Operand::Principal),
        },
        Rule {
            ability: Ability::View,
            effect: Effect::Deny,
            when: Expr::Eq("locked", Operand::Literal(Value::Boolean(true))),
        },
    ]
}
struct UuidDeal;
impl Resource for UuidDeal {
    type Ability = Ability;
    type Id = Uuid;
    type Tenant = Uuid;
    type Principal = Uuid;
    const TABLE: &'static str = "authority_test_deals";
    const TENANT_FIELD: &'static str = "tenant_id";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "owner_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "amount",
            kind: Kind::Integer,
        },
        Field {
            name: "approval_limit",
            kind: Kind::Integer,
        },
        Field {
            name: "stage",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
const OWNER: TypedField<UuidDeal, Uuid> = TypedField::new("owner_id");
const AMOUNT: TypedField<UuidDeal, i64> = TypedField::new("amount");
const LIMIT: TypedField<UuidDeal, i64> = TypedField::new("approval_limit");
const STAGE: TypedField<UuidDeal, i64> = TypedField::new("stage");
const LOCKED: TypedField<UuidDeal, bool> = TypedField::new("locked");
fn uuid_rbac_rules() -> Vec<Rule<UuidDeal>> {
    vec![
        Rule::deny(Ability::View, LOCKED.eq(true).or(STAGE.eq(9))),
        Rule::require(
            Ability::View,
            AMOUNT.ge(0).and(AMOUNT.le_field(LIMIT)).and(!STAGE.eq(8)),
        ),
    ]
}
fn deal_rules() -> Vec<Rule<UuidDeal>> {
    vec![
        Rule::allow(Ability::View, OWNER.eq_principal().or(STAGE.one_of([2, 3]))),
        Rule::deny(Ability::View, LOCKED.eq(true).or(STAGE.eq(9))),
        Rule::require(
            Ability::View,
            AMOUNT.ge(0).and(AMOUNT.le_field(LIMIT)).and(!STAGE.eq(8)),
        ),
    ]
}
async fn uuid_equivalence() -> laravel::Result<()> {
    use laravel::db::values;
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_deals (id UUID PRIMARY KEY, tenant_id UUID, owner_id UUID, amount BIGINT, approval_limit BIGINT, stage BIGINT, locked BOOLEAN)").statement().await?;
    let tenant = Uuid::from_u128(1);
    let other_tenant = Uuid::from_u128(2);
    let principal = Uuid::from_u128(7);
    RevisionStore::initialize_tenant(TenantId(tenant), 1).await?;
    RevisionStore::initialize_tenant(TenantId(other_tenant), 1).await?;
    let context = Context::from_verified_membership(TenantId(tenant), PrincipalId(principal));
    let validated = ValidatedPolicy::new(deal_rules()).unwrap();
    let plan = validated.bind(&context, Ability::View);
    let policy = VersionedPolicy::<UuidDeal>::new(1, Ability::View, deal_rules(), 4)?;
    let mut expected = Vec::new();
    let mut all = Vec::new();
    // 3 tenant cases × 3 owner cases × 3 amounts × 3 stages × 3 lock states.
    let mut idx = 0_u128;
    for t in [Some(tenant), Some(other_tenant), None] {
        for owner in [Some(principal), Some(Uuid::from_u128(99)), None] {
            for amount in [Some(-1_i64), Some(15_i64), None] {
                for stage in [Some(1_i64), Some(2_i64), Some(9_i64)] {
                    for locked in [Some(false), Some(true), None] {
                        idx += 1;
                        let id = Uuid::from_u128(idx);
                        let limit = 20_i64;
                        all.push(values!{ id:id, tenant_id:t, owner_id:owner, amount:amount, approval_limit:limit, stage:stage, locked:locked });
                        let mut row = Row::from([
                            ("id", Value::Uuid(id)),
                            ("approval_limit", Value::Integer(limit)),
                        ]);
                        if let Some(t) = t {
                            row.insert("tenant_id", Value::Uuid(t));
                        }
                        if let Some(owner) = owner {
                            row.insert("owner_id", Value::Uuid(owner));
                        }
                        if let Some(amount) = amount {
                            row.insert("amount", Value::Integer(amount));
                        }
                        if let Some(stage) = stage {
                            row.insert("stage", Value::Integer(stage));
                        }
                        if let Some(locked) = locked {
                            row.insert("locked", Value::Boolean(locked));
                        }
                        if plan.check(&row).allowed() {
                            expected.push(id);
                        }
                    }
                }
            }
        }
    }
    conn.table(UuidDeal::TABLE).insert(all).await?;
    let scope = policy.query(&context).await?;
    assert!(!expected.is_empty());
    assert_eq!(scope.count().await?, expected.len() as u64);
    assert_eq!(scope.ids_after(None, 1000).await?, expected);
    for i in 1..=idx {
        let id = Uuid::from_u128(i);
        assert_eq!(
            scope.contains(ResourceId::new(id)).await?,
            expected.contains(&id)
        );
    }
    let first = scope.ids_after(None, 2).await?;
    assert_eq!(first, expected[..2]);
    assert_eq!(
        scope
            .ids_after(Some(ResourceId::new(first[1])), 1000)
            .await?,
        expected[2..]
    );
    RevisionStore::mutate(TenantId(tenant), async |_| Ok(())).await?;
    assert_eq!(scope.count().await?, 0);
    assert_eq!(
        policy.query(&context).await?.ids_after(None, 1000).await?,
        expected
    );
    // The integer tenant 1 and UUID tenant ...0001 never share a revision key.
    let bigint_revision: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("policy_version")
        .await?;
    assert_eq!(bigint_revision, Some(2));
    Ok(())
}
async fn grant_equivalence() -> laravel::Result<()> {
    use laravel::time::Timestamp;
    let conn = db::default_connection()?;
    let tenant = TenantId(1_i64);
    let other = TenantId(2_i64);
    let actor = PrincipalId(971_i64);
    let ctx = Context::from_verified_membership(tenant, actor);
    let cat = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view")
            .with_grants()
            .with_relation("viewer"),
    ])
    .unwrap();
    let store = GrantStore::new(cat.clone());
    let rbac = RbacStore::new(cat.clone());
    rbac.provision(tenant).await?;
    let policy = VersionedPolicy::with_permissions(2, Ability::View, rules(), cat, 8)?;
    let user = RelationshipSubject::principal(actor);
    let file = ResourceId::<File>::new;
    let disabled = GrantStore::new(
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files.view")]).unwrap(),
    );
    assert!(
        disabled
            .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
            .await
            .is_err()
    );
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    let allow = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
        .await?;
    let second = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
        .await?;
    for id in [2, 3, 5, 7] {
        store
            .issue(tenant, file(id), Ability::View, user, GrantTerms::allow())
            .await?;
    }
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    let denied = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::deny())
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    assert!(store.revoke(other, denied).await.is_err());
    store.revoke(tenant, denied).await?;
    assert!(store.revoke(tenant, denied).await.is_err());
    let old = policy.query(&ctx).await?;
    store.revoke(tenant, allow).await?;
    assert_eq!(old.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    store.revoke(tenant, second).await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);

    // Direct and inherited userset membership grants, including deny.
    let rel = RelationshipStore::<File>::new();
    let team = ObjectRef::new(tenant, "grant_team", 1_i64);
    let group = ObjectRef::new(tenant, "grant_group", Uuid::from_u128(77));
    let members = RelationshipSubject::userset(team, "member");
    let group_members = RelationshipSubject::userset(group, "member");
    rel.grant(tenant, user, "member", team).await?;
    rel.grant(tenant, members, "member", group).await?;
    let group_allow = store
        .issue(
            tenant,
            file(9),
            Ability::View,
            group_members,
            GrantTerms::allow(),
        )
        .await?;
    let team_allow = store
        .issue(tenant, file(1), Ability::View, members, GrantTerms::allow())
        .await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 9]
    );
    let group_deny = store
        .issue(
            tenant,
            file(1),
            Ability::View,
            group_members,
            GrantTerms::deny(),
        )
        .await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![9]
    );
    store.revoke(tenant, group_deny).await?;
    let stale = policy.query(&ctx).await?;
    rel.revoke(tenant, members, "member", group).await?;
    assert_eq!(stale.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    store.revoke(tenant, group_allow).await?;
    store.revoke(tenant, team_allow).await?;
    let foreign =
        RelationshipSubject::userset(ObjectRef::new(other, "grant_team", 1_i64), "member");
    assert!(
        store
            .issue(tenant, file(9), Ability::View, foreign, GrantTerms::allow())
            .await
            .is_err()
    );
    // Resource Deny overrides RBAC, direct permission and ReBAC Allow
    // without suppressing unrelated rows, and overrides static ownership.
    let reader = rbac.create_role(tenant, "grant_test_reader").await?;
    rbac.grant_role_permission(tenant, reader, Ability::View)
        .await?;
    rbac.assign_role(tenant, actor, reader).await?;
    rbac.grant_direct_permission(tenant, actor, Ability::View)
        .await?;
    rel.grant(tenant, user, "viewer", ObjectRef::resource(tenant, file(9)))
        .await?;
    let owner = PrincipalId(8_i64);
    let owner_ctx = Context::from_verified_membership(tenant, owner);
    let owner_deny = store
        .issue(
            tenant,
            file(1),
            Ability::View,
            RelationshipSubject::principal(owner),
            GrantTerms::deny(),
        )
        .await?;
    assert!(!policy.query(&owner_ctx).await?.contains(file(1)).await?);
    store.revoke(tenant, owner_deny).await?;
    assert!(policy.query(&owner_ctx).await?.contains(file(1)).await?);
    let combined_deny = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::deny())
        .await?;
    let combined = policy.query(&ctx).await?;
    assert!(!combined.contains(file(9)).await?);
    assert!(combined.contains(file(1)).await?);
    store.revoke(tenant, combined_deny).await?;
    rbac.revoke_direct_permission(tenant, actor, Ability::View)
        .await?;
    rbac.revoke_role(tenant, actor, reader).await?;
    rel.revoke(tenant, user, "viewer", ObjectRef::resource(tenant, file(9)))
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    // Global direct Deny overrides an object-specific Allow.
    let test_allow = store
        .issue(tenant, file(9), Ability::View, user, GrantTerms::allow())
        .await?;
    rbac.deny_direct_permission(tenant, actor, Ability::View)
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    rbac.revoke_direct_permission(tenant, actor, Ability::View)
        .await?;
    store.revoke(tenant, test_allow).await?;

    // Clock is evaluated per SQL statement, not bound when the plan is cached.
    let permanent = store
        .issue(tenant, file(1), Ability::View, user, GrantTerms::allow())
        .await?;
    let start: Timestamp = conn
        .query("SELECT statement_timestamp() + interval '2 seconds'")
        .scalar::<Timestamp>()
        .await?
        .unwrap();
    let end: Timestamp = conn
        .query("SELECT statement_timestamp() + interval '4 seconds'")
        .scalar::<Timestamp>()
        .await?
        .unwrap();
    let past: Timestamp = conn
        .query("SELECT statement_timestamp() - interval '1 second'")
        .scalar::<Timestamp>()
        .await?
        .unwrap();
    assert!(
        store
            .issue(
                tenant,
                file(9),
                Ability::View,
                user,
                GrantTerms {
                    expires_at: Some(past),
                    ..GrantTerms::allow()
                }
            )
            .await
            .is_err()
    );
    store
        .issue(
            tenant,
            file(9),
            Ability::View,
            user,
            GrantTerms {
                starts_at: Some(start),
                expires_at: Some(end),
                ..GrantTerms::allow()
            },
        )
        .await?;
    store
        .issue(
            tenant,
            file(1),
            Ability::View,
            user,
            GrantTerms {
                starts_at: Some(start),
                expires_at: Some(end),
                ..GrantTerms::deny()
            },
        )
        .await?;
    let timed = policy.query(&ctx).await?;
    assert_eq!(timed.ids_after(None, 100).await?, vec![1]);
    conn.query("SELECT pg_sleep(2.1)").statement().await?;
    assert_eq!(timed.ids_after(None, 100).await?, vec![9]);
    conn.query("SELECT pg_sleep(2)").statement().await?;
    assert_eq!(timed.ids_after(None, 100).await?, vec![1]);
    store.revoke(tenant, permanent).await?;
    // UUID target + required constraints.
    let ut = TenantId(Uuid::from_u128(1));
    let up = PrincipalId(Uuid::from_u128(971));
    let uc = Context::from_verified_membership(ut, up);
    let cat = PermissionCatalog::<UuidDeal>::new(vec![
        Permission::new(Ability::View, "deals.view").with_grants(),
    ])
    .unwrap();
    RbacStore::new(cat.clone()).provision(ut).await?;
    let u_store = GrantStore::new(cat.clone());
    let u_policy = VersionedPolicy::with_permissions(1, Ability::View, uuid_rbac_rules(), cat, 8)?;
    for id in [1, 10] {
        u_store
            .issue(
                ut,
                ResourceId::<UuidDeal>::new(Uuid::from_u128(id)),
                Ability::View,
                RelationshipSubject::principal(up),
                GrantTerms::allow(),
            )
            .await?;
    }
    assert_eq!(
        u_policy.query(&uc).await?.ids_after(None, 100).await?,
        vec![Uuid::from_u128(10)]
    );
    Ok(())
}

async fn rebac_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    let tenant = TenantId(1_i64);
    let other = TenantId(2_i64);
    let actor = PrincipalId(901_i64);
    let ctx = Context::from_verified_membership(tenant, actor);
    let catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_relation("viewer"),
    ])
    .unwrap();
    let rbac = RbacStore::new(catalog.clone());
    rbac.provision(tenant).await?;
    let policy = VersionedPolicy::with_permissions(2, Ability::View, rules(), catalog, 8)?;
    let store = RelationshipStore::<File>::new();
    let user = RelationshipSubject::principal(actor);
    let file = |id| ObjectRef::resource(tenant, ResourceId::<File>::new(id));
    let team = ObjectRef::new(tenant, "team", 1_i64);
    let workspace = ObjectRef::new(tenant, "workspace", Uuid::from_u128(22));
    let folder = ObjectRef::new(tenant, "folder", 3_i64);
    let alternate = ObjectRef::new(tenant, "folder", 4_i64);
    let member = RelationshipSubject::userset(team, "member");
    let editor = RelationshipSubject::userset(workspace, "editor");
    let viewer = RelationshipSubject::userset(folder, "viewer");
    let alternate_viewer = RelationshipSubject::userset(alternate, "viewer");
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    // Direct relationship, wrong relation, static deny, missing attribute.
    store.grant(tenant, user, "viewer", file(1)).await?;
    store.grant(tenant, user, "owner", file(4)).await?;
    store.grant(tenant, user, "viewer", file(3)).await?;
    store.grant(tenant, user, "viewer", file(5)).await?;
    store.grant(tenant, user, "viewer", file(7)).await?;
    store.grant(tenant, user, "viewer", file(2)).await?; // deliberately stale target reference
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    // Team -> Workspace -> Folder -> File. Mixed ID representations.
    store.grant(tenant, user, "member", team).await?;
    store.grant(tenant, member, "editor", workspace).await?;
    store.grant(tenant, editor, "viewer", folder).await?;
    store.grant(tenant, viewer, "viewer", file(9)).await?;
    let old = policy.query(&ctx).await?;
    assert_eq!(old.ids_after(None, 100).await?, vec![1, 9]);
    assert!(old.contains(ResourceId::new(9)).await?);
    assert_eq!(old.count().await?, 2);
    // Repeat grant is idempotent in the graph.
    store.grant(tenant, viewer, "viewer", file(9)).await?;
    assert_eq!(old.count().await?, 0);
    // Direct Deny overrides relationship grant.
    rbac.deny_direct_permission(tenant, actor, Ability::View)
        .await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    rbac.revoke_direct_permission(tenant, actor, Ability::View)
        .await?;
    // Cross-tenant object and userset references rejected.
    let foreign = ObjectRef::new(other, "team", 1_i64);
    assert!(store.grant(tenant, user, "member", foreign).await.is_err());
    assert!(
        store
            .grant(
                tenant,
                RelationshipSubject::userset(foreign, "member"),
                "viewer",
                file(9)
            )
            .await
            .is_err()
    );
    // Same object namespace and IDs in another tenant do not convey access.
    store.grant(other, user, "member", foreign).await?;
    let other_ctx = Context::from_verified_membership(other, actor);
    let other_catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_relation("viewer"),
    ])
    .unwrap();
    let other_policy =
        VersionedPolicy::with_permissions(1, Ability::View, rules(), other_catalog, 8)?;
    assert_eq!(other_policy.query(&other_ctx).await?.count().await?, 0);
    // An actual same-named userset in tenant 2 must not authorize tenant 1.
    let foreign_file = ObjectRef::resource(other, ResourceId::<File>::new(10));
    let tenant_one_scope = policy.query(&ctx).await?;
    store
        .grant(
            other,
            RelationshipSubject::userset(foreign, "member"),
            "viewer",
            foreign_file,
        )
        .await?;
    assert_eq!(
        other_policy
            .query(&other_ctx)
            .await?
            .ids_after(None, 100)
            .await?,
        vec![10]
    );
    assert_eq!(tenant_one_scope.ids_after(None, 100).await?, vec![1, 9]);
    // Diamond preserves alternate path.
    store.grant(tenant, editor, "viewer", alternate).await?;
    store
        .grant(tenant, alternate_viewer, "viewer", file(9))
        .await?;
    let before_cycle: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert!(
        store
            .grant(
                tenant,
                RelationshipSubject::userset(file(9), "viewer"),
                "member",
                team
            )
            .await
            .is_err()
    );
    assert!(store.grant(tenant, member, "member", team).await.is_err());
    let after_cycle: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert_eq!(before_cycle, after_cycle);
    store.revoke(tenant, editor, "viewer", folder).await?;
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1, 9]
    );
    let before_revoke = policy.query(&ctx).await?;
    store.revoke(tenant, editor, "viewer", alternate).await?;
    assert_eq!(before_revoke.count().await?, 0);
    assert_eq!(
        policy.query(&ctx).await?.ids_after(None, 100).await?,
        vec![1]
    );
    store.revoke(tenant, user, "viewer", file(1)).await?;
    assert_eq!(policy.query(&ctx).await?.count().await?, 0);
    // Depth limit and concurrent opposite edges.
    for n in 0..16_i64 {
        store
            .grant(
                tenant,
                RelationshipSubject::userset(ObjectRef::new(tenant, "depth_node", n), "member"),
                "member",
                ObjectRef::new(tenant, "depth_node", n + 1),
            )
            .await?;
    }
    assert!(
        store
            .grant(
                tenant,
                RelationshipSubject::userset(
                    ObjectRef::new(tenant, "depth_node", 16_i64),
                    "member"
                ),
                "member",
                ObjectRef::new(tenant, "depth_node", 17_i64)
            )
            .await
            .is_err()
    );
    let a = ObjectRef::new(tenant, "race_node", 1_i64);
    let b = ObjectRef::new(tenant, "race_node", 2_i64);
    let (ab, ba) = tokio::join!(
        store.grant(
            tenant,
            RelationshipSubject::userset(a, "member"),
            "member",
            b
        ),
        store.grant(
            tenant,
            RelationshipSubject::userset(b, "member"),
            "member",
            a
        ),
    );
    assert_ne!(ab.is_ok(), ba.is_ok());
    // UUID target correlation and mandatory constraints.
    let ut = TenantId(Uuid::from_u128(1));
    let up = PrincipalId(Uuid::from_u128(900));
    let uc = Context::from_verified_membership(ut, up);
    let cat = PermissionCatalog::<UuidDeal>::new(vec![
        Permission::new(Ability::View, "deals.view").with_relation("viewer"),
    ])
    .unwrap();
    RbacStore::new(cat.clone()).provision(ut).await?;
    let u_policy = VersionedPolicy::with_permissions(1, Ability::View, uuid_rbac_rules(), cat, 8)?;
    let u_store = RelationshipStore::<UuidDeal>::new();
    let group = ObjectRef::new(ut, "group", 9_i64);
    let u_user = RelationshipSubject::principal(up);
    let u_group = RelationshipSubject::userset(group, "member");
    // Fixture id 10: owner present, positive amount, stage 1, unlocked.
    let allowed = Uuid::from_u128(10);
    let denied = Uuid::from_u128(1);
    u_store.grant(ut, u_user, "member", group).await?;
    for id in [allowed, denied] {
        u_store
            .grant(
                ut,
                u_group,
                "viewer",
                ObjectRef::resource(ut, ResourceId::<UuidDeal>::new(id)),
            )
            .await?;
    }
    assert_eq!(
        u_policy.query(&uc).await?.ids_after(None, 100).await?,
        vec![allowed]
    );
    let before_membership_revoke = u_policy.query(&uc).await?;
    u_store.revoke(ut, u_user, "member", group).await?;
    assert_eq!(before_membership_revoke.count().await?, 0);
    assert_eq!(u_policy.query(&uc).await?.count().await?, 0);
    Ok(())
}

async fn rbac_equivalence() -> laravel::Result<()> {
    let conn = db::default_connection()?;
    conn.query(
        "INSERT INTO authority_test_files VALUES (9,1,100,false),(10,2,100,false),(11,1,10,false)",
    )
    .statement()
    .await?;

    let catalog = PermissionCatalog::new(vec![Permission::new(Ability::View, "files.view")])
        .map_err(|error| laravel::abort_with(500, format!("Invalid test catalog: {error}")))?;
    let store = RbacStore::<File>::new(catalog.clone());
    store.provision(TenantId(1_i64)).await?;
    store.provision(TenantId(2_i64)).await?;

    let before_invalid_role: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert!(
        store
            .create_role(TenantId(1_i64), "Admin;DROP")
            .await
            .is_err()
    );
    let after_invalid_role: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert_eq!(before_invalid_role, after_invalid_role);

    let reader = store.create_role(TenantId(1_i64), "reader").await?;
    let editor = store.create_role(TenantId(1_i64), "editor").await?;
    let manager = store.create_role(TenantId(1_i64), "manager").await?;
    assert!(store.find_role(TenantId(2_i64), "reader").await?.is_none());
    let found_reader = store.find_role(TenantId(1_i64), "reader").await?.unwrap();
    assert_eq!(found_reader.id, reader);
    assert_eq!(found_reader.key, "reader");
    assert!(RoleId::from_raw(-1).is_none());
    store
        .grant_role_permission(TenantId(1_i64), reader, Ability::View)
        .await?;
    store.inherit_role(TenantId(1_i64), editor, reader).await?;
    store.inherit_role(TenantId(1_i64), manager, editor).await?;

    // Inheritance is transitive. A reverse edge would close a cycle and must
    // fail without incrementing the tenant revision.
    let before_cycle: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert!(
        store
            .inherit_role(TenantId(1_i64), reader, manager)
            .await
            .is_err()
    );
    let after_cycle: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert_eq!(before_cycle, after_cycle);

    store
        .assign_role(TenantId(1_i64), PrincipalId(9_i64), manager)
        .await?;

    // RBAC is an additional allow path in the same SQL predicate. Static
    // ABAC deny rules still win, and a direct deny overrides inherited grants.
    let policy =
        VersionedPolicy::<File>::with_permissions(2, Ability::View, rules(), catalog.clone(), 8)?;
    let context = Context::from_verified_membership(TenantId(1_i64), PrincipalId(9_i64));
    let scope = policy.query(&context).await?;
    assert!(scope.contains(ResourceId::new(9)).await?);
    assert!(!scope.contains(ResourceId::new(3)).await?);
    assert!(!scope.contains(ResourceId::new(2)).await?);
    let stale = policy.query(&context).await?;

    store
        .deny_direct_permission(TenantId(1_i64), PrincipalId(9_i64), Ability::View)
        .await?;
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    assert_eq!(
        stale.count().await?,
        0,
        "direct deny must invalidate a prior scope"
    );

    store
        .revoke_direct_permission(TenantId(1_i64), PrincipalId(9_i64), Ability::View)
        .await?;
    assert!(
        policy
            .query(&context)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    // Removing one edge immediately removes inherited permissions and
    // invalidates old scopes; adding it back restores the effective grant.
    let inherited_stale = policy.query(&context).await?;
    store
        .revoke_inherited_role(TenantId(1_i64), manager, editor)
        .await?;
    assert_eq!(inherited_stale.count().await?, 0);
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    store.inherit_role(TenantId(1_i64), manager, editor).await?;
    assert!(
        policy
            .query(&context)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );

    store
        .revoke_role_permission(TenantId(1_i64), reader, Ability::View)
        .await?;
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    // Deleting an intermediate role must remove paths that do not directly
    // reference that role in the closure table, then rebuild the closure.
    store.delete_role(TenantId(1_i64), editor).await?;
    assert!(store.find_role(TenantId(1_i64), "editor").await?.is_none());
    let stale_path_count = conn
        .table("authority_role_closure")
        .filter(db::col("tenant_key").eq("i64:1"))
        .filter(db::col("ancestor_role_id").eq(manager.get()))
        .filter(db::col("descendant_role_id").eq(reader.get()))
        .count()
        .await?;
    assert_eq!(stale_path_count, 0);

    // Deleting an assigned role cascades its principal assignment.
    store.delete_role(TenantId(1_i64), manager).await?;
    let cascaded_assignments = conn
        .table("authority_principal_roles")
        .filter(db::col("tenant_key").eq("i64:1"))
        .filter(db::col("principal_key").eq("i64:9"))
        .filter(db::col("role_id").eq(manager.get()))
        .count()
        .await?;
    assert_eq!(cascaded_assignments, 0);

    // Concurrent opposite edges must serialize on the tenant revision row:
    // one succeeds, the other observes the committed path and rejects a cycle.
    let race_left = store.create_role(TenantId(1_i64), "race_left").await?;
    let race_right = store.create_role(TenantId(1_i64), "race_right").await?;
    let revision_before_race: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    let (left_to_right, right_to_left) = tokio::join!(
        store.inherit_role(TenantId(1_i64), race_left, race_right),
        store.inherit_role(TenantId(1_i64), race_right, race_left),
    );
    assert_ne!(
        left_to_right.is_ok(),
        right_to_left.is_ok(),
        "exactly one concurrent opposite edge may commit"
    );
    let race_edges = conn
        .table("authority_role_inheritance")
        .filter(db::col("tenant_key").eq("i64:1"))
        .filter(
            (db::col("role_id").eq(race_left.get())
                & db::col("inherited_role_id").eq(race_right.get()))
                | (db::col("role_id").eq(race_right.get())
                    & db::col("inherited_role_id").eq(race_left.get())),
        )
        .count()
        .await?;
    assert_eq!(race_edges, 1);
    let revision_after_race: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert_eq!(
        revision_after_race,
        revision_before_race.map(|value| value + 1)
    );

    // A diamond is valid: both paths contribute to the closure. Removing
    // one path preserves access through the other; removing the last path
    // revokes it and rebuilds the closure without stale reachability.
    let base = store.create_role(TenantId(1_i64), "diamond_base").await?;
    let left = store.create_role(TenantId(1_i64), "diamond_left").await?;
    let right = store.create_role(TenantId(1_i64), "diamond_right").await?;
    let root = store.create_role(TenantId(1_i64), "diamond_root").await?;
    store
        .grant_role_permission(TenantId(1_i64), base, Ability::View)
        .await?;
    store.inherit_role(TenantId(1_i64), root, left).await?;
    store.inherit_role(TenantId(1_i64), root, right).await?;
    store.inherit_role(TenantId(1_i64), left, base).await?;
    store.inherit_role(TenantId(1_i64), right, base).await?;
    store
        .assign_role(TenantId(1_i64), PrincipalId(12_i64), root)
        .await?;
    let diamond_context = Context::from_verified_membership(TenantId(1_i64), PrincipalId(12_i64));
    let diamond_policy =
        VersionedPolicy::<File>::with_permissions(2, Ability::View, rules(), catalog.clone(), 8)?;
    assert!(
        diamond_policy
            .query(&diamond_context)
            .await?
            .contains(ResourceId::new(9))
            .await?
    );
    store
        .revoke_inherited_role(TenantId(1_i64), left, base)
        .await?;
    assert!(
        diamond_policy
            .query(&diamond_context)
            .await?
            .contains(ResourceId::new(9))
            .await?,
        "the second diamond path must preserve access"
    );
    let diamond_depth: Option<i16> = conn
        .table("authority_role_closure")
        .filter(db::col("tenant_key").eq("i64:1"))
        .filter(db::col("ancestor_role_id").eq(root.get()))
        .filter(db::col("descendant_role_id").eq(base.get()))
        .value("max_depth")
        .await?;
    assert_eq!(diamond_depth, Some(2));
    store
        .revoke_inherited_role(TenantId(1_i64), right, base)
        .await?;
    assert_eq!(
        diamond_policy
            .query(&diamond_context)
            .await?
            .count()
            .await?,
        0
    );

    // Exactly 16 edges are accepted; the 17th is rejected atomically.
    let mut depth_roles = Vec::new();
    for index in 0..18 {
        depth_roles.push(
            store
                .create_role(TenantId(1_i64), &format!("depth_{index}"))
                .await?,
        );
    }
    for index in 0..16 {
        store
            .inherit_role(TenantId(1_i64), depth_roles[index], depth_roles[index + 1])
            .await?;
    }
    let depth_before_rejection: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert!(
        store
            .inherit_role(TenantId(1_i64), depth_roles[16], depth_roles[17],)
            .await
            .is_err()
    );
    let depth_after_rejection: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:1"))
        .value("revision")
        .await?;
    assert_eq!(depth_before_rejection, depth_after_rejection);
    let deepest_path: Option<i16> = conn
        .table("authority_role_closure")
        .filter(db::col("tenant_key").eq("i64:1"))
        .filter(db::col("ancestor_role_id").eq(depth_roles[0].get()))
        .filter(db::col("descendant_role_id").eq(depth_roles[16].get()))
        .value("max_depth")
        .await?;
    assert_eq!(deepest_path, Some(16));

    // Direct grants work without a role assignment; changing Allow to Deny
    // updates the same row atomically and invalidates previous query scopes.
    store
        .grant_direct_permission(TenantId(1_i64), PrincipalId(10_i64), Ability::View)
        .await?;
    let direct_context = Context::from_verified_membership(TenantId(1_i64), PrincipalId(10_i64));
    let direct_policy = policy.query(&direct_context).await?;
    assert!(direct_policy.contains(ResourceId::new(9)).await?);
    assert!(direct_policy.contains(ResourceId::new(11)).await?);
    store
        .deny_direct_permission(TenantId(1_i64), PrincipalId(10_i64), Ability::View)
        .await?;
    assert_eq!(direct_policy.count().await?, 0);
    assert_eq!(policy.query(&direct_context).await?.count().await?, 0);

    // Role IDs and permission rows are tenant-qualified by composite FKs.
    // A tenant-1 role cannot be assigned inside tenant 2. The failed
    // operation must roll back its revision increment as well.
    let before_failed_assignment: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:2"))
        .value("revision")
        .await?;
    assert!(
        store
            .assign_role(TenantId(2_i64), PrincipalId(9_i64), reader)
            .await
            .is_err()
    );
    let after_failed_assignment: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:2"))
        .value("revision")
        .await?;
    assert_eq!(before_failed_assignment, after_failed_assignment);
    let tenant_two_reader = store.create_role(TenantId(2_i64), "reader").await?;
    let before_cross_tenant_inheritance: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:2"))
        .value("revision")
        .await?;
    assert!(
        store
            .inherit_role(TenantId(2_i64), tenant_two_reader, reader)
            .await
            .is_err()
    );
    let after_cross_tenant_inheritance: Option<i64> = conn
        .table("authority_tenant_revisions")
        .filter(db::col("tenant_key").eq("i64:2"))
        .value("revision")
        .await?;
    assert_eq!(
        before_cross_tenant_inheritance,
        after_cross_tenant_inheritance
    );
    store
        .grant_role_permission(TenantId(2_i64), tenant_two_reader, Ability::View)
        .await?;
    store
        .assign_role(TenantId(2_i64), PrincipalId(9_i64), tenant_two_reader)
        .await?;
    let tenant_two_policy =
        VersionedPolicy::<File>::with_permissions(1, Ability::View, rules(), catalog, 8)?;
    let tenant_two_context = Context::from_verified_membership(TenantId(2_i64), PrincipalId(9_i64));
    let tenant_two_scope = tenant_two_policy.query(&tenant_two_context).await?;
    assert!(tenant_two_scope.contains(ResourceId::new(10)).await?);
    assert!(!tenant_two_scope.contains(ResourceId::new(9)).await?);
    assert!(!tenant_two_scope.contains(ResourceId::new(1)).await?);
    store
        .revoke_role(TenantId(2_i64), PrincipalId(9_i64), tenant_two_reader)
        .await?;
    assert_eq!(tenant_two_scope.count().await?, 0);
    assert_eq!(
        tenant_two_policy
            .query(&tenant_two_context)
            .await?
            .count()
            .await?,
        0
    );

    // The generic store also accepts UUID tenant/principal identities.
    let uuid_catalog =
        PermissionCatalog::<UuidDeal>::new(vec![Permission::new(Ability::View, "deals.view")])
            .unwrap();
    let uuid_store = RbacStore::<UuidDeal>::new(uuid_catalog.clone());
    let uuid_tenant = Uuid::from_u128(1);
    let uuid_principal = Uuid::from_u128(123456);
    uuid_store.provision(TenantId(uuid_tenant)).await?;
    let uuid_role = uuid_store
        .create_role(TenantId(uuid_tenant), "reviewer")
        .await?;
    uuid_store
        .grant_role_permission(TenantId(uuid_tenant), uuid_role, Ability::View)
        .await?;
    uuid_store
        .assign_role(
            TenantId(uuid_tenant),
            PrincipalId(uuid_principal),
            uuid_role,
        )
        .await?;
    let uuid_policy = VersionedPolicy::<UuidDeal>::with_permissions(
        1,
        Ability::View,
        uuid_rbac_rules(),
        uuid_catalog,
        8,
    )?;
    let uuid_context =
        Context::from_verified_membership(TenantId(uuid_tenant), PrincipalId(uuid_principal));
    let uuid_scope = uuid_policy.query(&uuid_context).await?;
    assert!(uuid_scope.count().await? > 0);
    uuid_store
        .revoke_role_permission(TenantId(uuid_tenant), uuid_role, Ability::View)
        .await?;
    assert_eq!(
        uuid_scope.count().await?,
        0,
        "UUID RBAC revocation must fence an old scope"
    );
    assert_eq!(uuid_policy.query(&uuid_context).await?.count().await?, 0);
    Ok(())
}

struct FilePolicy;
#[policy]
impl FilePolicy {
    async fn view(user: &Member, file: &File) -> laravel::Result<Access> {
        // Fixture member comes from trusted application-owned membership, not input.
        let Ok(principal) = i64::try_from(user.id) else {
            return Ok(Access::deny_as_not_found());
        };
        let context =
            Context::from_verified_membership(TenantId(user.tenant_id), PrincipalId(principal));
        let policy = laravel::resolve::<VersionedPolicy<File>>().await?;
        Ok(
            if policy
                .query(&context)
                .await?
                .contains(ResourceId::new(file.id))
                .await?
            {
                Access::allow()
            } else {
                Access::deny_as_not_found()
            },
        )
    }
}

#[tokio::test]
async fn provider_boots() -> laravel::Result<()> {
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(AuthorityServiceProvider);
        })
        .create();
    app.boot().await?;
    let _authority = app.resolve::<Authority>().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn postgres_single_checks_match_row_scope() -> laravel::Result<()> {
    let url =
        std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL URL required");
    let policy = VersionedPolicy::<File>::new(1, Ability::View, rules(), 2)?;
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(AuthorityServiceProvider);
        })
        .with_services(move |app| {
            app.instance(policy);
        })
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&url));
        })
        .create();
    app.boot().await?;
    // Construct an actual v1 table and migration ledger using the first
    // registered migration only; seed prior state, then run all migrations.
    app.scope(async || -> laravel::Result<()> {
        let conn=db::default_connection()?;
        conn.query("CREATE TABLE migrations (id BIGSERIAL PRIMARY KEY, migration VARCHAR(255) NOT NULL, batch INTEGER NOT NULL)").statement().await?;
        conn.query("CREATE TABLE authority_tenant_revisions (tenant_id BIGINT PRIMARY KEY, policy_version BIGINT NOT NULL CHECK (policy_version > 0), revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0))").statement().await?;
        conn.query("INSERT INTO migrations (migration,batch) VALUES ('2026_12_03_000001_create_authority_tenant_revisions',1)").statement().await?;
        conn.query("INSERT INTO authority_tenant_revisions VALUES (-42,3,17)").statement().await?;
        Ok(())
    }).await?;
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        let conn = db::default_connection()?;
        let old_rev:Option<i64>=conn.table("authority_tenant_revisions").filter(db::col("tenant_key").eq("i64:-42")).value("revision").await?;
        assert_eq!(old_rev,Some(17));
        // Never drop or reuse an existing fixture table; the runner starts a fresh DB.
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY, tenant_id BIGINT, owner_id BIGINT, locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,1,7,false),(2,2,7,false),(3,1,7,true),(4,1,8,false),(5,1,7,NULL),(6,NULL,7,false),(7,1,NULL,false)").statement().await?;
        RevisionStore::initialize_tenant(TenantId(1_i64), 1).await?;
        RevisionStore::initialize_tenant(TenantId(2_i64), 1).await?;
        let context = Context::from_verified_membership(TenantId(1_i64), PrincipalId(7_i64));
        let plan = compile::<File>(&context, Ability::View, &rules()).unwrap();
        let scoped = query(&plan)?;
        let user = Member { id: 7, tenant_id: 1, password: None, remember_token: None };
        assert_eq!(scoped.ids_after(None, 100).await?, vec![1]);
        assert_eq!(scoped.count().await?, 1);
        let cases = [
            (1, Some(1), Some(7), Some(false)),
            (2, Some(2), Some(7), Some(false)),
            (3, Some(1), Some(7), Some(true)),
            (4, Some(1), Some(8), Some(false)),
            (5, Some(1), Some(7), None),
            (6, None, Some(7), Some(false)),
            (7, Some(1), None, Some(false)),
        ];
        for (id, tenant, owner, locked) in cases {
            let mut row = Row::from([("id", Value::Integer(id))]);
            if let Some(t) = tenant { row.insert("tenant_id", Value::Integer(t)); }
            if let Some(o) = owner { row.insert("owner_id", Value::Integer(o)); }
            if let Some(l) = locked { row.insert("locked", Value::Boolean(l)); }
            let expected = id == 1;
            assert_eq!(plan.check(&row).allowed(), expected);
            assert_eq!(scoped.contains(ResourceId::new(id)).await?, expected);
            assert_eq!(user.can(FilePolicy::view, &File { id }).await?, expected);
        }
        let no_allow = compile::<File>(&context, Ability::View, &[]).unwrap();
        assert_eq!(query(&no_allow)?.count().await?, 0);
        // Current-state denial is visible to an existing query plan: no final-decision cache.
        conn.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
        assert!(!scoped.contains(ResourceId::new(1)).await?);
        assert_eq!(scoped.count().await?, 0);

        // Restore ownership access through a revisioned business mutation.
        RevisionStore::mutate(TenantId(1_i64), async |tx| {
            tx.query("UPDATE authority_test_files SET locked=false WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        let policy = laravel::resolve::<VersionedPolicy<File>>().await?;
        let other_context = Context::from_verified_membership(TenantId(2_i64), PrincipalId(7_i64));
        let other = policy.query(&other_context).await?;
        assert_eq!(other.ids_after(None, 100).await?, vec![2]);
        let old = policy.query(&context).await?;
        assert!(old.contains(ResourceId::new(1)).await?);
        assert!(policy.query(&context).await?.contains(ResourceId::new(1)).await?);

        // A failed authorization mutation must roll back both revision and data.
        let failed: laravel::Result<()> = RevisionStore::mutate(TenantId(1_i64), async |tx| {
            tx.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
            Err(laravel::abort_with(409, "Test rollback"))
        }).await;
        assert!(failed.is_err());
        assert!(old.contains(ResourceId::new(1)).await?);

        // Commit revocation of the previous ownership access. Another resource
        // is not mutated, but even its old scope must fail the revision fence.
        conn.query("INSERT INTO authority_test_files VALUES (8,1,7,false)").statement().await?;
        RevisionStore::mutate(TenantId(1_i64), async |tx| {
            tx.query("UPDATE authority_test_files SET owner_id=8 WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        assert_eq!(old.count().await?, 0);
        assert_eq!(other.ids_after(None, 100).await?, vec![2]);
        assert!(!user.can(FilePolicy::view, &File { id: 1 }).await?);
        let fresh = policy.query(&context).await?;
        assert!(!fresh.contains(ResourceId::new(1)).await?);
        assert_eq!(fresh.ids_after(None, 100).await?, vec![8]);
        RevisionStore::publish(TenantId(1_i64), 2).await?;
        assert!(policy.query(&context).await.is_err());
        assert_eq!(fresh.count().await?, 0);
        let next = VersionedPolicy::<File>::new(2, Ability::View, rules(), 2)?;
        assert_eq!(next.query(&context).await?.ids_after(None, 100).await?, vec![8]);
        uuid_equivalence().await?;
        // An unprovisioned mapped ability must not silently bypass its Deny
        // path via a matching static owner rule.
        let catalog = PermissionCatalog::<File>::new(vec![
            Permission::new(Ability::View, "files.view"),
        ]).unwrap();
        let mapped = ValidatedPolicy::new(rules()).unwrap()
            .bind_with_permissions(&context, Ability::View, &catalog);
        assert!(mapped.requires_permission_state());
        assert!(query(&mapped).is_err());
        let guarded = VersionedPolicy::with_permissions(2, Ability::View, rules(), catalog.clone(), 4)?;
        assert_eq!(guarded.query(&context).await?.count().await?, 0);
        RbacStore::new(catalog).provision(TenantId(1_i64)).await?;
        assert_eq!(guarded.query(&context).await?.ids_after(None, 100).await?, vec![8]);
        rbac_equivalence().await?;
        rebac_equivalence().await?;
        grant_equivalence().await?;
        Ok(())
    }).await
}
