use authority_core::*;
use authority_laravel::{
    Authority, AuthorityServiceProvider, RbacStore, RevisionStore, RoleId, VersionedPolicy, query,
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
    assert!(store.find_role(TenantId(2_i64), "reader").await?.is_none());
    let found_reader = store.find_role(TenantId(1_i64), "reader").await?.unwrap();
    assert_eq!(found_reader.id, reader);
    assert_eq!(found_reader.key, "reader");
    assert!(RoleId::from_raw(-1).is_none());
    store
        .grant_role_permission(TenantId(1_i64), reader, Ability::View)
        .await?;
    store
        .assign_role(TenantId(1_i64), PrincipalId(9_i64), reader)
        .await?;

    // RBAC is an additional allow path in the same SQL predicate. Static
    // ABAC deny rules still win, and a direct deny overrides a role grant.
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
    store
        .revoke_role_permission(TenantId(1_i64), reader, Ability::View)
        .await?;
    assert_eq!(policy.query(&context).await?.count().await?, 0);
    store.delete_role(TenantId(1_i64), reader).await?;
    assert!(store.find_role(TenantId(1_i64), "reader").await?.is_none());
    let cascaded_assignments = conn
        .table("authority_principal_roles")
        .filter(db::col("tenant_key").eq("i64:1"))
        .filter(db::col("role_id").eq(reader.get()))
        .count()
        .await?;
    assert_eq!(cascaded_assignments, 0);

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
        rbac_equivalence().await?;
        Ok(())
    }).await
}
