use authority_core::*;
use authority_laravel::{
    Authority, AuthorityServiceProvider, RevisionStore, VersionedPolicy, query,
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
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        let conn = db::default_connection()?;
        // Never drop or reuse an existing fixture table; the runner starts a fresh DB.
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY, tenant_id BIGINT, owner_id BIGINT, locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,1,7,false),(2,2,7,false),(3,1,7,true),(4,1,8,false),(5,1,7,NULL),(6,NULL,7,false),(7,1,NULL,false)").statement().await?;
        RevisionStore::initialize_tenant(TenantId(1), 1).await?;
        RevisionStore::initialize_tenant(TenantId(2), 1).await?;
        let context = Context::from_verified_membership(TenantId(1), PrincipalId(7));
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
        RevisionStore::mutate(TenantId(1), async |tx| {
            tx.query("UPDATE authority_test_files SET locked=false WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        let policy = laravel::resolve::<VersionedPolicy<File>>().await?;
        let other_context = Context::from_verified_membership(TenantId(2), PrincipalId(7));
        let other = policy.query(&other_context).await?;
        assert_eq!(other.ids_after(None, 100).await?, vec![2]);
        let old = policy.query(&context).await?;
        assert!(old.contains(ResourceId::new(1)).await?);
        assert!(policy.query(&context).await?.contains(ResourceId::new(1)).await?);

        // A failed authorization mutation must roll back both revision and data.
        let failed: laravel::Result<()> = RevisionStore::mutate(TenantId(1), async |tx| {
            tx.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
            Err(laravel::abort_with(409, "Test rollback"))
        }).await;
        assert!(failed.is_err());
        assert!(old.contains(ResourceId::new(1)).await?);

        // Commit revocation of the previous ownership access. Another resource
        // is not mutated, but even its old scope must fail the revision fence.
        conn.query("INSERT INTO authority_test_files VALUES (8,1,7,false)").statement().await?;
        RevisionStore::mutate(TenantId(1), async |tx| {
            tx.query("UPDATE authority_test_files SET owner_id=8 WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        assert_eq!(old.count().await?, 0);
        assert_eq!(other.ids_after(None, 100).await?, vec![2]);
        assert!(!user.can(FilePolicy::view, &File { id: 1 }).await?);
        let fresh = policy.query(&context).await?;
        assert!(!fresh.contains(ResourceId::new(1)).await?);
        assert_eq!(fresh.ids_after(None, 100).await?, vec![8]);
        RevisionStore::publish(TenantId(1), 2).await?;
        assert!(policy.query(&context).await.is_err());
        assert_eq!(fresh.count().await?, 0);
        let next = VersionedPolicy::<File>::new(2, Ability::View, rules(), 2)?;
        assert_eq!(next.query(&context).await?.ids_after(None, 100).await?, vec![8]);
        Ok(())
    }).await
}
