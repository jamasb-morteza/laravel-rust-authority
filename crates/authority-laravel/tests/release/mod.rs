use super::*;
use authority_laravel::{GuardedOperator, OperatorAction, OperatorReport, OperatorRequest};

// Use the native migration runner with the exact historical six migrations,
// then the current provider's complete migration set. No source copy or
// fabricated migration ledger; only a disposable database.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn forward_migration_preserves_security_state() -> laravel::Result<()> {
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
    let authority = bigint_authority();
    let old_authority = authority.clone();
    let old_url = url.clone();
    let all = db::migrations!("database/migrations");
    let old = db::Migrations::__new(
        1,
        false,
        all.by_name()
            .into_iter()
            .filter(|(name, _)| {
                !name.contains("000007_create_authority_operator_audit")
                    && !name.contains("000008_create_authority_approvals")
                    && !name.contains("000009_extend_authority_read_approvals")
            })
            .map(|(_, m)| *m)
            .collect(),
    );
    let old_app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_migrations(old)
        .with_services(move |services| {
            services.instance(old_authority);
        })
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&old_url));
        })
        .create();
    old_app.command("migrate --force").await.assert_successful();
    let (b,ctx,revision,audit,p,before)=old_app.scope(async || {
        let conn=db::default_connection()?;
        assert_eq!(conn.table("migrations").count().await?,6);
        assert!(!conn.schema().has_table("authority_operator_audit").await?);
        let b=boundary(775_i64);
        initialize(b,1).await?;
        let ctx=verified_context(b,principal(b,7_i64)).await?;
        let a=Authority::current().await?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_id BIGINT,locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,775,7,false)").statement().await?;
        let catalog=PermissionCatalog::<File>::new(vec![Permission::new(Ability::View,"release.view")]).unwrap();
        let rbac=a.rbac(catalog.clone());
        rbac.provision(b).await?;
        rbac.grant_direct_permission(b,ctx.actor(),Ability::View).await?;
        let p=a.policy_with_permissions::<File>(1,Ability::View,vec![],catalog,2)?;
        let before=p.query(&ctx).await?;
        assert!(before.contains(ResourceId::new(1)).await?);
        let revision=a.revisions().status(b).await?.revision;
        let audit=a.audit().events_after(b,-1,500).await?;
        Ok::<_,laravel::Error>((b,ctx,revision,audit,p,before))
    }).await?;
    let provider = AuthorityServiceProvider::new(authority);
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&url));
        })
        .create();
    app.command("migrate --force").await.assert_successful();
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        let conn = db::default_connection()?;
        let a = Authority::current().await?;
        assert_eq!(conn.table("migrations").count().await?, 9);
        assert_eq!(a.revisions().status(b).await?.revision, revision);
        let after = a.audit().events_after(b, -1, 500).await?;
        assert_eq!(
            audit
                .iter()
                .map(|e| (&e.action, e.revision, e.policy_version))
                .collect::<Vec<_>>(),
            after
                .iter()
                .map(|e| (&e.action, e.revision, e.policy_version))
                .collect::<Vec<_>>()
        );
        assert!(before.contains(ResourceId::new(1)).await?);
        assert!(p.query(&ctx).await?.contains(ResourceId::new(1)).await?);
        let op = a.policy::<File>(
            1,
            Ability::Update,
            vec![Rule::allow(Ability::Update, TypedExpr::always())],
            2,
        )?;
        let workflow =
            GuardedOperator::new("migration_check", &p, &op, OperatorAction::Inspect, None)?;
        let report = workflow
            .run(
                &ctx,
                &ctx,
                None,
                &[ResourceId::new(1)],
                OperatorRequest::Inspect,
                async |_, _, _, _, _, _| Ok(true),
            )
            .await?;
        assert!(matches!(report, OperatorReport::Inspection(_)));
        assert_eq!(a.operator_audit_after(b, 0, 10).await?.len(), 1);
        assert_eq!(a.revisions().status(b).await?.revision, revision);
        Ok::<(), laravel::Error>(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn generated_native_sql_equivalence() -> laravel::Result<()> {
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
    let provider = AuthorityServiceProvider::new(bigint_authority());
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&url));
        })
        .create();
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        let conn=db::default_connection()?;
        let b=boundary(776_i64);
        let other=boundary(777_i64);
        initialize(b,1).await?;
        initialize(other,1).await?;
        let a=Authority::current().await?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_id BIGINT,locked BOOLEAN)").statement().await?;
        let mut data=Vec::new();
        let mut id=0_i64;
        for tenant in [None,Some(776_i64),Some(777_i64)] {
            for owner in [None,Some(-1_i64),Some(0),Some(1),Some(2),Some(3),Some(i64::MAX)] {
                for locked in [None,Some(false),Some(true)] {
                    id+=1;
                    db::query!(conn,"INSERT INTO authority_test_files VALUES ({id},{tenant},{owner},{locked})").insert().await?;
                    data.push((id,tenant,owner,locked));
                }
            }
        }
        let ids=data.iter().map(|(id,_,_,_)|ResourceId::<File>::new(*id)).collect::<Vec<_>>();
        let owner=TypedField::<File,i64>::new("owner_id");
        let locked=TypedField::<File,bool>::new("locked");
        let mut checks=0;
        for (boundary,tenant) in [(b,776),(other,777)] {
            for actor in [1,2] {
                let ctx=verified_context(boundary,principal(boundary,actor)).await?;
                for threshold in [-1,0,1,2] {
                    for alternative in [0,3] {
                        let rules=vec![
                            Rule::allow(Ability::View,owner.eq(actor).or(owner.eq(alternative))),
                            Rule::deny(Ability::View,locked.eq(true)),
                            Rule::require(Ability::View,owner.ge(threshold)),
                        ];
                        let plan=compile(&ctx,Ability::View,&rules).unwrap();
                        let policy=a.policy::<File>(1,Ability::View,rules,2)?;
                        let scope=policy.query(&ctx).await?;
                        let expected=data.iter().map(|&(id,t,o,l)| {
                            let allowed=t==Some(tenant) && o.is_some_and(|o|(o==actor||o==alternative)&&o>=threshold) && l==Some(false);
                            let mut row=Row::from([("id",Value::Integer(id))]);
                            if let Some(t)=t { row.insert("tenant_id",Value::Integer(t)); }
                            if let Some(o)=o { row.insert("owner_id",Value::Integer(o)); }
                            if let Some(l)=l { row.insert("locked",Value::Boolean(l)); }
                            assert_eq!(plan.check(&row).allowed(),allowed,"case={checks} id={id}");
                            (id,allowed)
                        }).collect::<Vec<_>>();
                        assert_eq!(scope.check_many(&ids).await?,expected);
                        let allowed=expected.iter().filter_map(|(id,yes)|yes.then_some(*id)).collect::<Vec<_>>();
                        assert_eq!(scope.count().await?,allowed.len() as u64);
                        let mut paged=Vec::new();
                        let mut after=None;
                        loop {
                            let page=scope.ids_after(after,2).await?;
                            if page.is_empty(){break;}
                            after=page.last().copied().map(ResourceId::new);
                            paged.extend(page);
                        }
                        assert_eq!(paged,allowed);
                        for (id,yes) in expected.iter().step_by(7) {assert_eq!(scope.contains(ResourceId::new(*id)).await?,*yes);}
                        checks+=1;
                    }
                }
            }
        }
        assert_eq!(checks,32);
        println!("GENERATED_SQL_CASES={}",checks*data.len());
        Ok::<(),laravel::Error>(())
    }).await
}
