use super::*;
use authority_laravel::{
    AuthorityMetrics, FieldProjection, FieldRule, MetricEvent as Event,
    MetricOperation as Operation, MetricsSnapshot, SearchRequest,
};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn authorization_observability() -> laravel::Result<()> {
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
    let metrics = AuthorityMetrics::default();
    let authority = bigint_authority().with_metrics(metrics.clone());
    let provider = AuthorityServiceProvider::new(authority.clone());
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
        let b = boundary(771_i64);
        let other = boundary(772_i64);
        let conn = db::default_connection()?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY, tenant_id BIGINT, owner_id BIGINT, locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,771,7,false),(2,772,7,false),(3,771,7,true),(4,771,8,false)").statement().await?;
        // Bootstrap without telemetry so exact counts reflect the operations under test.
        initialize(b, 1).await?;
        initialize(other, 1).await?;
        let ctx = verified_context(b, principal(b, 7_i64)).await?;
        let foreign = verified_context(other, principal(other, 7_i64)).await?;
        let uninstrumented = bigint_authority();
        assert!(uninstrumented.metrics().is_none());
        let ordinary = uninstrumented.policy::<File>(1, Ability::View, rules(), 1)?;
        assert_eq!(ordinary.query(&ctx).await?.ids_after(None, 10).await?, vec![1]);
        assert_eq!(metrics.snapshot(), MetricsSnapshot::default());

        let a = Authority::current().await?;
        let policy = a.policy::<File>(1, Ability::View, rules(), 1)?;
        let first = policy.query(&ctx).await?;
        assert!(first.contains(ResourceId::new(1)).await?);
        assert!(!first.contains(ResourceId::new(2)).await?);
        assert_eq!(first.check_many(&[ResourceId::new(1), ResourceId::new(2), ResourceId::new(999), ResourceId::new(1)]).await?, vec![(1,true),(2,false),(999,false),(1,true)]);
        assert!(first.check_many(&[]).await?.is_empty());
        assert_eq!(first.count().await?, 1);
        assert_eq!(first.ids_after(None, 10).await?, vec![1]);
        let _hit = policy.query(&ctx).await?;
        assert_eq!(policy.query(&foreign).await?.ids_after(None, 10).await?, vec![2]);
        let old = policy.query(&ctx).await?;
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.operation(Operation::QueryBuild).succeeded, 4);
        assert_eq!(snapshot.operation(Operation::RevisionRead).succeeded, 4);
        assert_eq!(snapshot.operation(Operation::PlanBind).succeeded, 3);
        assert_eq!(snapshot.event(Event::PlanHit), 1);
        assert_eq!(snapshot.event(Event::PlanMiss), 3);
        assert_eq!(snapshot.event(Event::PlanEvicted), 2);
        assert_eq!(snapshot.event(Event::PointAllowed), 1);
        assert_eq!(snapshot.event(Event::PointNotAllowed), 1);
        assert_eq!(snapshot.event(Event::BatchAllowed), 2);
        assert_eq!(snapshot.event(Event::BatchNotAllowed), 2);
        assert_eq!(snapshot.operation(Operation::BatchSql).succeeded, 1);
        assert_eq!(snapshot.operation(Operation::PageSql).succeeded, 2);

        let owner = TypedField::<File, i64>::new("owner_id");
        let fields = FieldReadPolicy::new(a.policy(1, Ability::View, rules(), 2)?, owner,
            vec![Rule::allow(Ability::View, TypedExpr::always())])?;
        assert_eq!(fields.read(&ctx, ResourceId::new(1)).await?, Some(Some(7)));
        let projection = FieldProjection::new(a.policy(1, Ability::View, rules(), 2)?,
            vec![FieldRule::new(owner, vec![Rule::allow(Ability::View, TypedExpr::always())])?])?;
        assert_eq!(projection.page(&ctx, None, 10).await?.len(), 1);
        let search = projection.search(&ctx, &SearchRequest::default()).await?;
        assert_eq!(search.count().await?, 1);
        assert_eq!(search.ids_page(0, 10).await?, vec![1]);
        assert_eq!(search.integer_summary("owner_id").await?.sum.as_deref(), Some("7"));
        assert_eq!(policy.inspect_many(&ctx, &[ResourceId::new(1)]).await?.len(), 1);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.operation(Operation::FieldSql).succeeded, 2);
        assert_eq!(snapshot.operation(Operation::SearchSql).succeeded, 3);
        assert_eq!(snapshot.operation(Operation::InspectorSql).succeeded, 1);

        // Rollback must preserve authorization; committed revocation fences old scopes.
        let failed: laravel::Result<()> = a.revisions().mutate(b, async |tx| {
            tx.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
            Err(laravel::abort_with(409, "sensitive fixture error"))
        }).await;
        assert!(failed.is_err());
        assert!(old.contains(ResourceId::new(1)).await?);
        a.revisions().mutate(b, async |tx| {
            tx.query("UPDATE authority_test_files SET locked=true WHERE id=1").statement().await?;
            Ok(())
        }).await?;
        assert!(!old.contains(ResourceId::new(1)).await?);
        assert_eq!(policy.query(&ctx).await?.count().await?, 0);
        a.revisions().publish(b, 2).await?;
        assert!(policy.query(&ctx).await.is_err());
        // SQL errors are not counted as denials.
        let scope = policy.query(&foreign).await?;
        let before = metrics.snapshot().event(Event::PointNotAllowed);
        conn.query("DROP TABLE authority_test_files").statement().await?;
        assert!(scope.contains(ResourceId::new(2)).await.is_err());
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.operation(Operation::RevisionMutation).succeeded, 2);
        assert_eq!(snapshot.operation(Operation::RevisionMutation).failed, 1);
        assert_eq!(snapshot.operation(Operation::QueryBuild).failed, 1);
        assert_eq!(snapshot.operation(Operation::PointSql).failed, 1);
        assert_eq!(snapshot.event(Event::PointNotAllowed), before);
        assert!(Operation::ALL.iter().all(|op| snapshot.operation(*op).in_flight == 0));
        assert!(snapshot.operation(Operation::PointSql).elapsed > std::time::Duration::ZERO);
        Ok::<(), laravel::Error>(())
    }).await
}
