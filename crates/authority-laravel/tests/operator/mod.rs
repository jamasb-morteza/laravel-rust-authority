use super::*;
use authority_laravel::{GuardedOperator, OperatorAction, OperatorReport, OperatorRequest};

async fn verify<R: Resource>(
    _: &mut db::AnyTransaction<'_>,
    _: &AuthorizationContext,
    _: &AuthorizationContext,
    _: Option<&AuthorizationContext>,
    _: &[ResourceId<R>],
    _: &OperatorRequest<'_, R>,
) -> laravel::Result<bool> {
    Ok(true)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn guarded_operator_workflows() -> laravel::Result<()> {
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
    let authority = bigint_authority();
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
        let b=boundary(773_i64);
        let foreign_b=boundary(774_i64);
        let conn=db::default_connection()?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY, tenant_id BIGINT, owner_id BIGINT, locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,773,7,false),(2,773,7,true),(3,774,7,false),(4,773,8,false)").statement().await?;
        initialize(b,1).await?;
        initialize(foreign_b,1).await?;
        let subject=verified_context(b,principal(b,7_i64)).await?;
        let operator=verified_context(b,principal(b,8_i64)).await?;
        let approver=verified_context(b,principal(b,9_i64)).await?;
        let foreign=verified_context(foreign_b,principal(foreign_b,7_i64)).await?;
        let a=Authority::current().await?;
        let target=a.policy::<File>(1,Ability::View,rules(),4)?;
        // Separate permission catalog and exact operator/approver identities,
        // restricted independently to rows belonging to owner 7.
        let operator_catalog=PermissionCatalog::<File>::new(vec![Permission::new(Ability::Update,"operator.inspect")]).unwrap();
        let approval_catalog=PermissionCatalog::<File>::new(vec![Permission::new(Ability::Update,"operator.approve")]).unwrap();
        let operator_store=a.rbac(operator_catalog.clone());
        let approval_store=a.rbac(approval_catalog.clone());
        operator_store.provision(b).await?;
        approval_store.provision(b).await?;
        operator_store.grant_direct_permission(b,operator.actor(),Ability::Update).await?;
        approval_store.grant_direct_permission(b,approver.actor(),Ability::Update).await?;
        // Require an explicit administrative row restriction in addition to mapped permission.
        let guard_rules=vec![Rule{ability:Ability::Update,effect:Effect::Require,when:Expr::Eq("owner_id",Operand::Literal(Value::Integer(7)))}];
        let op=a.policy_with_permissions::<File>(1,Ability::Update,guard_rules.clone(),operator_catalog,4)?;
        let ap=a.policy_with_permissions::<File>(1,Ability::Update,guard_rules,approval_catalog,4)?;
        assert!(GuardedOperator::new("bad name",&target,&op,OperatorAction::Inspect,None).is_err());
        assert!(GuardedOperator::new("bad",&target,&target,OperatorAction::Inspect,None).is_err());
        assert!(GuardedOperator::new("bad",&target,&op,OperatorAction::Simulate,None).is_err());
        assert!(GuardedOperator::new("bad",&target,&op,OperatorAction::Impact,Some(&op)).is_err());
        let inspect=GuardedOperator::new("inspect_files",&target,&op,OperatorAction::Inspect,None)?;
        let simulate=GuardedOperator::new("simulate_files",&target,&op,OperatorAction::Simulate,Some(&ap))?;
        let impact=GuardedOperator::new("impact_files",&target,&op,OperatorAction::Impact,Some(&ap))?;
        let ids=[ResourceId::new(1),ResourceId::new(2)];
        let revision=a.revisions().status(b).await?.revision;
        let result=inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await?;
        let OperatorReport::Inspection(rows)=result else {panic!("wrong report")};
        assert_eq!(rows.len(),2);
        assert!(rows[0].report.as_ref().unwrap().explanation.decision.allowed());
        assert!(!rows[1].report.as_ref().unwrap().explanation.decision.allowed());
        assert!(inspect.run(&subject,&subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());
        assert!(inspect.run(&operator,&foreign,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());
        assert!(inspect.run(&operator,&subject,None,&[ResourceId::new(1),ResourceId::new(3)],OperatorRequest::Inspect,verify::<File>).await.is_err());
        assert!(inspect.run(&operator,&subject,None,&[ResourceId::new(1),ResourceId::new(4)],OperatorRequest::Inspect,verify::<File>).await.is_err());
        assert!(inspect.run(&operator,&subject,None,&[ResourceId::new(999)],OperatorRequest::Inspect,verify::<File>).await.is_err());
        assert!(inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,async |_,_,_,_,_,_|Ok(false)).await.is_err());
        assert!(inspect.run(&operator,&subject,None,&[ids[0],ids[0]],OperatorRequest::Inspect,verify::<File>).await.is_err());
        let candidate=vec![Rule::allow(Ability::View,TypedExpr::always())];
        assert!(inspect.run(&operator,&subject,None,&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await.is_err());
        assert!(simulate.run(&operator,&subject,None,&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await.is_err());
        assert!(simulate.run(&operator,&subject,Some(&operator),&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await.is_err());
        assert!(simulate.run(&operator,&subject,Some(&subject),&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await.is_err());
        assert!(simulate.run(&operator,&subject,Some(&foreign),&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await.is_err());
        let OperatorReport::Simulation(report)=simulate.run(&operator,&subject,Some(&approver),&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await? else {panic!("wrong simulation")};
        assert_eq!(report.newly_allowed,1);
        let OperatorReport::Impact(summary)=impact.run(&operator,&subject,Some(&approver),&ids,OperatorRequest::Impact(&candidate),verify::<File>).await? else {panic!("wrong impact")};
        assert_eq!(summary.newly_allowed,1);
        assert_eq!(summary.unchanged_allowed,1);
        assert_eq!(a.revisions().status(b).await?.revision,revision);
        let events=a.operator_audit_after(b,0,500).await?;
        assert_eq!(events.iter().filter(|e|e.outcome=="allowed").count(),3);
        assert_eq!(events.iter().filter(|e|e.outcome=="denied").count(),10);
        assert_eq!(events[0].workflow_key,"inspect_files");
        assert_eq!(events[0].resource_keys.as_deref(),Some("i64:1,i64:2"));
        assert_eq!(events[0].subject_key.as_deref(),Some(subject.actor().id().key().as_str()));
        assert!(events.iter().filter(|e|e.outcome=="denied").all(|e|e.resource_keys.is_none() && e.subject_key.is_none() && e.approver_key.is_none()));
        assert_eq!(events.last().unwrap().approver_key.as_deref(),Some(approver.actor().id().key().as_str()));
        assert!(a.operator_audit_after(foreign_b,0,500).await?.is_empty());
        assert_eq!(a.operator_audit_after(b,events[0].id,1).await?[0].id,events[1].id);
        assert!(a.operator_audit_after(b,0,501).await.is_err());
        conn.transaction(async |_| {
            assert!(inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());
            Ok(())
        }).await?;

        assert!(conn.query("UPDATE authority_operator_audit SET outcome=outcome").statement().await.is_err());
        assert!(conn.query("DELETE FROM authority_operator_audit").statement().await.is_err());
        assert!(conn.query("TRUNCATE authority_operator_audit").statement().await.is_err());

        // The authorized report/audit transaction and a concurrent fact
        // revocation are serialized by the same boundary lock.
        let (ready_tx,ready_rx)=tokio::sync::oneshot::channel();
        let (release_tx,release_rx)=tokio::sync::oneshot::channel();
        let (report,revocation)=tokio::time::timeout(std::time::Duration::from_secs(10),async {
            tokio::join!(
                inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,async |_,o,s,ap,requested,request| {
                    assert_eq!(*o,operator);
                    assert_eq!(*s,subject);
                    assert!(ap.is_none());
                    assert_eq!(requested.iter().map(|id|id.value()).collect::<Vec<_>>(),vec![1,2]);
                    assert_eq!(request.action(),OperatorAction::Inspect);
                    ready_tx.send(()).unwrap();
                    release_rx.await.unwrap();
                    Ok(true)
                }),
                async {
                    ready_rx.await.unwrap();
                    let mut revoke=Box::pin(operator_store.deny_direct_permission(b,operator.actor(),Ability::Update));
                    assert!(tokio::time::timeout(std::time::Duration::from_millis(200),&mut revoke).await.is_err());
                    release_tx.send(()).unwrap();
                    revoke.await
                }
            )
        }).await.expect("operator/revocation lock test must finish");
        report?;
        revocation?;
        assert!(inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());
        operator_store.grant_direct_permission(b,operator.actor(),Ability::Update).await?;

        // Revocation and expired/suspended approval never reuse a prior report.
        approval_store.deny_direct_permission(b,approver.actor(),Ability::Update).await?;
        assert!(simulate.run(&operator,&subject,Some(&approver),&ids,OperatorRequest::Simulate(&candidate),verify::<File>).await.is_err());
        operator_store.deny_direct_permission(b,operator.actor(),Ability::Update).await?;
        assert!(inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());
        operator_store.grant_direct_permission(b,operator.actor(),Ability::Update).await?;
        a.identities().suspend_actor(subject.actor()).await?;
        assert!(inspect.run(&operator,&subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());

        assert_eq!(a.operator_audit_after(b,0,500).await?.last().unwrap().outcome,"denied");
        #[cfg(feature="dynamic-policy")]
        dynamic_workflow(&a,foreign_b,&foreign).await?;
        // Audit storage failure must prevent any report from escaping.
        let current_subject=verified_context(b,principal(b,10_i64)).await?;
        conn.query("CREATE FUNCTION fail_operator_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rollback'; END $$").statement().await?;
        conn.query("CREATE TRIGGER fail_operator_audit BEFORE INSERT ON authority_operator_audit FOR EACH ROW EXECUTE FUNCTION fail_operator_audit()").statement().await?;
        assert!(inspect.run(&operator,&current_subject,None,&ids,OperatorRequest::Inspect,verify::<File>).await.is_err());
        Ok::<(),laravel::Error>(())
    }).await
}

#[cfg(feature = "dynamic-policy")]
async fn dynamic_workflow(
    a: &Authority,
    b: AuthorizationBoundary,
    subject: &AuthorizationContext,
) -> laravel::Result<()> {
    let operator = verified_context(b, principal(b, 8_i64)).await?;
    let approver = verified_context(b, principal(b, 9_i64)).await?;
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_custom_objects (id BIGINT PRIMARY KEY,tenant_id BIGINT,object_kind TEXT,number_slot BIGINT,text_slot TEXT,locked BOOLEAN)").statement().await?;
    conn.query("INSERT INTO authority_test_custom_objects VALUES (1,774,'invoices',100,'a',false),(2,774,'invoices',200,'b',false),(3,774,'contacts',100,'c',false)").statement().await?;
    let registry = a.dynamic_schemas();
    let source = "object invoices discriminator object_kind; field total integer number_slot; ability read view; allow read when total == 100;";
    registry
        .publish(b, 1, 2, &[registry.prepare::<CustomObject>(source)?])
        .await?;
    let target = registry
        .load::<CustomObject>(b, "invoices", "read", 4)
        .await?;
    let op = a.policy::<CustomObject>(
        2,
        Ability::Update,
        vec![Rule::allow(Ability::Update, TypedExpr::always())],
        4,
    )?;
    let ap = a.policy::<CustomObject>(
        2,
        Ability::Update,
        vec![Rule::allow(Ability::Update, TypedExpr::always())],
        4,
    )?;
    let workflow = GuardedOperator::dynamic(
        "dynamic_impact",
        &target,
        &op,
        OperatorAction::Impact,
        Some(&ap),
    )?;
    let candidate = source.replace("total == 100", "true");
    let ids = [ResourceId::new(1), ResourceId::new(2)];
    let OperatorReport::Impact(report) = workflow
        .run(
            &operator,
            subject,
            Some(&approver),
            &ids,
            OperatorRequest::ImpactManifest(&candidate),
            verify::<CustomObject>,
        )
        .await?
    else {
        panic!("wrong report")
    };
    assert_eq!(report.newly_allowed, 1);
    assert!(
        workflow
            .run(
                &operator,
                subject,
                Some(&approver),
                &[ResourceId::new(3)],
                OperatorRequest::ImpactManifest(&candidate),
                verify::<CustomObject>
            )
            .await
            .is_err()
    );
    let invalid = candidate.replace("invoices", "contacts");
    assert!(
        workflow
            .run(
                &operator,
                subject,
                Some(&approver),
                &ids,
                OperatorRequest::ImpactManifest(&invalid),
                verify::<CustomObject>
            )
            .await
            .is_err()
    );
    let events = a.operator_audit_after(b, 0, 10).await?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].object_key.as_deref(), Some("invoices"));
    assert_eq!(events[0].logical_ability.as_deref(), Some("read"));
    Ok(())
}
