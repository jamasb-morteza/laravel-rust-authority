use super::*;
use authority_laravel::{
    ApprovalPolicy, ApprovalUse, GuardedOperator, OperatorAction, OperatorReport, OperatorRequest,
    RoleDefinitionAction, RoleDefinitionAdministration, RoleDefinitionChange, RoleDefinitionResult,
};

async fn operator_verify<R: Resource>(
    _: &mut db::AnyTransaction<'_>,
    _: &AuthorizationContext,
    _: &AuthorizationContext,
    _: Option<&AuthorizationContext>,
    _: &[ResourceId<R>],
    _: &OperatorRequest<'_, R>,
) -> laravel::Result<bool> {
    Ok(true)
}
async fn role_verify(
    _: &mut db::AnyTransaction<'_>,
    _: &AuthorizationContext,
    _: &AuthorizationContext,
    _: ResourceId<File>,
    _: RoleDefinitionChange<'_>,
) -> laravel::Result<bool> {
    Ok(true)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn final_guarded_workflows() -> laravel::Result<()> {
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
    app.scope(async ||{
        let b=boundary(781_i64);
        initialize(b,1).await?;
        let requester=verified_context(b,principal(b,7_i64)).await?;
        let approver=verified_context(b,principal(b,8_i64)).await?;
        let subject=verified_context(b,principal(b,9_i64)).await?;
        let alternate=verified_context(b,principal(b,10_i64)).await?;
        let conn=db::default_connection()?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_id BIGINT,locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,781,9,false),(2,781,9,true),(3,782,9,false)").statement().await?;
        let a=Authority::current().await?;
        let initiate=PermissionCatalog::<File>::new(vec![Permission::new(Ability::Update,"workflow.initiate")]).unwrap();
        let approve=PermissionCatalog::<File>::new(vec![Permission::new(Ability::Update,"workflow.approve")]).unwrap();
        let is=a.rbac(initiate.clone());let aps=a.rbac(approve.clone());
        is.provision(b).await?;aps.provision(b).await?;
        is.grant_direct_permission(b,requester.actor(),Ability::Update).await?;
        aps.grant_direct_permission(b,approver.actor(),Ability::Update).await?;
        Box::pin(read_tickets(&a,&requester,&approver,&subject,&alternate,&initiate,&approve)).await?;
        Box::pin(role_definitions(&a,&requester,&approver,&subject,&initiate,&approve)).await?;
        #[cfg(feature="dynamic-policy")]
        Box::pin(dynamic_tickets(&a,&requester,&approver,&subject,&initiate,&approve)).await?;
        Ok::<(),laravel::Error>(())
    }).await
}

async fn read_tickets(
    a: &Authority,
    requester: &AuthorizationContext,
    approver: &AuthorizationContext,
    subject: &AuthorizationContext,
    alternate: &AuthorizationContext,
    initiate: &PermissionCatalog<File>,
    approve: &PermissionCatalog<File>,
) -> laravel::Result<()> {
    let b = requester.boundary();
    let target = a.policy::<File>(1, Ability::View, rules(), 2)?;
    let op = a.policy_with_permissions::<File>(1, Ability::Update, vec![], initiate.clone(), 2)?;
    let ap = a.policy_with_permissions::<File>(1, Ability::Update, vec![], approve.clone(), 2)?;
    let inspect = GuardedOperator::new(
        "durable_inspect",
        &target,
        &op,
        OperatorAction::Inspect,
        Some(&ap),
    )?
    .require_durable_approval()?;
    let sim = GuardedOperator::new(
        "durable_simulate",
        &target,
        &op,
        OperatorAction::Simulate,
        Some(&ap),
    )?
    .require_durable_approval()?;
    let impact = GuardedOperator::new(
        "durable_impact",
        &target,
        &op,
        OperatorAction::Impact,
        Some(&ap),
    )?
    .require_durable_approval()?;
    let ids = [ResourceId::new(1), ResourceId::new(2)];
    let revision = a.revisions().status(b).await?.revision;
    assert!(
        inspect
            .run(
                requester,
                subject,
                Some(approver),
                &ids,
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(
        inspect
            .approve(
                requester,
                subject,
                requester,
                &ids,
                OperatorRequest::Inspect,
                60,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(
        inspect
            .approve(
                requester,
                subject,
                subject,
                &ids,
                OperatorRequest::Inspect,
                60,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(
        inspect
            .approve(
                requester,
                subject,
                approver,
                &[ids[0], ResourceId::new(3)],
                OperatorRequest::Inspect,
                60,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    let ticket = inspect
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Inspect,
            60,
            operator_verify::<File>,
        )
        .await?;
    let approval = ApprovalUse {
        ticket,
        approver: *approver,
    };
    assert!(
        inspect
            .run_approved(
                requester,
                alternate,
                approval,
                &ids,
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(
        inspect
            .run_approved(
                requester,
                subject,
                approval,
                &[ids[1], ids[0]],
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(
        inspect
            .run_approved(
                requester,
                subject,
                approval,
                &ids,
                OperatorRequest::Inspect,
                async |_, _, _, _, _, _| Ok(false)
            )
            .await
            .is_err()
    );
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_operator_id
            .is_none()
    );
    // Failure in audit storage must withhold the report and preserve the ticket.
    let conn = db::default_connection()?;
    conn.query("CREATE FUNCTION fail_operator_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rollback'; END $$").statement().await?;
    conn.query("CREATE TRIGGER fail_operator_audit BEFORE INSERT ON authority_operator_audit FOR EACH ROW EXECUTE FUNCTION fail_operator_audit()").statement().await?;
    assert!(
        inspect
            .run_approved(
                requester,
                subject,
                approval,
                &ids,
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_operator_id
            .is_none()
    );
    conn.query("DROP TRIGGER fail_operator_audit ON authority_operator_audit")
        .statement()
        .await?;
    let (one, two) = tokio::join!(
        inspect.run_approved(
            requester,
            subject,
            approval,
            &ids,
            OperatorRequest::Inspect,
            operator_verify::<File>
        ),
        inspect.run_approved(
            requester,
            subject,
            approval,
            &ids,
            OperatorRequest::Inspect,
            operator_verify::<File>
        )
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let rec = a.approval_record(b, ticket).await?.unwrap();
    let audit_id = rec.consumed_operator_id.unwrap();
    assert!(rec.consumed_revision.is_none());
    let events = a.operator_audit_after(b, 0, 500).await?;
    assert_eq!(events.iter().filter(|e| e.outcome == "allowed").count(), 1);
    assert_eq!(
        events.iter().find(|e| e.outcome == "allowed").unwrap().id,
        audit_id
    );
    assert!(a.cancel_approval(requester, ticket).await.is_err());
    let candidate = [Rule::allow(Ability::View, TypedExpr::always())];
    let wrong = [Rule::deny(Ability::View, TypedExpr::always())];
    let ticket = sim
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Simulate(&candidate),
            60,
            operator_verify::<File>,
        )
        .await?;
    let approval = ApprovalUse {
        ticket,
        approver: *approver,
    };
    assert!(
        sim.run_approved(
            requester,
            subject,
            approval,
            &ids,
            OperatorRequest::Simulate(&wrong),
            operator_verify::<File>
        )
        .await
        .is_err()
    );
    assert!(
        impact
            .run_approved(
                requester,
                subject,
                approval,
                &ids,
                OperatorRequest::Impact(&candidate),
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    assert!(matches!(
        sim.run_approved(
            requester,
            subject,
            approval,
            &ids,
            OperatorRequest::Simulate(&candidate),
            operator_verify::<File>
        )
        .await?,
        OperatorReport::Simulation(_)
    ));
    let ticket = impact
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Impact(&candidate),
            60,
            operator_verify::<File>,
        )
        .await?;
    assert!(matches!(
        impact
            .run_approved(
                requester,
                subject,
                ApprovalUse {
                    ticket,
                    approver: *approver
                },
                &ids,
                OperatorRequest::Impact(&candidate),
                operator_verify::<File>
            )
            .await?,
        OperatorReport::Impact(_)
    ));
    assert_eq!(a.revisions().status(b).await?.revision, revision);
    let ticket = inspect
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Inspect,
            60,
            operator_verify::<File>,
        )
        .await?;
    a.cancel_approval(approver, ticket).await?;
    assert!(
        inspect
            .run_approved(
                requester,
                subject,
                ApprovalUse {
                    ticket,
                    approver: *approver
                },
                &ids,
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    let ticket = inspect
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Inspect,
            1,
            operator_verify::<File>,
        )
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(
        inspect
            .run_approved(
                requester,
                subject,
                ApprovalUse {
                    ticket,
                    approver: *approver
                },
                &ids,
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    let ticket = inspect
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Inspect,
            60,
            operator_verify::<File>,
        )
        .await?;
    a.revisions().mutate(b, async |_| Ok(())).await?;
    assert!(
        inspect
            .run_approved(
                requester,
                subject,
                ApprovalUse {
                    ticket,
                    approver: *approver
                },
                &ids,
                OperatorRequest::Inspect,
                operator_verify::<File>
            )
            .await
            .is_err()
    );
    // Two separately booted native application processes, no shared
    // connection pool or in-memory plan cache. Both target the exact ticket.
    let ticket = inspect
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::Inspect,
            60,
            operator_verify::<File>,
        )
        .await?;
    let revision = a.revisions().status(b).await?.revision;
    let before = a
        .operator_audit_after(b, 0, 500)
        .await?
        .iter()
        .filter(|e| e.outcome == "allowed")
        .count();
    let v = subject.verification().unwrap();
    let spawn = || {
        let ticket = ticket.id().to_string();
        let generation = v.generation().to_string();
        let expires = v.valid_until_unix().to_string();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "workflows::isolated_read_ticket_worker",
                    "--nocapture",
                ])
                .env("AUTHORITY_TEST_READ_TICKET", ticket)
                .env("AUTHORITY_TEST_READ_SUBJECT_GENERATION", generation)
                .env("AUTHORITY_TEST_READ_SUBJECT_EXPIRY", expires)
                .output()
        })
    };
    let (one, two) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(spawn(), spawn())
    })
    .await
    .expect("read ticket processes timed out");
    let results = [one.unwrap().unwrap(), two.unwrap().unwrap()];
    for output in &results {
        assert!(output.status.success(), "isolated worker failed");
    }
    assert_eq!(
        results
            .iter()
            .filter(|o| String::from_utf8_lossy(&o.stdout).contains("READ_TICKET_ALLOWED"))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|o| String::from_utf8_lossy(&o.stdout).contains("READ_TICKET_DENIED"))
            .count(),
        1
    );
    assert_eq!(
        a.operator_audit_after(b, 0, 500)
            .await?
            .iter()
            .filter(|e| e.outcome == "allowed")
            .count(),
        before + 1
    );
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_operator_id
            .is_some()
    );
    assert_eq!(a.revisions().status(b).await?.revision, revision);
    Ok(())
}

async fn role_definitions(
    a: &Authority,
    requester: &AuthorizationContext,
    approver: &AuthorizationContext,
    subject: &AuthorizationContext,
    initiate: &PermissionCatalog<File>,
    approve: &PermissionCatalog<File>,
) -> laravel::Result<()> {
    let b = requester.boundary();
    let config = |action| {
        RoleDefinitionAdministration::new(
            a.policy_with_permissions::<File>(1, Ability::Update, vec![], initiate.clone(), 2)?,
            ApprovalPolicy::new(
                "role_definitions",
                a.policy_with_permissions::<File>(1, Ability::Update, vec![], approve.clone(), 2)?,
            )?,
            action,
        )
    };
    let anchor = ResourceId::new(1);
    let create = config(RoleDefinitionAction::Create)?;
    let cmd = RoleDefinitionChange::Create {
        key: "workflow_parent",
        principal_types: None,
    };
    let ticket = create
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    let approval = ApprovalUse {
        ticket,
        approver: *approver,
    };
    assert!(
        create
            .change_approved(
                requester,
                anchor,
                RoleDefinitionChange::Create {
                    key: "changed",
                    principal_types: None
                },
                approval,
                role_verify
            )
            .await
            .is_err()
    );
    let RoleDefinitionResult::Created(parent) = create
        .change_approved(requester, anchor, cmd, approval, role_verify)
        .await?
    else {
        panic!("missing created role")
    };
    assert!(
        create
            .change_approved(requester, anchor, cmd, approval, role_verify)
            .await
            .is_err()
    );
    let cmd = RoleDefinitionChange::Create {
        key: "workflow_child",
        principal_types: Some(&["user"]),
    };
    let ticket = create
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    let RoleDefinitionResult::Created(child) = create
        .change_approved(
            requester,
            anchor,
            cmd,
            ApprovalUse {
                ticket,
                approver: *approver,
            },
            role_verify,
        )
        .await?
    else {
        panic!("missing restricted role")
    };
    let inherit = config(RoleDefinitionAction::Inherit)?;
    // Restricted -> unrestricted is valid, inverse is invalid.
    let cmd = RoleDefinitionChange::Inherit {
        role: parent,
        inherited: child,
    };
    let ticket = inherit
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    let revision = a.revisions().status(b).await?.revision;
    assert!(
        inherit
            .change_approved(
                requester,
                anchor,
                cmd,
                ApprovalUse {
                    ticket,
                    approver: *approver
                },
                role_verify
            )
            .await
            .is_err()
    );
    assert_eq!(a.revisions().status(b).await?.revision, revision);
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_revision
            .is_none()
    );
    let cmd = RoleDefinitionChange::Inherit {
        role: child,
        inherited: parent,
    };
    let ticket = inherit
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    inherit
        .change_approved(
            requester,
            anchor,
            cmd,
            ApprovalUse {
                ticket,
                approver: *approver,
            },
            role_verify,
        )
        .await?;
    let exclude = config(RoleDefinitionAction::Exclude)?;
    let cmd = RoleDefinitionChange::Exclude {
        first: parent,
        second: child,
    };
    let ticket = exclude
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    assert!(
        exclude
            .change_approved(
                requester,
                anchor,
                cmd,
                ApprovalUse {
                    ticket,
                    approver: *approver
                },
                role_verify
            )
            .await
            .is_err()
    );
    let revoke = config(RoleDefinitionAction::RevokeInheritance)?;
    let cmd = RoleDefinitionChange::RevokeInheritance {
        role: child,
        inherited: parent,
    };
    let ticket = revoke
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    revoke
        .change_approved(
            requester,
            anchor,
            cmd,
            ApprovalUse {
                ticket,
                approver: *approver,
            },
            role_verify,
        )
        .await?;
    let cmd = RoleDefinitionChange::Exclude {
        first: parent,
        second: child,
    };
    let ticket = exclude
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    exclude
        .change_approved(
            requester,
            anchor,
            cmd,
            ApprovalUse {
                ticket,
                approver: *approver,
            },
            role_verify,
        )
        .await?;
    let remove = config(RoleDefinitionAction::RemoveExclusion)?;
    let cmd = RoleDefinitionChange::RemoveExclusion {
        first: parent,
        second: child,
    };
    let ticket = remove
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    remove
        .change_approved(
            requester,
            anchor,
            cmd,
            ApprovalUse {
                ticket,
                approver: *approver,
            },
            role_verify,
        )
        .await?;
    let rbac = a.rbac(initiate.clone());
    rbac.assign_role(b, approver.actor(), child).await?;
    let delete = config(RoleDefinitionAction::Delete)?;
    let cmd = RoleDefinitionChange::Delete(child);
    assert!(
        delete
            .approve_change(requester, approver, anchor, cmd, 60, role_verify)
            .await
            .is_err()
    );
    rbac.revoke_role(b, approver.actor(), child).await?;
    rbac.assign_role(b, subject.actor(), child).await?;
    let ticket = delete
        .approve_change(requester, approver, anchor, cmd, 60, role_verify)
        .await?;
    delete
        .change_approved(
            requester,
            anchor,
            cmd,
            ApprovalUse {
                ticket,
                approver: *approver,
            },
            role_verify,
        )
        .await?;
    assert!(rbac.find_role(b, "workflow_child").await?.is_none());
    assert!(rbac.find_role(b, "workflow_parent").await?.is_some());
    Ok(())
}

#[cfg(feature = "dynamic-policy")]
async fn dynamic_tickets(
    a: &Authority,
    requester: &AuthorizationContext,
    approver: &AuthorizationContext,
    subject: &AuthorizationContext,
    initiate: &PermissionCatalog<File>,
    approve: &PermissionCatalog<File>,
) -> laravel::Result<()> {
    let _ = (initiate, approve);
    let b = requester.boundary();
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_custom_objects (id BIGINT PRIMARY KEY,tenant_id BIGINT,object_kind TEXT,number_slot BIGINT,text_slot TEXT,locked BOOLEAN)").statement().await?;
    conn.query("INSERT INTO authority_test_custom_objects VALUES (1,781,'invoices',100,'a',false),(2,781,'invoices',200,'b',false),(3,781,'contacts',100,'c',false)").statement().await?;
    let registry = a.dynamic_schemas();
    let source = "object invoices discriminator object_kind; field total integer number_slot; ability read view; allow read when total == 100;";
    registry
        .publish(b, 1, 2, &[registry.prepare::<CustomObject>(source)?])
        .await?;
    let target = registry
        .load::<CustomObject>(b, "invoices", "read", 2)
        .await?;
    let op = a.policy::<CustomObject>(
        2,
        Ability::Update,
        vec![Rule::allow(Ability::Update, TypedExpr::always())],
        2,
    )?;
    let ap = a.policy::<CustomObject>(
        2,
        Ability::Update,
        vec![Rule::allow(Ability::Update, TypedExpr::always())],
        2,
    )?;
    let workflow = GuardedOperator::dynamic(
        "dynamic_read_ticket",
        &target,
        &op,
        OperatorAction::Impact,
        Some(&ap),
    )?
    .require_durable_approval()?;
    let ids = [ResourceId::new(1), ResourceId::new(2)];
    let candidate = source.replace("total == 100", "true");
    let ticket = workflow
        .approve(
            requester,
            subject,
            approver,
            &ids,
            OperatorRequest::ImpactManifest(&candidate),
            60,
            operator_verify::<CustomObject>,
        )
        .await?;
    let approval = ApprovalUse {
        ticket,
        approver: *approver,
    };
    assert!(
        workflow
            .run_approved(
                requester,
                subject,
                approval,
                &ids,
                OperatorRequest::ImpactManifest(source),
                operator_verify::<CustomObject>
            )
            .await
            .is_err()
    );
    assert!(
        workflow
            .run_approved(
                requester,
                subject,
                approval,
                &[ResourceId::new(3)],
                OperatorRequest::ImpactManifest(&candidate),
                operator_verify::<CustomObject>
            )
            .await
            .is_err()
    );
    let OperatorReport::Impact(report) = workflow
        .run_approved(
            requester,
            subject,
            approval,
            &ids,
            OperatorRequest::ImpactManifest(&candidate),
            operator_verify::<CustomObject>,
        )
        .await?
    else {
        panic!("wrong report")
    };
    assert_eq!(report.newly_allowed, 1);
    Ok(())
}

// Only invoked by the disposable integration parent. The supplied proof
// fields are test-only host assertions, not a production authentication seam.
#[tokio::test]
#[ignore = "spawned only by disposable guarded workflows parent"]
async fn isolated_read_ticket_worker() -> laravel::Result<()> {
    let ticket = std::env::var("AUTHORITY_TEST_READ_TICKET")
        .expect("parent ticket")
        .parse::<Uuid>()
        .unwrap();
    let generation = std::env::var("AUTHORITY_TEST_READ_SUBJECT_GENERATION")
        .expect("parent generation")
        .parse()
        .unwrap();
    let expiry = std::env::var("AUTHORITY_TEST_READ_SUBJECT_EXPIRY")
        .expect("parent expiry")
        .parse()
        .unwrap();
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
    let a = bigint_authority();
    let provider = AuthorityServiceProvider::new(a.clone());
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
    app.boot().await?;
    app.scope(async || {
        let b = boundary(781_i64);
        let requester = a
            .identities()
            .verify_context(
                principal(b, 7_i64),
                AuthenticationMethod::Mfa,
                900,
                async |_, _| Ok(true),
            )
            .await?;
        let approver = a
            .identities()
            .verify_context(
                principal(b, 8_i64),
                AuthenticationMethod::Mfa,
                900,
                async |_, _| Ok(true),
            )
            .await?;
        let subject = a
            .registry()
            .from_verified_session(
                principal(b, 9_i64),
                ContextVerification::new(generation, expiry, AuthenticationMethod::Mfa).unwrap(),
            )
            .unwrap();
        let initiate = PermissionCatalog::<File>::new(vec![Permission::new(
            Ability::Update,
            "workflow.initiate",
        )])
        .unwrap();
        let approve = PermissionCatalog::<File>::new(vec![Permission::new(
            Ability::Update,
            "workflow.approve",
        )])
        .unwrap();
        let target = a.policy::<File>(1, Ability::View, rules(), 2)?;
        let op = a.policy_with_permissions::<File>(1, Ability::Update, vec![], initiate, 2)?;
        let ap = a.policy_with_permissions::<File>(1, Ability::Update, vec![], approve, 2)?;
        let workflow = GuardedOperator::new(
            "durable_inspect",
            &target,
            &op,
            OperatorAction::Inspect,
            Some(&ap),
        )?
        .require_durable_approval()?;
        let ticket = authority_laravel::ApprovalTicket::from_id(ticket);
        let result = workflow
            .run_approved(
                &requester,
                &subject,
                ApprovalUse { ticket, approver },
                &[ResourceId::new(1), ResourceId::new(2)],
                OperatorRequest::Inspect,
                operator_verify::<File>,
            )
            .await;
        assert!(
            a.approval_record(b, ticket)
                .await?
                .unwrap()
                .consumed_operator_id
                .is_some()
        );
        if result.is_ok() {
            println!("READ_TICKET_ALLOWED");
        } else {
            println!("READ_TICKET_DENIED");
        }
        Ok::<(), laravel::Error>(())
    })
    .await
}
