use super::*;
use authority_laravel::{
    ApprovalPolicy, ApprovalUse, FactAdminAction, FactAdministration, FactChange,
    PublicationAdministration, RoleAdminDecision, RoleAdminMode, RoleChange, StaticRelease,
};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn durable_administrative_approvals() -> laravel::Result<()> {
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
        let conn=db::default_connection()?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_id BIGINT,locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,778,7,false),(2,778,7,false),(3,779,7,false),(4,780,7,false)").statement().await?;
        let a=Authority::current().await?;
        Box::pin(static_facts(&a,boundary(778_i64))).await?;
        Box::pin(role_approval(&a,boundary(778_i64))).await?;
        Box::pin(static_publication(&a,boundary(779_i64))).await?;
        #[cfg(feature="dynamic-policy")]
        Box::pin(dynamic_workflows(&a,boundary(780_i64))).await?;
        Ok::<(),laravel::Error>(())
    }).await
}

fn administrative_policy(a: &Authority, version: i64) -> laravel::Result<VersionedPolicy<File>> {
    a.policy::<File>(
        version,
        Ability::Update,
        vec![
            Rule::allow(Ability::Update, TypedExpr::always()),
            Rule::require(
                Ability::Update,
                TypedField::<File, i64>::new("owner_id").eq(7),
            ),
        ],
        2,
    )
}

async fn static_facts(a: &Authority, b: AuthorizationBoundary) -> laravel::Result<()> {
    initialize(b, 1).await?;
    let requester = verified_context(b, principal(b, 7_i64)).await?;
    let approver = verified_context(b, principal(b, 8_i64)).await?;
    let wrong = verified_context(b, principal(b, 9_i64)).await?;
    let recipient = principal(b, 10_i64);
    let catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "approval.files.view").with_grants(),
    ])
    .unwrap();
    let store = a.rbac(catalog.clone());
    store.provision(b).await?;
    // Separate RBAC catalogs with actual actor-specific grants.
    let initiate = PermissionCatalog::<File>::new(vec![Permission::new(
        Ability::Update,
        "approval.fact.initiate",
    )])
    .unwrap();
    let approve = PermissionCatalog::<File>::new(vec![Permission::new(
        Ability::Update,
        "approval.fact.approve",
    )])
    .unwrap();
    let is = a.rbac(initiate.clone());
    let aps = a.rbac(approve.clone());
    is.provision(b).await?;
    aps.provision(b).await?;
    is.grant_direct_permission(b, requester.actor(), Ability::Update)
        .await?;
    aps.grant_direct_permission(b, approver.actor(), Ability::Update)
        .await?;
    let ip = a.policy_with_permissions::<File>(1, Ability::Update, vec![], initiate, 2)?;
    let ap = a.policy_with_permissions::<File>(1, Ability::Update, vec![], approve, 2)?;
    let admin = FactAdministration::new(ip, catalog.clone(), FactAdminAction::DirectAllow)?
        .require_approval(ApprovalPolicy::new("files_direct_allow", ap)?)?;
    let cmd = FactChange::DirectPermission {
        principal: recipient,
        ability: Ability::View,
        effect: Some(PermissionEffect::Allow),
    };
    let anchor = ResourceId::new(1);
    let rev = a.revisions().status(b).await?.revision;
    assert!(
        admin
            .approve_change(
                &requester,
                &requester,
                anchor,
                cmd,
                60,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .approve_change(
                &requester,
                &wrong,
                anchor,
                cmd,
                60,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .approve_change(
                &wrong,
                &approver,
                anchor,
                cmd,
                60,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .approve_change(
                &requester,
                &approver,
                anchor,
                cmd,
                60,
                async |_, _, _, _, _| Ok(false)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .approve_change(
                &requester,
                &approver,
                anchor,
                cmd,
                901,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change(&requester, anchor, cmd, async |_, _, _, _| Ok(true))
            .await
            .is_err()
    );
    let ticket=admin.approve_change(&requester,&approver,anchor,cmd,60,async |_,r,p,id,change| {
        assert_eq!(*r,requester);assert_eq!(*p,approver);assert_eq!(id.value(),1);
        assert!(matches!(change,FactChange::DirectPermission{principal,..} if *principal==recipient));
        Ok(true)
    }).await?;
    let approval = ApprovalUse { ticket, approver };
    assert_eq!(a.revisions().status(b).await?.revision, rev);
    let record = a.approval_record(b, ticket).await?.unwrap();
    assert_eq!(record.reviewed_revision, rev);
    assert!(record.consumed_revision.is_none());
    assert!(
        a.approval_record(boundary(779_i64), ticket)
            .await?
            .is_none()
    );
    let wrong_command = FactChange::DirectPermission {
        principal: principal(b, 11_i64),
        ability: Ability::View,
        effect: Some(PermissionEffect::Allow),
    };
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                wrong_command,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change_approved(
                &requester,
                ResourceId::new(2),
                cmd,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                cmd,
                ApprovalUse {
                    ticket,
                    approver: wrong
                },
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| Ok(
                false
            ))
            .await
            .is_err()
    );
    // A real database failure AFTER consumption must roll back both ticket
    // and revision. The same ticket then succeeds when the fault is removed.
    let conn = db::default_connection()?;
    conn.query("CREATE FUNCTION fail_approval_fact() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rollback'; END $$").statement().await?;
    conn.query("CREATE TRIGGER fail_approval_fact BEFORE INSERT ON authority_principal_permissions FOR EACH ROW EXECUTE FUNCTION fail_approval_fact()").statement().await?;
    assert!(
        admin
            .change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| Ok(
                true
            ))
            .await
            .is_err()
    );
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_revision
            .is_none()
    );
    assert_eq!(a.revisions().status(b).await?.revision, rev);
    conn.query("DROP TRIGGER fail_approval_fact ON authority_principal_permissions")
        .statement()
        .await?;
    let (one, two) = tokio::join!(
        admin.change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| Ok(
            true
        )),
        admin.change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| Ok(
            true
        ))
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let record = a.approval_record(b, ticket).await?.unwrap();
    assert_eq!(record.consumed_revision, Some(rev + 1));
    let event = a.audit().events_after(b, rev, 1).await?.remove(0);
    assert_eq!(
        event.approver_key.as_deref(),
        Some(approver.actor().id().key().as_str())
    );
    assert!(
        admin
            .change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| Ok(
                true
            ))
            .await
            .is_err()
    );
    assert!(a.cancel_approval(&requester, ticket).await.is_err());
    let ticket = admin
        .approve_change(
            &requester,
            &approver,
            anchor,
            cmd,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    assert!(a.cancel_approval(&wrong, ticket).await.is_err());
    a.cancel_approval(&approver, ticket).await?;
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .cancelled_at
            .is_some()
    );
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                cmd,
                ApprovalUse { ticket, approver },
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let ticket = admin
        .approve_change(
            &requester,
            &approver,
            anchor,
            cmd,
            1,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                cmd,
                ApprovalUse { ticket, approver },
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let ticket = admin
        .approve_change(
            &requester,
            &approver,
            anchor,
            cmd,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    a.revisions().mutate(b, async |_| Ok(())).await?;
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                cmd,
                ApprovalUse { ticket, approver },
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let ticket = admin
        .approve_change(
            &requester,
            &approver,
            anchor,
            cmd,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    aps.deny_direct_permission(b, approver.actor(), Ability::Update)
        .await?;
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                cmd,
                ApprovalUse { ticket, approver },
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        conn.query("DELETE FROM authority_approvals")
            .statement()
            .await
            .is_err()
    );
    assert!(
        conn.query("TRUNCATE authority_approvals")
            .statement()
            .await
            .is_err()
    );
    assert!(
        conn.query("UPDATE authority_approvals SET workflow_key='forged'")
            .statement()
            .await
            .is_err()
    );
    Ok(())
}

async fn role_approval(a: &Authority, b: AuthorizationBoundary) -> laravel::Result<()> {
    let requester = verified_context(b, principal(b, 7_i64)).await?;
    let approver = verified_context(b, principal(b, 8_i64)).await?;
    let recipient = principal(b, 10_i64);
    let catalog =
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "approval.role.view")])
            .unwrap();
    let rbac = a.rbac(catalog);
    rbac.provision(b).await?;
    let role = rbac.create_role(b, "approval_test_reader").await?;
    rbac.assign_role(b, requester.actor(), role).await?;
    rbac.assign_role(b, approver.actor(), role).await?;
    rbac.grant_role_administration(
        b,
        requester.actor(),
        role,
        RoleAdminMode::ManageWithApproval,
    )
    .await?;
    rbac.grant_role_administration(b, approver.actor(), role, RoleAdminMode::Approve)
        .await?;
    let admin = a.role_administration(1)?.require_durable_approval();
    let command = RoleChange::Assign {
        principal: recipient,
        role,
    };
    assert!(
        admin
            .change(&requester, command, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedBy(approver)
            ))
            .await
            .is_err()
    );
    assert!(
        admin
            .approve_change(&requester, &requester, command, 60, async |_, _, _, _| Ok(
                true
            ))
            .await
            .is_err()
    );
    let ticket = admin
        .approve_change(&requester, &approver, command, 60, async |_, _, _, _| {
            Ok(true)
        })
        .await?;
    let use_ticket = ApprovalUse { ticket, approver };
    assert!(
        admin
            .change(
                &requester,
                RoleChange::Revoke {
                    principal: recipient,
                    role
                },
                async |_, _, _| Ok(RoleAdminDecision::ApprovedWithTicket(use_ticket))
            )
            .await
            .is_err()
    );
    admin
        .change(&requester, command, async |_, _, _| {
            Ok(RoleAdminDecision::ApprovedWithTicket(use_ticket))
        })
        .await?;
    assert!(
        admin
            .change(&requester, command, async |_, _, _| Ok(
                RoleAdminDecision::ApprovedWithTicket(use_ticket)
            ))
            .await
            .is_err()
    );
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_revision
            .is_some()
    );
    Ok(())
}

async fn static_publication(a: &Authority, b: AuthorizationBoundary) -> laravel::Result<()> {
    initialize(b, 1).await?;
    let requester = verified_context(b, principal(b, 7_i64)).await?;
    let approver = verified_context(b, principal(b, 8_i64)).await?;
    let admin = PublicationAdministration::new(
        administrative_policy(a, 1)?,
        ApprovalPolicy::new("static_release", administrative_policy(a, 1)?)?,
    )?;
    let release = StaticRelease {
        version: 2,
        artifact_sha256: [7; 32],
    };
    let anchor = ResourceId::new(3);
    let old = a.policy::<File>(
        1,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        2,
    )?;
    let scope = old.query(&requester).await?;
    assert!(scope.contains(anchor).await?);
    let ticket = admin
        .approve_static(
            &requester,
            &approver,
            anchor,
            release,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    let approval = ApprovalUse { ticket, approver };
    assert!(
        admin
            .publish_static(
                &requester,
                anchor,
                StaticRelease {
                    artifact_sha256: [8; 32],
                    ..release
                },
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        admin
            .publish_static(
                &requester,
                anchor,
                StaticRelease {
                    version: 3,
                    ..release
                },
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    admin
        .publish_static(
            &requester,
            anchor,
            release,
            approval,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    assert_eq!(a.revisions().status(b).await?.policy_version, 2);
    assert!(!scope.contains(anchor).await?);
    assert!(
        admin
            .publish_static(
                &requester,
                anchor,
                release,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    assert!(
        a.approval_record(b, ticket)
            .await?
            .unwrap()
            .consumed_revision
            .is_some()
    );
    Ok(())
}

#[cfg(feature = "dynamic-policy")]
async fn dynamic_workflows(a: &Authority, b: AuthorizationBoundary) -> laravel::Result<()> {
    use authority_laravel::{
        DynamicFactAdministration, DynamicFactChange, DynamicRelease, DynamicSnapshot,
    };
    initialize(b, 1).await?;
    let requester = verified_context(b, principal(b, 7_i64)).await?;
    let approver = verified_context(b, principal(b, 8_i64)).await?;
    let conn = db::default_connection()?;
    conn.query("CREATE TABLE authority_test_custom_objects (id BIGINT PRIMARY KEY,tenant_id BIGINT,object_kind TEXT,number_slot BIGINT,text_slot TEXT,locked BOOLEAN)").statement().await?;
    conn.query("INSERT INTO authority_test_custom_objects VALUES (1,780,'invoices',100,'a',false),(2,780,'contacts',100,'b',false)").statement().await?;
    let registry = a.dynamic_schemas();
    let source = "object invoices discriminator object_kind; field total integer number_slot; ability read view; permission read grants; allow read when total == 100;";
    let first = [registry.prepare::<CustomObject>(source)?];
    let wrong = [registry.prepare::<CustomObject>(&source.replace("100", "200"))?];
    let admin = PublicationAdministration::new(
        administrative_policy(a, 1)?,
        ApprovalPolicy::new("dynamic_release", administrative_policy(a, 1)?)?,
    )?;
    let release = DynamicRelease {
        artifact_sha256: [1; 32],
        snapshot: DynamicSnapshot::Replace {
            version: 2,
            manifests: &first,
            reset_permissions: false,
        },
    };
    let anchor = ResourceId::new(4);
    let ticket = registry
        .approve_release(
            &admin,
            &requester,
            &approver,
            anchor,
            &release,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    let approval = ApprovalUse { ticket, approver };
    let substituted = DynamicRelease {
        artifact_sha256: [1; 32],
        snapshot: DynamicSnapshot::Replace {
            version: 2,
            manifests: &wrong,
            reset_permissions: false,
        },
    };
    assert!(
        registry
            .publish_approved(
                &admin,
                &requester,
                anchor,
                &substituted,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let reset = DynamicRelease {
        artifact_sha256: [1; 32],
        snapshot: DynamicSnapshot::Replace {
            version: 2,
            manifests: &first,
            reset_permissions: true,
        },
    };
    assert!(
        registry
            .publish_approved(
                &admin,
                &requester,
                anchor,
                &reset,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    registry
        .publish_approved(
            &admin,
            &requester,
            anchor,
            &release,
            approval,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    assert_eq!(a.revisions().status(b).await?.policy_version, 2);
    let target = registry
        .load::<CustomObject>(b, "invoices", "read", 2)
        .await?;
    let admin = DynamicFactAdministration::new(
        administrative_policy(a, 2)?,
        target,
        FactAdminAction::GrantAllow,
    )?
    .require_approval(ApprovalPolicy::new(
        "invoice_grant",
        administrative_policy(a, 2)?,
    )?)?;
    let recipient = RelationshipSubject::principal(principal(b, 10_i64));
    let cmd = DynamicFactChange::IssueGrant {
        target: ResourceId::new(1),
        subject: recipient,
        terms: GrantTerms::allow(),
    };
    assert!(
        admin
            .change(&requester, anchor, cmd, async |_, _, _, _| Ok(true))
            .await
            .is_err()
    );
    let ticket = admin
        .approve_change(
            &requester,
            &approver,
            anchor,
            cmd,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    let approval = ApprovalUse { ticket, approver };
    let wrong = DynamicFactChange::IssueGrant {
        target: ResourceId::new(2),
        subject: recipient,
        terms: GrantTerms::allow(),
    };
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                wrong,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let wrong = DynamicFactChange::IssueGrant {
        target: ResourceId::new(1),
        subject: recipient,
        terms: GrantTerms {
            expires_at: Some(
                conn.query("SELECT statement_timestamp()+interval '1 hour'")
                    .scalar::<laravel::time::Timestamp>()
                    .await?
                    .unwrap(),
            ),
            ..GrantTerms::allow()
        },
    };
    assert!(
        admin
            .change_approved(
                &requester,
                anchor,
                wrong,
                approval,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    admin
        .change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| {
            Ok(true)
        })
        .await?;
    assert!(
        admin
            .change_approved(&requester, anchor, cmd, approval, async |_, _, _, _, _| Ok(
                true
            ))
            .await
            .is_err()
    );
    let pub_admin = PublicationAdministration::new(
        administrative_policy(a, 2)?,
        ApprovalPolicy::new("dynamic_release", administrative_policy(a, 2)?)?,
    )?;
    assert!(
        pub_admin
            .approve_static(
                &requester,
                &approver,
                anchor,
                StaticRelease {
                    version: 3,
                    artifact_sha256: [2; 32]
                },
                60,
                async |_, _, _, _, _| Ok(true)
            )
            .await
            .is_err()
    );
    let preview = registry
        .preview_retention(b, 2, 3, vec![registry.prepare::<CustomObject>(source)?])
        .await?;
    let release = DynamicRelease {
        artifact_sha256: [2; 32],
        snapshot: DynamicSnapshot::Retain(&preview),
    };
    let ticket = registry
        .approve_release(
            &pub_admin,
            &requester,
            &approver,
            anchor,
            &release,
            60,
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    registry
        .publish_approved(
            &pub_admin,
            &requester,
            anchor,
            &release,
            ApprovalUse { ticket, approver },
            async |_, _, _, _, _| Ok(true),
        )
        .await?;
    assert_eq!(a.revisions().status(b).await?.policy_version, 3);
    Ok(())
}
