use super::*;
use authority_laravel::{
    ApprovalPolicy, ApprovalUse, CapabilityAction, CapabilityAdministration, CapabilityChange,
    RoleAdminDecision, RoleAdminMode, RoleChange,
};

async fn capability_verify(
    _: &mut db::AnyTransaction<'_>,
    _: &AuthorizationContext,
    _: &AuthorizationContext,
    _: ResourceId<File>,
    _: CapabilityChange,
) -> laravel::Result<bool> {
    Ok(true)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn protected_capability_provisioning() -> laravel::Result<()> {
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
        let b=boundary(783_i64);
        initialize(b,1).await?;
        let requester=verified_context(b,principal(b,7_i64)).await?;
        let approver=verified_context(b,principal(b,8_i64)).await?;
        let recipient=verified_context(b,principal(b,9_i64)).await?;
        let alternate=verified_context(b,principal(b,10_i64)).await?;
        let target=verified_context(b,principal(b,11_i64)).await?;
        let a=Authority::current().await?;
        let conn=db::default_connection()?;
        conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_id BIGINT,locked BOOLEAN)").statement().await?;
        conn.query("INSERT INTO authority_test_files VALUES (1,783,7,false),(2,783,7,false),(3,784,7,false)").statement().await?;
        let initiate=PermissionCatalog::<File>::new(vec![Permission::new(Ability::Update,"capability.initiate")]).unwrap();
        let approve=PermissionCatalog::<File>::new(vec![Permission::new(Ability::Update,"capability.approve")]).unwrap();
        let catalog=PermissionCatalog::<File>::new(vec![Permission::new(Ability::View,"capability.view")]).unwrap();
        let is=a.rbac(initiate.clone());let aps=a.rbac(approve.clone());let rbac=a.rbac(catalog.clone());
        is.provision(b).await?;aps.provision(b).await?;rbac.provision(b).await?;
        is.grant_direct_permission(b,requester.actor(),Ability::Update).await?;
        aps.grant_direct_permission(b,approver.actor(),Ability::Update).await?;
        let role=rbac.create_role(b,"production_reader").await?;
        rbac.grant_role_permission(b,role,Ability::View).await?;
        rbac.assign_role(b,recipient.actor(),role).await?;
        let config=|action|CapabilityAdministration::new(
            a.policy_with_permissions::<File>(1,Ability::Update,vec![],initiate.clone(),2)?,
            ApprovalPolicy::new("capability_provision",a.policy_with_permissions::<File>(1,Ability::Update,vec![],approve.clone(),2)?)?,action);
        let manage=config(CapabilityAction::Grant(RoleAdminMode::Manage))?;
        let review=config(CapabilityAction::Grant(RoleAdminMode::Approve))?;
        let revoke=config(CapabilityAction::Revoke)?;
        let anchor=ResourceId::new(1);
        let cmd=CapabilityChange{recipient:recipient.actor(),role,action:CapabilityAction::Grant(RoleAdminMode::Manage)};
        let assignment=RoleChange::Assign{principal:target.actor(),role};
        let role_admin=a.role_administration(1)?;
        assert!(role_admin.change(&recipient,assignment,async |_,_,_|Ok(RoleAdminDecision::Verified)).await.is_err());
        assert!(manage.approve_change(&requester,&requester,anchor,cmd,60,capability_verify).await.is_err());
        assert!(manage.approve_change(&requester,&alternate,anchor,cmd,60,capability_verify).await.is_err());
        assert!(manage.approve_change(&requester,&approver,anchor,CapabilityChange{recipient:requester.actor(),..cmd},60,capability_verify).await.is_err());
        assert!(manage.approve_change(&requester,&approver,anchor,CapabilityChange{recipient:approver.actor(),..cmd},60,capability_verify).await.is_err());
        assert!(manage.approve_change(&requester,&approver,anchor,CapabilityChange{recipient:alternate.actor(),..cmd},60,capability_verify).await.is_err());
        assert!(manage.approve_change(&requester,&approver,ResourceId::new(3),cmd,60,capability_verify).await.is_err());
        rbac.assign_role(b,requester.actor(),role).await?;
        assert!(manage.approve_change(&requester,&approver,anchor,cmd,60,capability_verify).await.is_err());
        rbac.revoke_role(b,requester.actor(),role).await?;
        rbac.deny_direct_permission(b,recipient.actor(),Ability::View).await?;
        assert!(manage.approve_change(&requester,&approver,anchor,cmd,60,capability_verify).await.is_err());
        rbac.revoke_direct_permission(b,recipient.actor(),Ability::View).await?;
        let ticket=manage.approve_change(&requester,&approver,anchor,cmd,60,capability_verify).await?;
        let approval=ApprovalUse{ticket,approver};
        assert!(manage.change_approved(&requester,ResourceId::new(2),cmd,approval,capability_verify).await.is_err());
        let review_cmd=CapabilityChange{action:CapabilityAction::Grant(RoleAdminMode::Approve),..cmd};
        assert!(review.change_approved(&requester,anchor,review_cmd,approval,capability_verify).await.is_err());
        assert!(manage.change_approved(&requester,anchor,cmd,approval,async |_,_,_,_,_|Ok(false)).await.is_err());
        let revision=a.revisions().status(b).await?.revision;
        conn.query("CREATE FUNCTION fail_capability() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rollback'; END $$").statement().await?;
        conn.query("CREATE TRIGGER fail_capability BEFORE INSERT ON authority_role_administrators FOR EACH ROW EXECUTE FUNCTION fail_capability()").statement().await?;
        assert!(manage.change_approved(&requester,anchor,cmd,approval,capability_verify).await.is_err());
        assert_eq!(a.revisions().status(b).await?.revision,revision);
        assert!(a.approval_record(b,ticket).await?.unwrap().consumed_revision.is_none());
        conn.query("DROP TRIGGER fail_capability ON authority_role_administrators").statement().await?;
        let (one,two)=tokio::join!(manage.change_approved(&requester,anchor,cmd,approval,capability_verify),manage.change_approved(&requester,anchor,cmd,approval,capability_verify));
        assert_ne!(one.is_ok(),two.is_ok());
        let event=a.audit().events_after(b,revision,1).await?.remove(0);
        assert_eq!(event.action,"role_administration_granted");
        assert_eq!(event.target_key.as_deref(),Some(recipient.actor().id().key().as_str()));
        assert_eq!(event.approver_key.as_deref(),Some(approver.actor().id().key().as_str()));
        assert_eq!(a.approval_record(b,ticket).await?.unwrap().consumed_revision,Some(revision+1));
        role_admin.change(&recipient,assignment,async |_,_,_|Ok(RoleAdminDecision::Verified)).await?;
        let ticket=review.approve_change(&requester,&approver,anchor,review_cmd,60,capability_verify).await?;
        review.change_approved(&requester,anchor,review_cmd,ApprovalUse{ticket,approver},capability_verify).await?;
        assert!(role_admin.change(&recipient,RoleChange::Revoke{principal:target.actor(),role},async |_,_,_|Ok(RoleAdminDecision::Verified)).await.is_err());
        // Revocation must work after suspension and loss of effective role.
        a.identities().suspend_actor(recipient.actor()).await?;
        rbac.revoke_role(b,recipient.actor(),role).await?;
        assert!(manage.approve_change(&requester,&approver,anchor,cmd,60,capability_verify).await.is_err());
        let revoke_cmd=CapabilityChange{action:CapabilityAction::Revoke,..cmd};
        let ticket=revoke.approve_change(&requester,&approver,anchor,revoke_cmd,60,capability_verify).await?;
        revoke.change_approved(&requester,anchor,revoke_cmd,ApprovalUse{ticket,approver},capability_verify).await?;
        a.identities().resume_actor(recipient.actor(),async |_,_|Ok(true)).await?;
        rbac.assign_role(b,recipient.actor(),role).await?;
        let renewed=verified_context(b,recipient.actor()).await?;
        assert!(role_admin.change(&renewed,assignment,async |_,_,_|Ok(RoleAdminDecision::Verified)).await.is_err());
        // Save an exact approved ticket then prove any intervening revision invalidates it.
        let ticket=manage.approve_change(&requester,&approver,anchor,cmd,60,capability_verify).await?;
        a.revisions().mutate(b,async |_|Ok(())).await?;
        assert!(manage.change_approved(&requester,anchor,cmd,ApprovalUse{ticket,approver},capability_verify).await.is_err());
        Ok::<(),laravel::Error>(())
    }).await
}

#[tokio::test]
#[ignore = "requires scripts/test-backup-restore.sh disposable cluster"]
async fn backup_restore_security_state() -> laravel::Result<()> {
    use authority_laravel::{
        ApprovalTicket, GuardedOperator, OperatorAction, OperatorReport, OperatorRequest,
        RevisionConsumer,
    };
    let phase = std::env::var("AUTHORITY_RESTORE_PHASE").expect("restore fixture phase required");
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
        let b=boundary(785_i64);
        let a=Authority::current().await?;
        let conn=db::default_connection()?;
        let catalog=PermissionCatalog::<File>::new(vec![Permission::new(Ability::View,"restore.view")]).unwrap();
        let rbac=a.rbac(catalog.clone());
        let target_identity=principal(b,7_i64);
        let operator_identity=principal(b,8_i64);
        let approver_identity=principal(b,9_i64);
        let consumer=RevisionConsumer::new(a.clone(),b,"restore_fixture",30)?;
        if phase=="prepare" {
            initialize(b,1).await?;
            conn.query("CREATE TABLE authority_test_files (id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_id BIGINT,locked BOOLEAN)").statement().await?;
            conn.query("INSERT INTO authority_test_files VALUES (1,785,7,false)").statement().await?;
            let subject=verified_context(b,target_identity).await?;
            let operator=verified_context(b,operator_identity).await?;
            let approver=verified_context(b,approver_identity).await?;
            rbac.provision(b).await?;
            rbac.grant_direct_permission(b,target_identity,Ability::View).await?;
            let policy=a.policy_with_permissions::<File>(1,Ability::View,vec![],catalog.clone(),2)?;
            let op=a.policy::<File>(1,Ability::Update,vec![Rule::allow(Ability::Update,TypedExpr::always())],2)?;
            let ap=a.policy::<File>(1,Ability::Update,vec![Rule::allow(Ability::Update,TypedExpr::always())],2)?;
            let workflow=GuardedOperator::new("restore_inspection",&policy,&op,OperatorAction::Inspect,Some(&ap))?.require_durable_approval()?;
            let ids=[ResourceId::new(1)];
            let verify=async |_: &mut db::AnyTransaction<'_>,_:&AuthorizationContext,_:&AuthorizationContext,_:Option<&AuthorizationContext>,_:&[ResourceId<File>],_:&OperatorRequest<'_,File>|Ok(true);
            assert!(policy.query(&subject).await?.contains(ids[0]).await?);
            let ticket=workflow.approve(&operator,&subject,&approver,&ids,OperatorRequest::Inspect,900,verify).await?;
            let cancelled=workflow.approve(&operator,&subject,&approver,&ids,OperatorRequest::Inspect,900,verify).await?;
            let pending=workflow.approve(&operator,&subject,&approver,&ids,OperatorRequest::Inspect,900,verify).await?;
            let v=subject.verification().unwrap();
            let generation=v.generation();let expiry=v.valid_until_unix();
            let ticket_id=ticket.id();let cancelled_id=cancelled.id();let pending_id=pending.id();
            conn.query("CREATE TABLE authority_restore_fixture (consumed UUID,cancelled UUID,pending UUID,subject_generation BIGINT,subject_expiry BIGINT)").statement().await?;
            db::query!(conn,"INSERT INTO authority_restore_fixture VALUES ({ticket_id},{cancelled_id},{pending_id},{generation},{expiry})").insert().await?;
            consumer.register().await?;
            consumer.deliver_next(async |_|Ok(())).await?;
            // This is the intentionally stale backup point, before revocation.
            println!("RESTORE_PREPARE=PASS");
        } else if phase=="consume" {
            let ticket=conn.query("SELECT consumed FROM authority_restore_fixture").scalar::<Uuid>().await?.unwrap();
            let cancelled=conn.query("SELECT cancelled FROM authority_restore_fixture").scalar::<Uuid>().await?.unwrap();
            let generation=conn.query("SELECT subject_generation FROM authority_restore_fixture").scalar::<i64>().await?.unwrap();
            let expiry=conn.query("SELECT subject_expiry FROM authority_restore_fixture").scalar::<i64>().await?.unwrap();
            let subject=a.registry().from_verified_session(target_identity,ContextVerification::new(generation,expiry,AuthenticationMethod::Mfa).unwrap()).unwrap();
            let operator=verified_context(b,operator_identity).await?;
            let approver=verified_context(b,approver_identity).await?;
            let policy=a.policy_with_permissions::<File>(1,Ability::View,vec![],catalog.clone(),2)?;
            let op=a.policy::<File>(1,Ability::Update,vec![Rule::allow(Ability::Update,TypedExpr::always())],2)?;
            let ap=a.policy::<File>(1,Ability::Update,vec![Rule::allow(Ability::Update,TypedExpr::always())],2)?;
            let workflow=GuardedOperator::new("restore_inspection",&policy,&op,OperatorAction::Inspect,Some(&ap))?.require_durable_approval()?;
            let report=workflow.run_approved(&operator,&subject,ApprovalUse{ticket:ApprovalTicket::from_id(ticket),approver},&[ResourceId::new(1)],OperatorRequest::Inspect,async |_,_,_,_,_,_|Ok(true)).await?;
            assert!(matches!(report,OperatorReport::Inspection(_)));
            let revision=a.revisions().status(b).await?.revision;
            a.cancel_approval(&operator,ApprovalTicket::from_id(cancelled)).await?;
            assert_eq!(a.revisions().status(b).await?.revision,revision);
            println!("RESTORE_CONSUME_WITHOUT_REVISION_BUMP=PASS");
        } else if phase=="revoke" {
            rbac.deny_direct_permission(b,target_identity,Ability::View).await?;
            a.identities().invalidate_contexts(target_identity).await?;
            consumer.deliver_next(async |_|Ok(())).await?;
            let revision=a.revisions().status(b).await?.revision;
            let checkpoint=consumer.status().await?.checkpoint;
            conn.query("ALTER TABLE authority_restore_fixture ADD COLUMN final_revision BIGINT, ADD COLUMN final_checkpoint BIGINT").statement().await?;
            db::query!(conn,"UPDATE authority_restore_fixture SET final_revision={revision},final_checkpoint={checkpoint}").statement().await?;
            println!("RESTORE_REVOKE=PASS");
        } else if phase=="verify" || phase=="verify_stale" {
            let ticket=ApprovalTicket::from_id(conn.query("SELECT consumed FROM authority_restore_fixture").scalar::<Uuid>().await?.unwrap());
            let cancelled=ApprovalTicket::from_id(conn.query("SELECT cancelled FROM authority_restore_fixture").scalar::<Uuid>().await?.unwrap());
            let pending=ApprovalTicket::from_id(conn.query("SELECT pending FROM authority_restore_fixture").scalar::<Uuid>().await?.unwrap());
            let generation=conn.query("SELECT subject_generation FROM authority_restore_fixture").scalar::<i64>().await?.unwrap();
            let expiry=conn.query("SELECT subject_expiry FROM authority_restore_fixture").scalar::<i64>().await?.unwrap();
            let old=a.registry().from_verified_session(target_identity,ContextVerification::new(generation,expiry,AuthenticationMethod::Mfa).unwrap()).unwrap();
            let subject=verified_context(b,target_identity).await?;
            let operator=verified_context(b,operator_identity).await?;
            let approver=verified_context(b,approver_identity).await?;
            let policy=a.policy_with_permissions::<File>(1,Ability::View,vec![],catalog,2)?;
            let ids=[ResourceId::new(1)];
            let record=a.approval_record(b,ticket).await?.unwrap();
            if phase=="verify_stale" {
                // Intentionally prove a stale restore is NOT safe to serve.
                // All writes here target only the disposable restored DB.
                assert!(record.consumed_operator_id.is_none());
                assert!(policy.query(&old).await?.contains(ids[0]).await?);
                assert!(a.approval_record(b,cancelled).await?.unwrap().cancelled_at.is_none());
                println!("STALE_RESTORE_RESURRECTS_SECURITY_STATE=DETECTED");
            } else {
                let revision=conn.query("SELECT final_revision FROM authority_restore_fixture").scalar::<i64>().await?.unwrap();
                let checkpoint=conn.query("SELECT final_checkpoint FROM authority_restore_fixture").scalar::<i64>().await?.unwrap();
                assert_eq!(a.revisions().status(b).await?.revision,revision);
                assert_eq!(consumer.status().await?.checkpoint,checkpoint);
                assert!(!policy.query(&subject).await?.contains(ids[0]).await?);
                // Old evidence can fail at bind or at the writer fence.
                if let Ok(q)=policy.query(&old).await {assert!(!q.contains(ids[0]).await?);}
                let audit=record.consumed_operator_id.expect("read consumption restored");
                assert!(a.operator_audit_after(b,0,500).await?.iter().any(|e|e.id==audit && e.outcome=="allowed"));
                assert!(a.approval_record(b,cancelled).await?.unwrap().cancelled_at.is_some());
                let op=a.policy::<File>(1,Ability::Update,vec![Rule::allow(Ability::Update,TypedExpr::always())],2)?;
                let ap=a.policy::<File>(1,Ability::Update,vec![Rule::allow(Ability::Update,TypedExpr::always())],2)?;
                let workflow=GuardedOperator::new("restore_inspection",&policy,&op,OperatorAction::Inspect,Some(&ap))?.require_durable_approval()?;
                for t in [ticket,cancelled,pending] {
                    assert!(workflow.run_approved(&operator,&old,ApprovalUse{ticket:t,approver},&ids,OperatorRequest::Inspect,async |_,_,_,_,_,_|Ok(true)).await.is_err());
                }
                assert!(a.cancel_approval(&operator,ticket).await.is_err());
                assert_eq!(a.audit().events_after(b,-1,500).await?.last().unwrap().revision,revision);
                println!("RESTORE_CURRENT_SNAPSHOT=PASS");
            }
        } else {panic!("Unknown restore phase");}
        Ok::<(),laravel::Error>(())
    }).await
}
