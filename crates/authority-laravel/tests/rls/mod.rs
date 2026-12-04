//! Runs only in the disposable integration database.
use super::*;
use authority_laravel::RlsTenantPolicy;

struct Record;
impl Resource for Record {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "authority_test_rls";
    const AUTHORITY_KEY: &'static str = File::AUTHORITY_KEY;
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = File::FIELDS;
}

pub(super) async fn equivalence() -> laravel::Result<()> {
    let b = boundary(301_i64);
    let other = boundary(302_i64);
    initialize(b, 1).await?;
    initialize(other, 1).await?;
    let ctx = verified_context(b, principal(b, 7_i64)).await?;
    let other_ctx = verified_context(other, principal(other, 7_i64)).await?;
    let owner = db::default_connection()?;
    owner.query("CREATE TABLE public.authority_test_rls (id BIGINT PRIMARY KEY,tenant_id BIGINT NOT NULL,owner_id BIGINT NOT NULL,locked BOOLEAN NOT NULL)").statement().await?;
    owner.query("INSERT INTO public.authority_test_rls VALUES(1,301,7,false),(2,302,7,false),(3,301,8,true)").statement().await?;
    // Private socket fixture only. PostgreSQL defaults to an ordinary,
    // non-owner login without elevated attributes or role memberships.
    owner
        .query("CREATE ROLE authority_rls_runtime LOGIN")
        .statement()
        .await?;
    owner
        .query("GRANT USAGE ON SCHEMA public TO authority_rls_runtime")
        .statement()
        .await?;
    owner.query("GRANT SELECT,INSERT,UPDATE,DELETE ON public.authority_test_rls TO authority_rls_runtime").statement().await?;
    owner.query("GRANT SELECT ON public.authority_boundaries,public.authority_entity_types,public.authority_identity_lifecycle TO authority_rls_runtime").statement().await?;
    let runtime = Authority::new(fixture_registry(b), "authority_rls_runtime")?;
    let rls = RlsTenantPolicy::<Record>::new(runtime.clone(), "authority_rls_runtime")?;
    assert!(!rls.inspect(b).await?.safe());
    assert!(
        rls.run(
            &ctx,
            1,
            async |_, _| Ok(true),
            async |_| -> laravel::Result<()> { panic!("uninstalled RLS") }
        )
        .await
        .is_err()
    );
    rls.install("authority_test", b).await?;
    assert!(rls.inspect(b).await?.safe());
    assert!(rls.install("authority_test", b).await.is_err());
    let conn = db::connection("authority_rls_runtime")?;
    assert_eq!(
        conn.query("SELECT count(*) FROM public.authority_test_rls")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    let verify = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    let rows = async |tx: &mut db::AnyTransaction<'_>| {
        tx.query("SELECT id FROM public.authority_test_rls ORDER BY id")
            .select()
            .await?
            .iter()
            .map(|row| {
                row.try_get::<i64>("id")
                    .map_err(|_| laravel::abort_with(503, "Invalid fixture ID"))
            })
            .collect::<laravel::Result<Vec<_>>>()
    };
    assert_eq!(rls.run(&ctx, 1, verify, rows).await?, vec![1, 3]);
    // Preserve all old context settings at session level on purpose:
    // the full transaction-ID fence must still deny the next transaction.
    // This exercises accidental stale pool state, not hostile SQL.
    const SETTINGS: [&str; 10] = [
        "xid",
        "scope",
        "boundary",
        "tenant",
        "version",
        "revision",
        "actor_type",
        "actor_key",
        "generation",
        "expires",
    ];
    let previous = rls
        .run(&ctx, 1, verify, async |tx| {
            let mut values = Vec::new();
            for name in SETTINGS {
                let key = format!("laravel_authority.{name}");
                let value = tx
                    .query("SELECT pg_catalog.current_setting($1)")
                    .bind(db::Value::Text(Some(key.clone().into())))
                    .scalar::<String>()
                    .await?
                    .unwrap();
                values.push((key, value));
            }
            let backend = tx
                .query("SELECT pg_backend_pid()")
                .scalar::<i32>()
                .await?
                .unwrap();
            Ok((backend, values))
        })
        .await?;
    conn.transaction(async |tx| {
        assert_eq!(
            tx.query("SELECT pg_backend_pid()").scalar::<i32>().await?,
            Some(previous.0)
        );
        for (name, value) in &previous.1 {
            tx.query("SELECT pg_catalog.set_config($1,$2,false)")
                .bind(db::Value::Text(Some(name.clone().into())))
                .bind(db::Value::Text(Some(value.clone().into())))
                .statement()
                .await?;
        }
        tx.query("SELECT pg_catalog.pg_current_xact_id()")
            .statement()
            .await?;
        assert!(rows(tx).await?.is_empty());
        Ok(())
    })
    .await?;
    assert_eq!(rls.run(&other_ctx, 1, verify, rows).await?, vec![2]);
    // Clear the deliberately introduced fixture-only session residue.
    for (name, _) in previous.1 {
        conn.query("SELECT pg_catalog.set_config($1,'',false)")
            .bind(db::Value::Text(Some(name.into())))
            .statement()
            .await?;
    }
    let locked = TypedField::<Record, bool>::new("locked");
    let policy = runtime.policy(
        1,
        Ability::View,
        vec![Rule::allow(Ability::View, !locked.eq(true))],
        4,
    )?;
    assert_eq!(
        rls.authorized_ids(&policy, &ctx, None, 10, verify).await?,
        vec![1]
    );
    assert!(
        rls.authorized_ids(&policy, &ctx, None, 0, verify)
            .await
            .is_err()
    );
    assert_eq!(
        rls.authorized_ids(&policy, &other_ctx, None, 10, verify)
            .await?,
        vec![2]
    );

    assert_eq!(rls.run(&other_ctx, 1, verify, rows).await?, vec![2]);
    assert_eq!(
        conn.query("SELECT count(*) FROM public.authority_test_rls")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    assert!(
        rls.run(&ctx, 1, verify, async |tx| {
            tx.query("INSERT INTO public.authority_test_rls VALUES(4,302,7,false)")
                .statement()
                .await
        })
        .await
        .is_err()
    );
    assert!(
        rls.run(&ctx, 1, verify, async |tx| {
            tx.query("UPDATE public.authority_test_rls SET tenant_id=302 WHERE id=1")
                .statement()
                .await
        })
        .await
        .is_err()
    );
    assert_eq!(
        rls.run(&ctx, 1, verify, async |tx| {
            tx.query("DELETE FROM public.authority_test_rls WHERE id=2")
                .delete()
                .await
        })
        .await?,
        0
    );
    assert!(
        rls.run(&ctx, 1, verify, async |tx| {
            tx.query("INSERT INTO public.authority_test_rls VALUES(5,301,7,false)")
                .statement()
                .await?;
            Err::<(), _>(laravel::abort_with(403, "rollback fixture"))
        })
        .await
        .is_err()
    );
    assert_eq!(rls.run(&ctx, 1, verify, rows).await?, vec![1, 3]);
    assert_eq!(
        conn.query("SELECT count(*) FROM public.authority_test_rls")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    assert!(
        rls.run(
            &ctx,
            1,
            async |_, _| Ok(false),
            async |_| -> laravel::Result<()> { panic!("false verifier") }
        )
        .await
        .is_err()
    );
    assert!(
        rls.run(&ctx, 2, verify, async |_| -> laravel::Result<()> {
            panic!("stale version")
        })
        .await
        .is_err()
    );
    conn.transaction(async |_tx| {
        assert!(
            rls.run(&ctx, 1, verify, async |_| -> laravel::Result<()> {
                panic!("nested transaction")
            })
            .await
            .is_err()
        );
        Ok(())
    })
    .await?;
    let unsafe_owner = RlsTenantPolicy::<Record>::new(authority_for(b), "authority_test")?;
    assert!(!unsafe_owner.inspect(b).await?.safe());
    authority_for(b).revisions().publish(b, 2).await?;
    assert!(
        rls.run(&ctx, 1, verify, async |_| -> laravel::Result<()> {
            panic!("stale version")
        })
        .await
        .is_err()
    );
    assert_eq!(rls.run(&ctx, 2, verify, rows).await?, vec![1, 3]);
    // Supported writes on another connection invalidate this transaction's
    // local revision. Subsequent raw SQL cannot use an earlier context.
    let stale = rls
        .run(&ctx, 2, verify, async |tx| {
            authority_for(b).revisions().publish(b, 3).await?;
            assert_eq!(rows(tx).await?, Vec::<i64>::new());
            Ok(())
        })
        .await;
    assert!(stale.is_err());
    assert_eq!(rls.run(&ctx, 3, verify, rows).await?, vec![1, 3]);

    authority_for(b)
        .revisions()
        .remove_entity(resource(b, ResourceId::<Record>::new(3)), async |tx| {
            tx.query("DELETE FROM public.authority_test_rls WHERE id=3")
                .delete()
                .await?;
            Ok(())
        })
        .await?;
    owner
        .query("INSERT INTO public.authority_test_rls VALUES(3,301,8,true)")
        .statement()
        .await?;
    assert_eq!(rls.run(&ctx, 3, verify, rows).await?, vec![1]);
    let expiring = authority_for(b)
        .identities()
        .verify_context(ctx.actor(), AuthenticationMethod::Mfa, 1, async |_, _| {
            Ok(true)
        })
        .await?;
    let entered = std::cell::Cell::new(false);
    let expired = rls
        .run(&expiring, 3, verify, async |tx| {
            entered.set(true);
            tokio::time::sleep(std::time::Duration::from_millis(2150)).await;
            assert!(rows(tx).await?.is_empty());
            Ok(())
        })
        .await;
    assert!(expired.is_err());
    assert!(
        entered.get(),
        "expiry must happen inside the actual RLS transaction"
    );
    authority_for(b)
        .identities()
        .suspend_actor(ctx.actor())
        .await?;
    assert!(
        rls.run(&ctx, 3, verify, async |_| -> laravel::Result<()> {
            panic!("suspended actor")
        })
        .await
        .is_err()
    );
    assert_eq!(rls.run(&other_ctx, 1, verify, rows).await?, vec![2]);

    // Verify the installer fingerprint catches accidental policy replacement.
    owner
        .query("ALTER POLICY authority_tenant_gate ON public.authority_test_rls USING (false)")
        .statement()
        .await?;
    assert!(!rls.inspect(b).await?.policy_layout);
    assert!(
        rls.run(&other_ctx, 1, verify, async |_| -> laravel::Result<()> {
            panic!("policy drift")
        })
        .await
        .is_err()
    );
    uuid_equivalence().await?;
    Ok(())
}

struct UuidRecord;
impl Resource for UuidRecord {
    type Id = Uuid;
    type Ability = Ability;
    const TABLE: &'static str = "authority_test_uuid_rls";
    const AUTHORITY_KEY: &'static str = UuidDeal::AUTHORITY_KEY;
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Uuid);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Uuid,
        },
    ];
}
async fn uuid_equivalence() -> laravel::Result<()> {
    let first = Uuid::from_u128(301);
    let second = Uuid::from_u128(302);
    let b = boundary(first);
    let other = boundary(second);
    initialize(b, 1).await?;
    initialize(other, 1).await?;
    let ctx = verified_context(b, principal(b, Uuid::from_u128(7))).await?;
    let foreign = verified_context(other, principal(other, Uuid::from_u128(7))).await?;
    let owner = db::default_connection()?;
    owner.query("CREATE TABLE public.authority_test_uuid_rls(id UUID NOT NULL,tenant_id UUID NOT NULL,PRIMARY KEY(tenant_id,id))").statement().await?;
    owner.query("INSERT INTO public.authority_test_uuid_rls VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-00000000012d'),('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-00000000012e')").statement().await?;
    owner
        .query("GRANT SELECT ON public.authority_test_uuid_rls TO authority_rls_runtime")
        .statement()
        .await?;
    let runtime = Authority::new(fixture_registry(b), "authority_rls_runtime")?;
    let rls = RlsTenantPolicy::<UuidRecord>::new(runtime.clone(), "authority_rls_runtime")?;
    rls.install("authority_test", b).await?;
    let policy = runtime.policy::<UuidRecord>(
        1,
        Ability::View,
        vec![Rule::allow(Ability::View, TypedExpr::always())],
        4,
    )?;
    let verify = async |_: &mut db::AnyTransaction<'_>, _: &AuthorizationContext| Ok(true);
    let id = Uuid::from_u128(1);
    assert_eq!(
        rls.authorized_ids(&policy, &ctx, None, 10, verify).await?,
        vec![id]
    );
    assert_eq!(
        rls.authorized_ids(&policy, &foreign, None, 10, verify)
            .await?,
        vec![id]
    );
    assert!(
        rls.authorized_ids(&policy, &ctx, Some(ResourceId::new(id)), 10, verify)
            .await?
            .is_empty()
    );
    Ok(())
}
