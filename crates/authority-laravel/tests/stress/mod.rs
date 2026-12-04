//! Bounded, correctness-checked closed-loop workloads on disposable services.
use super::*;
use authority_laravel::{Delivery, ManifestCacheConfig, RevisionConsumer};
use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::Barrier,
    task::JoinSet,
    time::{sleep, timeout},
};

const ROWS: i64 = 3000;
const POOL: u32 = 4;
const DEADLINE: Duration = Duration::from_secs(30);

async fn measure<F, Fut>(
    name: &str,
    app: &Application,
    workers: usize,
    iterations: usize,
    operation: F,
) -> laravel::Result<()>
where
    F: Fn(usize, usize) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = laravel::Result<()>> + Send + 'static,
{
    let barrier = Arc::new(Barrier::new(workers + 1));
    let mut tasks = JoinSet::new();
    for worker in 0..workers {
        let app = app.clone();
        let barrier = barrier.clone();
        let operation = operation.clone();
        tasks.spawn(async move {
            app.scope(async || {
                let mut samples = Vec::with_capacity(iterations);
                barrier.wait().await;
                for iteration in 0..iterations {
                    let start = Instant::now();
                    timeout(DEADLINE, operation(worker, iteration))
                        .await
                        .map_err(|_| laravel::abort_with(503, "Benchmark operation timed out"))??;
                    samples.push(start.elapsed().as_secs_f64() * 1000.0);
                }
                Ok::<_, laravel::Error>(samples)
            })
            .await
        });
    }
    let start = Instant::now();
    barrier.wait().await;
    let mut samples = Vec::new();
    while let Some(result) = tasks.join_next().await {
        samples.extend(result.map_err(|_| laravel::abort_with(503, "Benchmark worker failed"))??);
    }
    let elapsed = start.elapsed().as_secs_f64();
    samples.sort_by(f64::total_cmp);
    let percentile =
        |q: f64| samples[((q * samples.len() as f64).ceil() as usize).saturating_sub(1)];
    println!(
        "BENCH,{name},{workers},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3}",
        samples.len(),
        elapsed,
        samples.len() as f64 / elapsed,
        percentile(0.5),
        percentile(0.95),
        percentile(0.99),
        samples[samples.len() - 1]
    );
    Ok(())
}

async fn fault(action: &str) -> laravel::Result<()> {
    // Only the harness owns service lifecycle. No host URL or arbitrary
    // command is accepted by the controller.
    let root = std::path::PathBuf::from(
        std::env::var("AUTHORITY_BENCH_CONTROL").expect("run scripts/bench-distributed.py"),
    );
    let request = root.join("request");
    let response = root.join("response");
    assert!(!request.exists() && !response.exists());
    std::fs::write(root.join("request.tmp"), action).unwrap();
    std::fs::rename(root.join("request.tmp"), request).unwrap();
    timeout(Duration::from_secs(20), async {
        loop {
            if response.exists() {
                let result = std::fs::read_to_string(&response).unwrap();
                std::fs::remove_file(&response).unwrap();
                assert_eq!(result, "ok", "isolated fault controller: {action}");
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| laravel::abort_with(503, "Fault controller timed out"))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run only through scripts/bench-distributed.py"]
async fn distributed_stress() -> laravel::Result<()> {
    assert!(
        std::env::var_os("AUTHORITY_BENCH_CONTROL").is_some(),
        "disposable harness required"
    );
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PG URL");
    let redis = std::env::var("AUTHORITY_TEST_REDIS_URL").expect("disposable Redis URL");
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|p| {
            p.add(AuthorityServiceProvider::new(bigint_authority()));
        })
        .with_config(move |config, _| {
            use laravel::config::{
                cache::{RedisStore, StoreConfig},
                redis::ConnectionConfig as RedisConnection,
            };
            config.database.default = "authority_test".into();
            config.database.connections.insert(
                "authority_test".into(),
                ConnectionConfig::new(&url)
                    .max_connections(POOL)
                    .acquire_timeout(Duration::from_secs(3))
                    .initialize("SET statement_timeout='15s'"),
            );
            config.redis.add_connection(
                "bench_values",
                RedisConnection::new(&redis)
                    .database(0)
                    .connect_timeout(Duration::from_millis(200))
                    .response_timeout(Duration::from_millis(200)),
            );
            config.redis.add_connection(
                "bench_locks",
                RedisConnection::new(&redis)
                    .database(1)
                    .connect_timeout(Duration::from_millis(200))
                    .response_timeout(Duration::from_millis(200)),
            );
            config.cache.prefix = "authority_bench:".into();
            config.cache.add_store(
                "bench",
                StoreConfig::Redis(
                    RedisStore::new()
                        .connection("bench_values")
                        .lock_connection("bench_locks"),
                ),
            );
        })
        .create();
    app.boot().await?;
    app.command("migrate --force").await.assert_successful();
    app.scope(async ||{
        let b=boundary(101_i64);
        let authority=bigint_authority();
        initialize(b,1).await?;
        let conn=db::default_connection()?;
        conn.query("CREATE TABLE authority_test_files(id BIGINT PRIMARY KEY,tenant_id BIGINT NOT NULL,owner_id BIGINT NOT NULL,locked BOOLEAN NOT NULL)").statement().await?;
        conn.query("CREATE INDEX bench_file_tenant ON authority_test_files(tenant_id,id)").statement().await?;
        conn.query("INSERT INTO authority_test_files SELECT i,101,8,(i%10=0) FROM generate_series(1,3000) i UNION ALL SELECT i+3000,102,7,false FROM generate_series(1,3000) i").statement().await?;
        conn.query("CREATE TABLE authority_test_custom_objects(id BIGINT NOT NULL,tenant_id BIGINT NOT NULL,object_kind TEXT NOT NULL,number_slot BIGINT,text_slot TEXT,locked BOOLEAN,PRIMARY KEY(tenant_id,id))").statement().await?;
        conn.query("INSERT INTO authority_test_custom_objects SELECT i,101,'invoices',i,'fixture',false FROM generate_series(1,3000) i").statement().await?;
        let ctx=verified_context(b,principal(b,7_i64)).await?;
        let related=verified_context(b,principal(b,8_i64)).await?;
        let granted=verified_context(b,principal(b,9_i64)).await?;
        let catalog=PermissionCatalog::<File>::new(vec![Permission::new(Ability::View,"bench.view").with_relation("viewer").with_grants()]).unwrap();
        let rbac=authority.rbac(catalog.clone());
        rbac.provision(b).await?;
        let role=rbac.create_role(b,"bench_reader").await?;
        let inherited=rbac.create_role(b,"bench_inherited").await?;
        rbac.inherit_role(b,role,inherited).await?;
        rbac.grant_role_permission(b,inherited,Ability::View).await?;
        rbac.assign_role(b,ctx.actor(),role).await?;
        let graph=authority.relationships();
        let grants=authority.grants(catalog.clone());
        for id in 1..=64{
            graph.grant(b,RelationshipSubject::principal(related.actor()),"viewer",resource(b,ResourceId::<File>::new(id))).await?;
            grants.issue(b,ResourceId::new(id+64),Ability::View,RelationshipSubject::principal(granted.actor()),GrantTerms::allow()).await?;
        }
        let locked=TypedField::<File,bool>::new("locked");
        let policy=Arc::new(authority.policy_with_permissions(1,Ability::View,
            vec![Rule::deny(Ability::View,locked.eq(true))],catalog,64)?);
        assert_eq!(policy.query(&ctx).await?.count().await?,2700);
        assert_eq!(policy.query(&related).await?.count().await?,58);
        assert_eq!(policy.query(&granted).await?.count().await?,58);
        println!("FIXTURE,rows_per_tenant={ROWS},pool={POOL},runtime_threads=4,relations=64,grants=64");
        // Every measured operation checks the actual expected authorization.
        for workers in [1,4,16,32]{
            let policy=policy.clone();
            measure("point",&app,workers,128,move |w,i|{
                let policy=policy.clone();
                async move{
                    let id=((w*128+i) as i64 % ROWS)+1;
                    let allowed=policy.query(&ctx).await?.contains(ResourceId::new(id)).await?;
                    assert_eq!(allowed,id%10!=0);
                    Ok(())
                }
            }).await?;
        }
        let p=policy.clone();
        measure("batch_64",&app,8,32,move |_,_|{
            let p=p.clone();
            async move{
                let ids=(1..=64).map(ResourceId::new).collect::<Vec<_>>();
                let result=p.query(&ctx).await?.check_many(&ids).await?;
                assert_eq!(result.len(),64);
                assert!(result.iter().all(|(id,allowed)|*allowed==(*id%10!=0)));
                Ok(())
            }
        }).await?;
        let p=policy.clone();
        measure("count",&app,4,16,move |_,_|{
            let p=p.clone();
            async move{assert_eq!(p.query(&ctx).await?.count().await?,2700);Ok(())}
        }).await?;
        let p=policy.clone();
        measure("rebac_gbac",&app,8,64,move |w,i|{
            let p=p.clone();
            async move{
                let (who,id)=if w%2==0{(related,i as i64+1)}else{(granted,i as i64+65)};
                assert_eq!(p.query(&who).await?.contains(ResourceId::new(id)).await?,id%10!=0);
                Ok(())
            }
        }).await?;
        // Pool exhaustion cannot produce a stale Allow: old scopes and
        // freshly acquired scopes are checked after every committed Deny.
        let stale=Arc::new(policy.query(&ctx).await?);
        for round in 0..3 {
            rbac.deny_direct_permission(b,ctx.actor(),Ability::View).await?;
            let p=policy.clone();
            let old=stale.clone();
            measure("committed_deny",&app,16,4,move |_,_|{
                let p=p.clone();let old=old.clone();
                async move{
                    assert!(!old.contains(ResourceId::new(1)).await?);
                    assert!(!p.query(&ctx).await?.contains(ResourceId::new(1)).await?);
                    Ok(())
                }
            }).await?;
            rbac.revoke_direct_permission(b,ctx.actor(),Ability::View).await?;
            assert!(policy.query(&ctx).await?.contains(ResourceId::new(1)).await?);
            println!("REVOCATION_ROUND,{round},PASS");
        }
        // Hold every pool slot, then prove a fresh and a previously
        // acquired scope fail rather than falling back to cached Allows.
        let current=Arc::new(policy.query(&ctx).await?);
        let ready=Arc::new(Barrier::new(POOL as usize+1));
        let release=Arc::new(Barrier::new(POOL as usize+1));
        let mut holders=JoinSet::new();
        for _ in 0..POOL {
            let app=app.clone();let ready=ready.clone();let release=release.clone();
            holders.spawn(async move{
                app.scope(async ||{
                    db::default_connection()?.transaction(async |_tx|{
                        ready.wait().await;
                        release.wait().await;
                        Ok(())
                    }).await
                }).await
            });
        }
        timeout(DEADLINE,ready.wait()).await.map_err(|_|laravel::abort_with(503,"Pool holders timed out"))?;
        let start=Instant::now();
        let (fresh,old)=tokio::join!(policy.query(&ctx),current.contains(ResourceId::new(1)));
        assert!(fresh.is_err() && old.is_err());
        println!("POOL_EXHAUSTION,fail_closed_ms={:.3}",start.elapsed().as_secs_f64()*1000.0);
        release.wait().await;
        while let Some(result)=holders.join_next().await{result.unwrap()?;}
        assert!(policy.query(&ctx).await?.contains(ResourceId::new(1)).await?);

        // Revocation races live readers. Assertions are linearized by
        // checking only queries started AFTER the committed notification.
        let gate=Arc::new(Barrier::new(17));
        let (signal,receiver)=tokio::sync::watch::channel(false);
        let mut readers=JoinSet::new();
        for _ in 0..16{
            let app=app.clone();let gate=gate.clone();let p=policy.clone();
            let mut receiver=receiver.clone();let old=current.clone();
            readers.spawn(async move{
                app.scope(async ||{
                    assert!(p.query(&ctx).await?.contains(ResourceId::new(1)).await?);
                    gate.wait().await;
                    for _ in 0..32 {
                        if *receiver.borrow(){break;}
                        // Before commit notification either result is legal.
                        let _=p.query(&ctx).await?.contains(ResourceId::new(1)).await?;
                    }
                    receiver.wait_for(|committed|*committed).await.unwrap();
                    for _ in 0..8 {
                        assert!(!old.contains(ResourceId::new(1)).await?);
                        assert!(!p.query(&ctx).await?.contains(ResourceId::new(1)).await?);
                    }
                    Ok::<_,laravel::Error>(())
                }).await
            });
        }
        timeout(DEADLINE,gate.wait()).await.map_err(|_|laravel::abort_with(503,"Reader gate timed out"))?;
        let start=Instant::now();
        rbac.deny_direct_permission(b,ctx.actor(),Ability::View).await?;
        signal.send(true).unwrap();
        let commit_ms=start.elapsed().as_secs_f64()*1000.0;
        timeout(DEADLINE,async {
            while let Some(result)=readers.join_next().await{result.unwrap()?;}
            Ok::<_,laravel::Error>(())
        }).await.map_err(|_|laravel::abort_with(503,"Concurrent revocation timed out"))??;
        rbac.revoke_direct_permission(b,ctx.actor(),Ability::View).await?;
        println!("CONCURRENT_REVOCATION,readers=16,post_commit_assertions=256,commit_ms={commit_ms:.3},PASS");
        let consumer=Arc::new(RevisionConsumer::new(authority.clone(),b,"bench",10)?);
        consumer.register().await?;
        let last=authority.audit().events_after(b,-1,500).await?.last().unwrap().revision;
        let seen=Arc::new(std::sync::Mutex::new(Vec::new()));
        let start=Instant::now();
        let mut consumers=JoinSet::new();
        for _ in 0..8{
            let app=app.clone();let consumer=consumer.clone();let seen=seen.clone();
            consumers.spawn(async move{
                app.scope(async ||{
                    loop{
                        match consumer.deliver_next(async |event|{
                            seen.lock().unwrap().push(event.revision);Ok(())
                        }).await?{
                            Delivery::Idle=>break,
                            Delivery::Busy=>sleep(Duration::from_millis(2)).await,
                            Delivery::Delivered(_)=>{},
                        }
                    }
                    Ok::<_,laravel::Error>(())
                }).await
            });
        }
        timeout(DEADLINE,async {
            while let Some(result)=consumers.join_next().await{result.unwrap()?;}
            Ok::<_,laravel::Error>(())
        }).await.map_err(|_|laravel::abort_with(503,"Outbox stress timed out"))??;
        assert_eq!(consumer.checkpoint().await?,last);
        assert_eq!(*seen.lock().unwrap(),(0..=last).collect::<Vec<_>>());
        println!("OUTBOX,8,{}, {:.3}",last+1,start.elapsed().as_secs_f64());
        // New release makes the prior static scope stale.
        let source="object invoices discriminator object_kind; field total integer number_slot; ability read view; allow read when total >= 1;";
        let registry=authority.dynamic_schemas();
        registry.publish(b,1,2,&[registry.prepare::<CustomObject>(source)?]).await?;
        let uncached=authority.clone();
        measure("manifest_no_cache",&app,8,128,move |_,_|{
            let a=uncached.clone();
            async move{assert!(a.dynamic_schemas().load::<CustomObject>(b,"invoices","read",8).await?.query(&ctx).await?.contains(ResourceId::new(1)).await?);Ok(())}
        }).await?;
        let config=ManifestCacheConfig::new("bench","warm",600,100)?;
        let warm=authority.dynamic_schemas().with_manifest_cache(config.clone());
        warm.load::<CustomObject>(b,"invoices","read",8).await?;
        let a=authority.clone();
        measure("manifest_warm",&app,8,128,move |_,_|{
            let a=a.clone();let config=config.clone();
            async move{
                assert!(a.dynamic_schemas().with_manifest_cache(config).load::<CustomObject>(b,"invoices","read",8).await?.query(&ctx).await?.contains(ResourceId::new(1)).await?);Ok(())
            }
        }).await?;
        let a=authority.clone();
        measure("manifest_cold",&app,8,32,move |w,i|{
            let a=a.clone();
            async move{
                let c=ManifestCacheConfig::new("bench",&format!("cold_{w}_{i}"),600,100)?;
                assert!(a.dynamic_schemas().with_manifest_cache(c).load::<CustomObject>(b,"invoices","read",8).await?.query(&ctx).await?.contains(ResourceId::new(1)).await?);Ok(())
            }
        }).await?;
        let a=authority.clone();
        measure("manifest_stampede",&app,32,1,move |_,_|{
            let a=a.clone();
            async move{
                let c=ManifestCacheConfig::new("bench","stampede",600,100)?;
                assert!(a.dynamic_schemas().with_manifest_cache(c).load::<CustomObject>(b,"invoices","read",8).await?.query(&ctx).await?.contains(ResourceId::new(1)).await?);Ok(())
            }
        }).await?;
        fault("redis_stop").await?;
        let a=authority.clone();
        measure("redis_down",&app,8,4,move |_,_|{
            let a=a.clone();
            async move{
                let c=ManifestCacheConfig::new("bench","warm",600,50)?;
                assert!(a.dynamic_schemas().with_manifest_cache(c).load::<CustomObject>(b,"invoices","read",8).await?.query(&ctx).await?.contains(ResourceId::new(1)).await?);Ok(())
            }
        }).await?;
        fault("redis_start").await?;
        // Fresh cache connections may need reconnect time; verify actual
        // native read/write as well as authorization, not just fallback.
        let cache=laravel::cache::store("bench")?;
        timeout(Duration::from_secs(10),async{
            loop{
                if cache.put("recovery",1_i64,Duration::from_secs(30)).await.is_ok()
                    && cache.get::<i64>("recovery").await.ok().flatten()==Some(1){break;}
                sleep(Duration::from_millis(100)).await;
            }
        }).await.map_err(|_|laravel::abort_with(503,"Redis recovery failed"))?;
        let loaded=warm.load::<CustomObject>(b,"invoices","read",8).await?;
        let scope=loaded.query(&ctx).await?;
        assert!(scope.contains(ResourceId::new(1)).await?);
        fault("pg_stop").await?;
        let down=Instant::now();
        assert!(timeout(Duration::from_secs(10),scope.contains(ResourceId::new(1))).await
            .map_err(|_|laravel::abort_with(503,"PostgreSQL outage exceeded deadline"))?.is_err());
        assert!(timeout(Duration::from_secs(10),warm.load::<CustomObject>(b,"invoices","read",8)).await
            .map_err(|_|laravel::abort_with(503,"PostgreSQL load outage exceeded deadline"))?.is_err());
        println!("PG_OUTAGE,fail_closed_ms={:.3}",down.elapsed().as_secs_f64()*1000.0);
        fault("pg_start").await?;
        timeout(Duration::from_secs(15),async{
            loop{
                if let Ok(p)=warm.load::<CustomObject>(b,"invoices","read",8).await
                    && let Ok(q)=p.query(&ctx).await
                    && matches!(q.contains(ResourceId::new(1)).await,Ok(true)){break;}
                sleep(Duration::from_millis(100)).await;
            }
        }).await.map_err(|_|laravel::abort_with(503,"PostgreSQL recovery failed"))?;
        println!("RECOVERY,redis=PASS,postgres=PASS");
        Ok(())
    }).await
}
