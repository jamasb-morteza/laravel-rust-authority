use super::*;
use authority_laravel::{RevisionConsumer, RevisionWorkers};
use laravel::{
    config::queue::{DatabaseQueue, FailedJobs},
    time::{Timestamp, ToSpan},
};
use std::sync::Arc;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL; run scripts/test-postgres.sh"]
async fn native_revision_worker() -> laravel::Result<()> {
    let url = std::env::var("AUTHORITY_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
    let boundary = BoundaryConfig::new("worker_fixture", "primary", BoundaryMode::Standalone)
        .unwrap()
        .resolve(None)
        .unwrap();
    let authority = authority_for(boundary);
    let consumer = || RevisionConsumer::new(authority.clone(), boundary, "native_events", 45);
    let mut workers = RevisionWorkers::default();
    workers.add("events", consumer()?, 1)?;
    assert!(workers.add("events", consumer()?, 2).is_err());
    assert!(workers.add("invalid alias", consumer()?, 1).is_err());
    assert!(workers.add("zero", consumer()?, 0).is_err());
    assert!(workers.job("unknown").is_err());
    let workers = Arc::new(workers);
    let scheduler = workers.clone();
    let provider =
        AuthorityServiceProvider::new(authority.clone()).with_revision_workers(workers.clone());
    let app = Application::configure()
        .replace_env(Env::default())
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_events(|events, _| {
            events.listen(
                |_: laravel::event::Event<authority_laravel::AuthorizationRevisionChanged>| async {
                    if FAIL_ONCE.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        return Err(laravel::abort_with(503, "Listener failure fixture"));
                    }
                    Ok(())
                },
            );
        })
        .with_schedule(move |schedule, _| {
            scheduler
                .schedule(schedule, "events")
                .unwrap()
                .every_minute();
        })
        .with_config(move |config, _| {
            config.database.default = "authority_test".into();
            config
                .database
                .connections
                .insert("authority_test".into(), ConnectionConfig::new(&url));
            config.queue.default = "database".into();
            config.queue.add_connection(
                "database",
                DatabaseQueue::new().table("authority_fixture_jobs"),
            );
            config.queue.failed = FailedJobs::Discard;
        })
        .create();
    app.command("migrate --force").await.assert_successful();

    let consumer = consumer()?;
    app.scope(async || {
        db::default_connection()?
            .query(
                "CREATE TABLE authority_fixture_jobs (
                id BIGSERIAL PRIMARY KEY, queue VARCHAR(255) NOT NULL, payload TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, reserved_at TIMESTAMP(6),
                available_at TIMESTAMP(6) NOT NULL, created_at TIMESTAMP(6) NOT NULL
            )",
            )
            .statement()
            .await?;
        authority.revisions().initialize(boundary, 1).await?;
        authority.revisions().publish(boundary, 2).await?;
        consumer.register().await?;
        assert_eq!(consumer.status().await?.pending_revisions, 2);
        db::default_connection()?
            .transaction(async |_| {
                assert!(consumer.dispatch_next().await.is_err());
                assert!(
                    authority
                        .audit()
                        .dispatch_after(boundary, -1, 1)
                        .await
                        .is_err()
                );
                Ok(())
            })
            .await?;
        assert_eq!(consumer.checkpoint().await?, -1);
        Ok::<(), laravel::Error>(())
    })
    .await?;

    app.travel_to(Timestamp::from_second(1_800_000_000).unwrap());
    app.command("schedule:run").await.assert_successful();
    let payload: Option<String> = app
        .scope(async || {
            db::default_connection()?
                .query("SELECT payload FROM authority_fixture_jobs WHERE queue='authority'")
                .scalar::<String>()
                .await
        })
        .await?;
    let payload = payload.expect("scheduler queued the revision job");
    assert!(payload.contains("authority.dispatch_revisions"));
    assert!(!payload.contains(&boundary.key()));
    assert!(!payload.contains("native_events"));

    FAIL_ONCE.store(true, std::sync::atomic::Ordering::SeqCst);
    let work = "queue:work database --queue=authority --stop-when-empty --sleep=0";
    app.command(work).await.assert_successful();
    assert_eq!(app.scope(async || consumer.checkpoint().await).await?, -1);
    assert_eq!(workers.metrics().failed_batches, 1);
    assert_eq!(workers.metrics().acknowledged_revisions, 0);

    app.travel(6.seconds());
    app.command(work).await.assert_successful();
    assert_eq!(app.scope(async || consumer.checkpoint().await).await?, 0);

    for _ in 0..2 {
        app.travel(1.minutes());
        app.command("schedule:run").await.assert_successful();
        app.command(work).await.assert_successful();
    }
    let status = app.scope(async || consumer.status().await).await?;
    assert_eq!(status.checkpoint, 1);
    assert_eq!(status.pending_revisions, 0);
    assert!(!status.leased);
    let metrics = workers.metrics();
    assert_eq!(metrics.completed_batches, 3);
    assert_eq!(metrics.acknowledged_revisions, 2);
    assert_eq!(metrics.batch_limit_reached, 2);
    assert_eq!(metrics.idle_batches, 1);
    assert_eq!(metrics.busy_batches, 0);
    assert_eq!(metrics.interrupted_batches, 0);
    assert_eq!(metrics.in_flight_batches, 0);
    assert!(!metrics.batch_runtime.is_zero());

    app.scope(async || {
        authority.revisions().publish(boundary, 3).await?;
        let (ready, entered) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let (delivery, batch) = tokio::join!(
            consumer.deliver_next(async |_| {
                ready.send(()).unwrap();
                wait.await.unwrap();
                Ok(())
            }),
            async {
                entered.await.unwrap();
                assert!(consumer.status().await?.leased);
                let result = laravel::queue::dispatch_sync(workers.job("events")?).await;
                release.send(()).unwrap();
                result
            },
        );
        assert_eq!(delivery?, authority_laravel::Delivery::Delivered(2));
        batch?;
        assert_eq!(consumer.status().await?.pending_revisions, 0);
        Ok::<(), laravel::Error>(())
    })
    .await?;
    assert_eq!(workers.metrics().busy_batches, 1);
    assert_eq!(workers.metrics().completed_batches, 4);
    // External custom delivery is deliberately not included in this worker's counters.
    assert_eq!(workers.metrics().acknowledged_revisions, 2);
    Ok(())
}

static FAIL_ONCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
