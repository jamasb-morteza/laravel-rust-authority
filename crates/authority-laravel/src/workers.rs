//! Opt-in native scheduling and queue delivery for committed revisions.
use crate::{Delivery, RevisionConsumer};
use laravel::{abort_with, queue, schedule};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
    sync::Mutex,
    time::{Duration, Instant},
};

struct Worker {
    consumer: RevisionConsumer,
    batch_size: u16,
}

/// Trusted, process-local worker configuration shared by the scheduler and workers.
/// Register each durable consumer in PostgreSQL before enabling its schedule.
#[derive(Default)]
pub struct RevisionWorkers {
    workers: BTreeMap<String, Worker>,
    metrics: Mutex<RevisionWorkerMetrics>,
}

/// Process-local counters and cumulative runtime. Export as an aggregate
/// across this application's worker configuration, without tenant labels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevisionWorkerMetrics {
    pub completed_batches: u64,
    pub failed_batches: u64,
    pub interrupted_batches: u64,
    pub in_flight_batches: u64,
    pub acknowledged_revisions: u64,
    pub idle_batches: u64,
    pub busy_batches: u64,
    pub batch_limit_reached: u64,
    pub batch_runtime: Duration,
}

#[derive(Clone, Copy)]
enum BatchOutcome {
    Idle,
    Busy,
    LimitReached,
    Failed,
}

// A dropped job future (e.g. timeout) must not disappear from local metrics.
struct BatchObservation<'a> {
    metrics: &'a Mutex<RevisionWorkerMetrics>,
    start: Instant,
    acknowledged: u64,
    outcome: Option<BatchOutcome>,
}

impl<'a> BatchObservation<'a> {
    fn new(metrics: &'a Mutex<RevisionWorkerMetrics>) -> Self {
        let mut counters = metrics.lock().unwrap_or_else(|error| error.into_inner());
        counters.in_flight_batches = counters.in_flight_batches.saturating_add(1);
        Self {
            metrics,
            start: Instant::now(),
            acknowledged: 0,
            outcome: None,
        }
    }
}

impl Drop for BatchObservation<'_> {
    fn drop(&mut self) {
        let mut metrics = self
            .metrics
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        metrics.in_flight_batches = metrics.in_flight_batches.saturating_sub(1);
        metrics.batch_runtime = metrics.batch_runtime.saturating_add(self.start.elapsed());
        metrics.acknowledged_revisions = metrics
            .acknowledged_revisions
            .saturating_add(self.acknowledged);
        let counter = match self.outcome {
            Some(BatchOutcome::Idle | BatchOutcome::Busy | BatchOutcome::LimitReached) => {
                metrics.completed_batches = metrics.completed_batches.saturating_add(1);
                match self.outcome {
                    Some(BatchOutcome::Idle) => &mut metrics.idle_batches,
                    Some(BatchOutcome::Busy) => &mut metrics.busy_batches,
                    _ => &mut metrics.batch_limit_reached,
                }
            }
            Some(BatchOutcome::Failed) => &mut metrics.failed_batches,
            None => &mut metrics.interrupted_batches,
        };
        *counter = counter.saturating_add(1);
    }
}

impl RevisionWorkers {
    /// Use a stable, opaque deployment alias. Do not put tenant or actor IDs in it.
    pub fn add(
        &mut self,
        alias: &str,
        consumer: RevisionConsumer,
        batch_size: u16,
    ) -> laravel::Result<()> {
        if !crate::consumer::valid_consumer_key(alias) || !(1..=500).contains(&batch_size) {
            return Err(abort_with(422, "Invalid revision worker configuration"));
        }
        let Entry::Vacant(entry) = self.workers.entry(alias.into()) else {
            return Err(abort_with(422, "Duplicate revision worker alias"));
        };
        entry.insert(Worker {
            consumer,
            batch_size,
        });
        Ok(())
    }

    /// Build a job only for a configured worker. Queue workers resolve the alias
    /// again from their own trusted configuration before touching the database.
    pub fn job(&self, alias: &str) -> laravel::Result<DispatchRevisions> {
        self.worker(alias)?;
        Ok(DispatchRevisions {
            alias: alias.into(),
        })
    }

    /// Add each worker to the native scheduler. The caller chooses cadence,
    /// queue connection and queue via the returned task.
    pub fn schedule<'a>(
        &self,
        schedule: &'a mut schedule::Schedule,
        alias: &str,
    ) -> laravel::Result<&'a mut schedule::Task> {
        Ok(schedule
            .job(self.job(alias)?)
            .name(format!("authority.revisions.{alias}")))
    }

    pub fn metrics(&self) -> RevisionWorkerMetrics {
        *self
            .metrics
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn worker(&self, alias: &str) -> laravel::Result<&Worker> {
        self.workers
            .get(alias)
            .ok_or_else(|| abort_with(422, "Unknown revision worker"))
    }

    async fn dispatch(&self, alias: &str) -> laravel::Result<()> {
        let mut observation = BatchObservation::new(&self.metrics);
        let result = async {
            let worker = self.worker(alias)?;
            for _ in 0..worker.batch_size {
                match worker.consumer.dispatch_next().await? {
                    Delivery::Delivered(_) => observation.acknowledged += 1,
                    Delivery::Idle => return Ok(BatchOutcome::Idle),
                    Delivery::Busy => return Ok(BatchOutcome::Busy),
                }
            }
            Ok(BatchOutcome::LimitReached)
        }
        .await;
        observation.outcome = Some(match &result {
            Ok(outcome) => *outcome,
            Err(_) => BatchOutcome::Failed,
        });
        // Native failed-job storage may retain the error. Keep raw listener
        // and database errors out of the queue's diagnostics.
        result
            .map(|_| ())
            .map_err(|_: laravel::Error| abort_with(503, "Authority revision delivery failed"))
    }
}

/// Native job. Its payload contains only the opaque worker alias.
#[derive(queue::Queueable)]
pub struct DispatchRevisions {
    alias: String,
}

#[queue::job(
    name = "authority.dispatch_revisions",
    queue = "authority",
    tries = 3,
    backoff = [5.seconds(), 15.seconds()],
    timeout = 30.seconds(),
)]
impl DispatchRevisions {
    async fn handle(self) -> laravel::Result<()> {
        laravel::resolve::<Arc<RevisionWorkers>>()
            .await?
            .dispatch(&self.alias)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_batch_preserves_observed_progress() {
        let workers = RevisionWorkers::default();
        {
            let mut observation = BatchObservation::new(&workers.metrics);
            observation.acknowledged = 2;
            assert_eq!(workers.metrics().in_flight_batches, 1);
        }
        let metrics = workers.metrics();
        assert_eq!(metrics.interrupted_batches, 1);
        assert_eq!(metrics.in_flight_batches, 0);
        assert_eq!(metrics.acknowledged_revisions, 2);
        assert_eq!(metrics.completed_batches, 0);
    }

    #[tokio::test]
    async fn unknown_worker_fails_without_database() {
        let workers = RevisionWorkers::default();
        assert!(workers.dispatch("unknown").await.is_err());
        assert_eq!(workers.metrics().failed_batches, 1);
        assert_eq!(workers.metrics().in_flight_batches, 0);
        assert_eq!(workers.metrics().acknowledged_revisions, 0);
    }
}
