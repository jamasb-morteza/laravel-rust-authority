//! Opt-in, fixed-cardinality process-local telemetry. Never authorization evidence.
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Fixed operation buckets; no caller-provided labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum MetricOperation {
    QueryBuild,
    RevisionRead,
    PlanBind,
    PointSql,
    CountSql,
    BatchSql,
    PageSql,
    FieldSql,
    SearchSql,
    InspectorSql,
    ManifestLoad,
    ManifestWriterSql,
    ManifestCacheLoad,
    RevisionMutation,
}
impl MetricOperation {
    pub const ALL: [Self; 14] = [
        Self::QueryBuild,
        Self::RevisionRead,
        Self::PlanBind,
        Self::PointSql,
        Self::CountSql,
        Self::BatchSql,
        Self::PageSql,
        Self::FieldSql,
        Self::SearchSql,
        Self::InspectorSql,
        Self::ManifestLoad,
        Self::ManifestWriterSql,
        Self::ManifestCacheLoad,
        Self::RevisionMutation,
    ];
}

/// All timings are elapsed wall time, not server-side SQL execution time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperationMetrics {
    pub succeeded: u64,
    pub failed: u64,
    pub interrupted: u64,
    pub in_flight: u64,
    pub elapsed: Duration,
}

/// Fixed event counters, not cache keys or authorization identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum MetricEvent {
    PlanHit,
    PlanMiss,
    PlanEvicted,
    PlanCacheBypass,
    ManifestHit,
    ManifestMiss,
    ManifestInvalid,
    ManifestReadError,
    ManifestLockBusy,
    ManifestLockError,
    ManifestStoreError,
    ManifestWriteError,
    ManifestReleaseError,
    ManifestWriterLoad,
    PointAllowed,
    PointNotAllowed,
    BatchAllowed,
    BatchNotAllowed,
}
impl MetricEvent {
    pub const ALL: [Self; 18] = [
        Self::PlanHit,
        Self::PlanMiss,
        Self::PlanEvicted,
        Self::PlanCacheBypass,
        Self::ManifestHit,
        Self::ManifestMiss,
        Self::ManifestInvalid,
        Self::ManifestReadError,
        Self::ManifestLockBusy,
        Self::ManifestLockError,
        Self::ManifestStoreError,
        Self::ManifestWriteError,
        Self::ManifestReleaseError,
        Self::ManifestWriterLoad,
        Self::PointAllowed,
        Self::PointNotAllowed,
        Self::BatchAllowed,
        Self::BatchNotAllowed,
    ];
}

/// Consistent aggregate snapshot with bounded memory regardless of tenant count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    operations: [OperationMetrics; MetricOperation::ALL.len()],
    events: [u64; MetricEvent::ALL.len()],
}
impl MetricsSnapshot {
    pub fn operation(&self, operation: MetricOperation) -> OperationMetrics {
        self.operations[operation as usize]
    }
    pub fn event(&self, event: MetricEvent) -> u64 {
        self.events[event as usize]
    }
}

/// Host-owned collector. Share clones across the intended Authority instances
/// in this process; export only to trusted operational systems.
#[derive(Clone, Default)]
pub struct AuthorityMetrics(Arc<Mutex<MetricsSnapshot>>);

impl AuthorityMetrics {
    pub fn snapshot(&self) -> MetricsSnapshot {
        *self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
    fn update(&self, f: impl FnOnce(&mut MetricsSnapshot)) {
        f(&mut self.0.lock().unwrap_or_else(|error| error.into_inner()));
    }
}

pub(crate) fn record(metrics: Option<&AuthorityMetrics>, event: MetricEvent, count: u64) {
    if let Some(metrics) = metrics {
        metrics.update(|snapshot| {
            let value = &mut snapshot.events[event as usize];
            *value = value.saturating_add(count);
        });
    }
}

struct Observation<'a> {
    metrics: &'a AuthorityMetrics,
    operation: MetricOperation,
    started: Instant,
    success: Option<bool>,
}
impl<'a> Observation<'a> {
    fn new(metrics: &'a AuthorityMetrics, operation: MetricOperation) -> Self {
        metrics.update(|snapshot| {
            let bucket = &mut snapshot.operations[operation as usize];
            bucket.in_flight = bucket.in_flight.saturating_add(1);
        });
        Self {
            metrics,
            operation,
            started: Instant::now(),
            success: None,
        }
    }
}
impl Drop for Observation<'_> {
    fn drop(&mut self) {
        self.metrics.update(|snapshot| {
            let bucket = &mut snapshot.operations[self.operation as usize];
            bucket.in_flight = bucket.in_flight.saturating_sub(1);
            bucket.elapsed = bucket.elapsed.saturating_add(self.started.elapsed());
            let count = match self.success {
                Some(true) => &mut bucket.succeeded,
                Some(false) => &mut bucket.failed,
                None => &mut bucket.interrupted,
            };
            *count = count.saturating_add(1);
        });
    }
}

pub(crate) async fn measure<T, E>(
    metrics: Option<&AuthorityMetrics>,
    operation: MetricOperation,
    future: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let mut observation = metrics.map(|m| Observation::new(m, operation));
    let result = future.await;
    if let Some(observation) = &mut observation {
        observation.success = Some(result.is_ok());
    }
    result
}

pub(crate) fn measure_sync<T, E>(
    metrics: Option<&AuthorityMetrics>,
    operation: MetricOperation,
    f: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let mut observation = metrics.map(|m| Observation::new(m, operation));
    let result = f();
    if let Some(observation) = &mut observation {
        observation.success = Some(result.is_ok());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn result_and_cancellation_are_independent_of_telemetry() {
        let collector = AuthorityMetrics::default();
        let other = collector.clone();
        let op = MetricOperation::PointSql;
        let error = measure_sync(Some(&collector), op, || Err::<(), _>("private error"));
        assert_eq!(error, Err("private error"));
        assert_eq!(
            measure_sync(Some(&other), op, || Ok::<_, ()>(false)),
            Ok(false)
        );
        {
            let _guard = Observation::new(&collector, op);
            assert_eq!(other.snapshot().operation(op).in_flight, 1);
        }
        let bucket = collector.snapshot().operation(op);
        assert_eq!(
            (
                bucket.succeeded,
                bucket.failed,
                bucket.interrupted,
                bucket.in_flight
            ),
            (1, 1, 1, 0)
        );
        assert_eq!(
            AuthorityMetrics::default().snapshot(),
            MetricsSnapshot::default()
        );
        assert_eq!(measure_sync(None, op, || Ok::<_, ()>(42)), Ok(42));
    }
}
