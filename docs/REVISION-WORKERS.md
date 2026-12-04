# Native revision workers and operational metrics

AUTH-I08/I09: opt-in native Laravel Rust queue and schedule integration for
committed revision envelopes. PostgreSQL remains the durable checkpoint and
lease authority. Neither queue delivery nor metrics participates in an
authorization decision; a failed worker cannot extend revoked access.

## Configure a trusted deployment

First initialize the boundary and explicitly register its consumer in the
application scope (outside transactions). Registering again never resets
its checkpoint. Configure the same stable alias, boundary, connection and
consumer on all scheduler and queue hosts. The alias is a deployment-owned
opaque name, not a tenant ID, principal, credential or request argument.

```rust
use laravel_authority::{AuthorityServiceProvider, RevisionConsumer, RevisionWorkers};
use std::sync::Arc;

// authority and boundary come from trusted application configuration.
let consumer = RevisionConsumer::new(authority.clone(), boundary, "events", 45)?;
// In an application scope, provision consumer.register().await? first.
let mut workers = RevisionWorkers::default();
workers.add("events", consumer, 50)?;
let workers = Arc::new(workers);
let scheduler = workers.clone();
let provider = AuthorityServiceProvider::new(authority)
    .with_revision_workers(workers.clone());

let app = laravel::Application::configure()
    .with_providers(move |providers| { providers.add(provider); })
    .with_schedule(move |schedule, _| {
        scheduler.schedule(schedule, "events").expect("configured worker")
            .every_minute();
    })
    .create();
```

Configure a durable native queue connection (database or Redis), its tables
and failed-job storage in the host, plus a native listener for
`AuthorizationRevisionChanged`. Run the application's `schedule:run` each
minute and `queue:work <connection> --queue=authority` under supervision.
Do not use a sync/discard queue for production background delivery. The host
may select a different connection and queue via the returned schedule task.
The package does not start a daemon, enable schedules automatically, install
queue tables or change application-wide queue configuration.

The `authority.dispatch_revisions` job carries only the configured alias.
It resolves trusted configuration again on the worker; unknown aliases fail.
Each invocation claims at most the configured batch size (1..500), stops
on idle or busy, and acknowledges only after successful native dispatch.
Job timeout is 30 seconds; three attempts with 5 and 15 second backoffs.
Use a consumer lease longer than the job deadline (e.g. 45 seconds) and
listeners with bounded runtime. Failed jobs do not advance a failed
revision; the next scheduled batch can retry. A poison event blocks later
revisions by design; investigate and repair the listener, never skip the
checkpoint. Configure native failed-job retention, supervision and alerts.
Multiple queued jobs and multiple scheduler instances are safe under the
PostgreSQL owner-token lease, but may waste capacity. Prefer a single
scheduler or native scheduler coordination where available.

At-least-once delivery: listeners must be idempotent by exact boundary and
revision. Process death after a side effect but before acknowledgement can
cause replay. A queued listener's eventual completion is a separate
contract. The native relay refuses an ambient transaction before claiming
or dispatching (uses the public after-commit API as a harmless probe in
Laravel Rust 0.1.5). Raw listener/database errors are replaced by a fixed
queue delivery error; host listeners must also avoid leaking sensitive data
in their own logs.

## Observe workers

`workers.metrics()` returns aggregate process-local counters: completed,
failed, interrupted and in-flight batches; acknowledged revisions; idle,
busy and batch-limit outcomes; cumulative batch runtime. No boundary,
actor, resource, action or permission labels. Interrupted counts include
future cancellation/panic when Rust drops the guard; a killed process
cannot flush local observations. Counters reset on process restart and are
not exact durable totals; acknowledgements interrupted before local
observation may be missing. Export using the host's metrics system from
each actual worker process, not only the scheduler or web process.

`consumer.status().await?` reads the exact-boundary checkpoint, number of
pending revisions and active lease state directly from the PostgreSQL
writer without claiming or acknowledging. It is a trusted operational
interface, not a public endpoint. A missing consumer or invalid checkpoint
fails. Treat sustained backlog, failed/interrupted batches and long busy
periods as alerts. Keep any boundary-specific status in privileged operator
tools, not public metrics labels.

No Prometheus dependency, public dashboard, cross-process metrics exporter,
custom dead-letter service or configurable retry policy is included. Native
queue infrastructure owns failed jobs; the durable outbox remains the
source for recovery. For opt-in authorization/cache/SQL timing telemetry see OBSERVABILITY.md.
Operator access control and independent security review remain open.

## Validation

Run against a disposable cluster, never an application database:

```sh
scripts/test-postgres.sh cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact workers::native_revision_worker
```

The fixture exercises the native scheduler, serialized database job,
listener failure and retry, durable checkpoint, bounded batches, idle
state, aggregate metrics, and transaction rejection. Existing distributed
fixtures cover concurrent claims and crash/lease recovery.
