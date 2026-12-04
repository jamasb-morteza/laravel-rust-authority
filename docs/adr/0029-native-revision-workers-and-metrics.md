# ADR 0029 — Native revision workers and aggregate metrics

Use Laravel Rust's native job registration, scheduler and queue runtime
rather than creating a parallel scheduler, queue store or daemon.
Explicit host configuration maps an opaque job alias to a trusted
boundary and durable consumer. A job never accepts boundary/tenant
identity or arbitrary permission arguments from the queue payload.

Keep the existing PostgreSQL owner-token lease, exact-next revision
claim and compare-and-set checkpoint as the delivery authority. Never
skip a failed revision or extend a revoked permission because a worker
is unavailable. Retry with fixed bounded native job defaults; subsequent
schedules can recover expired claims. Listeners are idempotent and
at-least-once. A queued listener's eventual completion is a separate
contract. Reject ambient transactions on the native relay using a
harmless public after-commit probe; avoid private framework APIs.

Expose process-local, low-cardinality aggregate counters and runtime,
including cancellation via a drop guard. No raw identifiers, policy
contents or listener error messages in worker metrics or returned job
errors. Read exact-boundary backlog/lease separately from the writer for
privileged operators. No custom metrics backend, global aggregation or
new dependency. Host configures queue storage, supervision, failed-job
retention and telemetry export. See REVISION-WORKERS.md.
