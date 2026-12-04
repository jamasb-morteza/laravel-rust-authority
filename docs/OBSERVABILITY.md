# Authorization and cache observability (AUTH-I09)

The package exposes an opt-in, bounded, in-process metrics collector.
It uses only fixed operation and event enums, never arbitrary labels,
identifiers, query strings, bound values, policies or error messages.
Telemetry is not used in policy evaluation, revision fencing, cache
validation, or any database transaction decision. Do not expose it to
untrusted callers; even aggregate traffic and access patterns are sensitive.

## Host configuration

```rust
use laravel_authority::{AuthorityMetrics, AuthorityServiceProvider, MetricEvent, MetricOperation};

let metrics = AuthorityMetrics::default();
// authority is the host's configured Authority.
let authority = authority.with_metrics(metrics.clone());
let provider = AuthorityServiceProvider::new(authority.clone());
// Register provider in the application and construct policies/stores
// from that Authority or Authority::current().await?.

// In a trusted exporter running in the same process:
let snapshot = metrics.snapshot();
let point = snapshot.operation(MetricOperation::PointSql);
let cache_hits = snapshot.event(MetricEvent::PlanHit);
```

Authority clones, request-specific audit clones and their policies/stores
share the same collector. Independent Authority instances have no metrics
unless explicitly configured; share the handle only within an intended
telemetry trust boundary. Existing instances/policies do not retroactively
acquire metrics. Disabled telemetry does not allocate a collector or start
a timer. No dependencies, middleware, tables, queue or server are added.

## Timings and outcomes

Each fixed operation exposes `succeeded`, `failed`, `interrupted`,
`in_flight` and cumulative `elapsed` (Duration). Timings are local elapsed
wall time including wait/driver/decoding where applicable; not PostgreSQL
server-side execution time. Results that are successful but return no rows
still count as successful SQL; failures in higher-level validation are
counted at the enclosing operation, when instrumented. Cancellation counts
when the future is dropped; a process kill loses in-memory observations.
No locks are held across an await and no exporter executes in the hot path.

| Operation | Exact scope |
|---|---|
| QueryBuild | Static low-level and versioned authorized query construction (includes writer revision lookup, plan cache and lowering for versioned queries) |
| RevisionRead | Versioned query writer metadata statement, even on a plan cache hit |
| PlanBind | Pure plan binding on local cache miss or poisoned-cache bypass |
| PointSql | Authoritative exists check |
| CountSql | Row-authorized count |
| BatchSql | One bounded batch query (empty input performs no SQL) |
| PageSql | Row-authorized ID page |
| FieldSql | Single-field read/page and shared redacted projection statement (including search projection) |
| SearchSql | Field-aware search count, IDs and aggregate statement |
| InspectorSql | Shared inspector/simulation statement |
| ManifestLoad | Dynamic schema load/validation/compilation |
| ManifestWriterSql | Manifest metadata/source/current permission catalog statements |
| ManifestCacheLoad | Shared cache read-through including bounded lock waits and writer fallback |
| RevisionMutation | Recorded root revision transaction, including fact/domain callback and commit/rollback |

These are nested measurements, not disjoint wall times. Do not add them
to calculate request duration. RevisionMutation includes trusted callbacks,
not a pure SQL duration or proof that a failed transaction could not have
committed during a lost acknowledgement. The scope excludes raw host SQL,
standalone bootstrap, individual statements inside mutation transactions,
internal lifecycle operations outside recorded transactions, and some
early validation paths. The package does not subscribe to global database
query logging or inspect raw SQL to classify operations.

PointAllowed/PointNotAllowed count actual successful Boolean results.
BatchAllowed/BatchNotAllowed count requested entries (duplicates included).
Missing, stale, cross-boundary and denied rows are indistinguishable as
NotAllowed. SQL errors are not denials; oversized/empty batches perform no
SQL. This is aggregate API-result telemetry, not a decision audit ledger.

## Cache counters

Local plans: PlanHit, PlanMiss, PlanEvicted and PlanCacheBypass. A miss
attempts a new bind; eviction is counted only if an entry is removed.
A poisoned mutex causes an uncached bind, never an authorization bypass.
Revision reads and final statement fences still execute on a cache hit.

Shared immutable manifests (distributed-cache feature):

- ManifestHit: returned digest-verified source, including a recheck after
  lock acquisition or contention.
- ManifestMiss: initial configured-cache lookup did not yield valid source.
  A recheck hit can coexist with a miss for the same load.
- ManifestInvalid: decoded string rejected by source bounds/digest.
- ManifestReadError: get error/timeout (including failed deserialization).
- ManifestLockBusy: another owner holds the fill lock.
- ManifestLockError, ManifestStoreError, ManifestWriteError,
  ManifestReleaseError: failed or timed-out corresponding operations.
- ManifestWriterLoad: authoritative source loader invocation after initial
  miss/store failure; includes ordinary cold fills, not just outages.

The read/digest/lock/write event counts can exceed the number of logical
loads. The writer header is always checked before trusting shared cache
content. An unavailable cache falls back exactly as before; no metric
can make an invalid source acceptable or authorize a stale revision.

## Export and privacy

Use MetricOperation::ALL and MetricEvent::ALL to enumerate the finite
categories; map variants to stable names in the host's preferred telemetry
backend. Export monotonically cumulative counters and elapsed seconds
from each actual process; use host infrastructure to handle restarts,
derive rates, and aggregate workers/nodes. Do not sum successive cumulative
snapshots from the same process. Snapshots are internally consistent
copies, but separate events/operations are updated independently.

No public endpoint, global collector, cross-process transport, arbitrary
labels or vendor-specific exporter is installed. Restrict exporter and
dashboard access; do not attach tenant, principal, object, permission,
query, cache key or error strings. Separate per-process revision worker
metrics and privileged writer backlog/lease status are documented in
REVISION-WORKERS.md. Distributed production export and performance
characterization remain host/release concerns.

## Validation

```sh
cargo test --locked -p authority-laravel --all-features --lib
scripts/test-postgres.sh cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact metrics::authorization_observability
scripts/test-distributed.sh
```

Tests use disposable services. The PostgreSQL fixture checks opt-out,
container/cloned collectors, exact operation/event counts, tenant isolation,
bounded batches, field/search/inspection statements, rollback, revocation
and SQL error propagation. The distributed fixture checks cold/hot loads,
tampered content, malformed cache data, lock contention, unavailable Redis
and publication fencing with telemetry enabled.
