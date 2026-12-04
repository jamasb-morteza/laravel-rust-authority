# Distributed authorization consistency (AUTH-G)

PostgreSQL is the authority for security facts, active policy version,
revision, identity lifecycle and statement-time grant expiry. Neither
Redis, a process-local cache, nor delivery of an asynchronous event is
a prerequisite for revocation. Never cache positive authorization
decisions or use Redis as a substitute for the authoritative writer.

## Committed reads and cache discipline

Ordinary Authority::query and VersionedPolicy::query use the named
PostgreSQL writer **outside** ambient application transactions. Every
versioned query includes a same-statement revision/version fence,
including field reads, search/aggregates and projection. An application
transaction using REPEATABLE READ must not cause these ordinary scopes
to observe old authorization state. Ordinary reads therefore do not
see uncommitted domain changes in the ambient transaction. Use the
dedicated protected mutation/proof APIs for transaction-bound operations,
not an ordinary read as a write permit. The application must configure
sufficient writer pool capacity for independent reads and avoid lock
cycles while holding host transactions.

The per-policy bounded process-local immutable-plan cache remains
keyed by complete verified context and authoritative revision; its
policy instance fixes version/resource/ability and configuration.
A bounded pure CPU bind on a cache miss runs within the existing
mutex, so concurrent calls cannot duplicate a bind for the same
resident key. No await or database I/O under this mutex. Poisoned
cache state falls back to fresh validation/binding. No distributed
final-decision or serialized predicate cache is used.

A statement started before revocation commits can legitimately finish
using its earlier statement snapshot; previously returned information
cannot be recalled. Later statements must use the authoritative current
snapshot. This is not a substitute for transaction-bound mutation
authorization. Host must keep security-relevant facts within supported
revisioned writes, route the named writer to one authoritative primary,
and ensure correct failover/restore fencing. Failover to an asynchronously
lagging writer or a restored older database is not made safe by Redis.

## Optional native Laravel distributed manifest cache

Enable the facade feature:

```toml
laravel-authority = { path = "../laravel-authority/crates/laravel-authority", features = ["distributed-cache"] }
```

This enables dynamic-policy, Laravel Rust's native Redis driver and
the optional sha2/Tokio time dependencies. It is not required for
ordinary authorization. Configure a named Laravel Cache store backed
by Redis (or another suitable native cache driver), a private deployment
namespace, TTL and a short per-cache-operation timeout.

```rust
use laravel_authority::ManifestCacheConfig;

let registry = authority.dynamic_schemas().with_manifest_cache(
    ManifestCacheConfig::new("authority_manifests", "production", 600, 50)?,
);
let policy = registry.load::<CustomObject>(
    boundary, "invoices", "read", 64,
).await?;
```

Cache configuration: store name max 128 ASCII alphanumeric/underscore/
hyphen characters, namespace max 63 same characters, TTL 1..86400
seconds, per-operation timeout 1..1000 ms. Native Laravel application
scope is required. Example host config for isolated Redis connections:

```rust
use laravel::config::{
    cache::{RedisStore, StoreConfig},
    redis::ConnectionConfig,
};

config.redis.add_connection(
    "authority_values",
    ConnectionConfig::new(&redis_url).database(0),
);
config.redis.add_connection(
    "authority_locks",
    ConnectionConfig::new(&redis_url).database(1),
);
config.cache.add_store(
    "authority_manifests",
    StoreConfig::Redis(
        RedisStore::new()
            .connection("authority_values")
            .lock_connection("authority_locks"),
    ),
);
```

Supply the URL through trusted host configuration/secret management;
use the appropriate network/authentication/TLS policy. No package-owned
Redis daemon or global flush. This is a read-through cache of immutable
manifest **source bytes**, not parsed plans, policy decisions, permissions,
relationships, grants, actor context or revision state.

1. Query the actual active release, exact backing contract and SHA-256
   digest computed from its UTF-8 manifest source on the PostgreSQL
   writer. If unavailable, fail closed; never use cache alone.
2. Build a key from cache ABI, deployment namespace, full authorization
   boundary, backing resource, logical object, version and digest.
3. Accept a cached string only if bounded (1..65536 bytes) and its
   locally computed SHA-256 matches the writer digest exactly.
4. On miss, attempt Laravel's native owner-token Atomic Lock with
   a five-second lease; after acquisition check the cache again.
   A contending worker briefly rechecks then falls back to the writer
   rather than waiting indefinitely. Cache reads, locks, writes and
   release are individually time-bounded. Error, invalid encoding or
   poisoned content is treated as a miss, never as authority.
5. The authoritative fallback reads the exact current version and
   verifies the digest. A successful loader can populate the cache with
   the same immutable bytes; release only its own lock. Cancellation
   or failed release is recovered by the finite lease. Late fills of
   identical immutable bytes are harmless. Every load still reparses
   and validates the source and resolves the permission catalog on
   the writer. Old loaded policies fail existing version fences.

No eager cache eviction is required for correctness: changed releases
and sources have distinct keys, with TTL cleanup. Digest verification
detects corrupted or replaced source but is not encryption: the Redis
store contains sensitive internal policy logic. Restrict its readers,
writers, value sizes and memory use. A cache outage falls back to
PostgreSQL, and a writer outage fails closed even with a warm cache.
A hit can reduce source bytes returned by PostgreSQL; it still reads
authoritative metadata and computes the digest on the writer and
parses locally. Cold misses add work; no performance gain is claimed
without workload measurements. Distributed serialized compiled plans,
per-request memo, stronger stampede coalescing and metrics remain open.

## Durable transactional outbox and consumer lease

Every committed authorization revision already has a durable audit
envelope written with its facts and policy publication in the same
transaction. The new authority_revision_consumers table holds independent
checkpoint and finite lease state per boundary/consumer key. It is not
an authorization fact; checkpoint progress does not increment a security
revision or emit another outbox event. There is one event feed, not a
second copy of the audit envelopes.

```rust
use laravel_authority::{Delivery, RevisionConsumer};

let consumer = RevisionConsumer::new(
    authority.clone(), boundary, "cache_invalidation", 30,
)?;
consumer.register().await?;

// Run in a trusted worker, outside all host transactions.
match consumer.deliver_next(async |event| {
    // Must be idempotent by event.boundary_key + event.revision.
    invalidate_local_hints(event).await
}).await? {
    Delivery::Delivered(revision) => { /* progress committed */ }
    Delivery::Busy => { /* retry with backoff */ }
    Delivery::Idle => { /* poll later */ }
}
```

register is idempotent and never resets an existing checkpoint; initial
cursor -1 includes boundary initialization (revision zero). Consumer
names follow lowercase ASCII [a-z][a-z0-9_]*, max 63; leases 1..300 seconds.
checkpoint returns durable last acknowledged revision. One invocation
claims only the exact next committed revision via an atomic PostgreSQL
UPDATE. The database supplies a random owner UUID and expiry from its
clock. A live lease cannot be replaced. The handler runs outside the
claim transaction and receives only boundary, revision, version and
action. It must not depend on uncommitted host writes or handle arbitrary
external effects without idempotency.

After handler success, compare-and-set acknowledgement requires the
same token, previous cursor and unexpired lease. A stale/late owner
cannot acknowledge after a takeover. An error attempts owner-only
release without advancing the cursor; cancellation/process crash or
failed release allows takeover after expiry. A missing event cannot be
silently skipped. Concurrent workers of the same group coordinate;
different groups replay independently. The native dispatch_next helper
dispatches the minimal typed Laravel event, with the same acknowledgement
contract. **Call outside ALL ambient database transactions**, because
Laravel may defer event listeners to commit. Native deferred or queued
listeners need their own durable idempotency/delivery contract; this
worker does not claim their ultimate completion. Host owns scheduling,
backoff, lease duration, handler deadlines and event-consumer access.

At-least-once delivery is deliberate. Handler side effects may succeed
before an acknowledgement fails; an expired owner may still be running.
Use a transactional idempotency key/outbox at the downstream sink and
monotonic revision processing. This is not exactly-once execution, a
long-running lease renewal service or a distributed security lock for
domain mutations. Security mutations use the existing PostgreSQL
revision transaction.

## Validation

scripts/test-postgres.sh creates a disposable PostgreSQL cluster.
scripts/test-distributed.sh also starts its own authenticated local
Redis server on a disposable port and runs the same integration suite
with distributed-cache enabled. It never uses an existing app Redis
or PostgreSQL service. The integration parent launches independent OS
worker processes against the same disposable writer to exercise a
committed revocation while the parent holds an older REPEATABLE READ
snapshot, and process termination after claim before acknowledgement.
Also exercise two concurrent consumer workers, stale lease owner,
retry after handler failure, restart checkpoint, independent groups,
cache miss/hit, digest mismatch, malformed value, lock contention,
unavailable Redis and policy publication while old scopes exist.

Native queue/scheduler integration and aggregate worker metrics are
available (REVISION-WORKERS.md). Remaining: configurable backoff/custom
dead-letter, production telemetry export/aggregation (see OBSERVABILITY.md), explicit retention/compaction
policy, cross-machine/failover and multi-process load/stampede benchmarks,
distributed compiled artifacts and independent security review.


The subsequent bounded stress and real service restart fixture is
documented in DISTRIBUTED-BENCHMARK.md. It validates the initial
local failure-recovery contract without claiming multi-host failover
or release-scale capacity. The manifest cache remains opt-in.
