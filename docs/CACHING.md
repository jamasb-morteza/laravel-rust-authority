# Caching and revision fencing

Implemented: a bounded, process-local FIFO cache of immutable compiled predicates
in a VersionedPolicy instance. The instance is scoped to one resource type,
ability, application, static policy/schema release and compiler version. Keys
include typed tenant, typed principal and authoritative revision. Capacity 1..4096; no final
decision cache, no secret keys, no async lock held across a database operation.

The new adapter uses canonical type-tagged revision keys, so a bigint tenant
and UUID tenant with similar numeric content remain distinct.
The full immutable policy is validated when VersionedPolicy is constructed.

Each query reads the tenant's version/revision from the writer and adds a
same-statement EXISTS fence. A missing/mismatched version errors; a previously
constructed query with an obsolete revision returns no rows. Cache loss or
poisoning recompiles. A cache entry cannot grant independently of the database.

RevisionStore::mutate serializes revisions through a row update and runs the
trusted host's authorization-state mutation on the same connection/transaction.
Errors roll back both. Publication is monotonic. For rollback publish a new
version. Static rule and schema releases must never reuse a policy version.
The host must authenticate, verify current membership and authorize the admin
operation before calling this infrastructure API. It must route every relevant
mutation through the same revision contract.

Consistency: PostgreSQL READ COMMITTED, on the authoritative writer, at the
statement snapshot. Long REPEATABLE READ transactions may see an older snapshot;
do not use a read authorization result as a durable proof for a mutation or
external effect. Locking/transaction-bound mutation API is a future gate.
Unversioned query() is a restricted static-only primitive, not a revocation-safe
API. No query scopes may be reused across unrelated requests/principals.

Planned: L0 request memoization, native Laravel L2 cache/Redis, distributed
invalidation/outbox, TTL, single-flight, metrics, authoritative membership
adapter, concurrency/failure tests. Local cache lookup is linear and unbenchmarked.

The new core identity/boundary keys are not yet used by VersionedPolicy.
AUTH-B09/B10 must replace scalar tenant/principal cache keys with full
boundary, actor/effective identity and other bound context dimensions.
Public unversioned query now rejects permission-bound plans. Native
revision/publish UPDATEs execute through the same transaction handle,
and compiler subqueries use the selected connection. No claim of
multi-storage cache/connection isolation until the new adapter tests pass.
