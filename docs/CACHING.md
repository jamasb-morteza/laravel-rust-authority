# Cache and revisions

One VersionedPolicy instance owns one immutable rule/catalog/resource/ability
and policy version, plus a bounded FIFO Mutex<VecDeque> cache (1..4096).
Keys contain complete actor and effective principal EntityIdentity (including
application/storage/boundary/type/native ID) and authoritative revision.
Authority binds one named PostgreSQL connection and immutable registry.
No decisions, membership proofs or time values are cached.

A query reads policy_version/revision from the writer. It refuses unavailable
or mismatched version state. The same SQL statement fences all reads with
boundary/version/revision and registered actor eligibility; cache hits do not
skip fences. Mutations update the revision and facts through the same
transaction handle. Error rolls both back. Old scopes under READ COMMITTED
return no rows after committed mutation; older transaction snapshots can
retain old state. A poisoned cache recompiles instead of using stale results.
No authority across requests from a retained context; host verifies it fresh.

Grant validity uses statement_timestamp() live in SQL; expiry/activation
does not require revision or scheduler. Monotonic policy publication covers
the complete trusted policy/catalog/schema/registry semantics; never reuse a
version for changed rules. Host ensures connection and storage alias stability.

Request memo, distributed cache, durable outbox, native atomic locks,
single-flight, multi-process and failure/stress gates are pending. No TTL or
cache invalidation promise replaces an authoritative database fence.


Verified context evidence (generation, expiry, authentication method) belongs
to the immutable plan cache key alongside actor/boundary and revision.
Each executed native query independently checks current actor state and
generation and statement-time expiry. Old contexts remain invalid after
resumption, even with a fresh policy binding. No asynchronous dependency.
