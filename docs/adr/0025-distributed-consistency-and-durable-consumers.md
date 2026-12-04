# ADR 0025 — Authoritative writer, optional manifest cache and durable consumers

Accept a conservative distributed consistency slice. Ordinary authorization
reads use the named current PostgreSQL writer outside ambient transactions;
a repeatable-read host snapshot must not hide another process's committed
revocation. Existing explicit protected mutation/proof transactions remain
unchanged. Coalesce pure bounded plan binding under the local cache mutex;
never await with the mutex held.

Optional shared native Laravel Redis cache only stores immutable manifest
source. Read authoritative active version, storage contract and SHA-256
digest first. Content-address keys include exact deployment/boundary/
resource/object/release. Verify digest locally, reparse and validate.
Use native owner-token atomic fill locks, finite lease and bounded cache
operations; miss, corrupt content, contention or outage falls back to the
writer. No positive decision or revision trust in Redis; no cache-only
authorization, no automatic Redis flush.

Reuse transactional audit envelopes as one durable revision outbox.
Canonical audit migration includes consumer checkpoint and owner/expiry
lease; no legacy migration. Atomic PostgreSQL claim of next revision,
handler outside the claim transaction, owner/cursor/expiry-fenced ack.
At-least-once, idempotent handlers, crash recovery by expiry, no
authorization dependence on asynchronous delivery. Host schedules
retries and workers. Actual process and disposable Redis/PostgreSQL
tests; no failover/load or exactly-once claim. See DISTRIBUTED-CONSISTENCY.md.
