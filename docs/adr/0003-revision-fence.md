# ADR 0003: Authoritative revision fencing

Historical design record: tenant-only storage/API details are superseded by ADR 0011.
Do not use cached final allow decisions or TTL as revocation controls. Cache
only immutable context-bound plans. Native Laravel writer query reads current
revision, then checks the exact same version/revision within every SQL query.
Use Laravel native transaction to atomically increment tenant revision and
modify authoritative business state. Initial contract is READ COMMITTED at
statement snapshot. Long transactions and side effects require separate
mutation consistency guarantees. Use fixed version per static policy/schema
release; changed release needs a strictly newer version. FIFO cache uses Rust
Mutex + Arc with bounded capacity and safe cache-loss behavior. Native Laravel
distributed cache/outbox and production concurrency tests are still pending.
