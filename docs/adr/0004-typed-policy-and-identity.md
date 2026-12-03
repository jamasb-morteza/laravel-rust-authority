# ADR 0004: Typed static DSL and generic identifier representations

Historical design record: tenant-only storage/API details are superseded by ADR 0011.

Accepted, experimental. Laravel 0.1.5 supports native bigint/UUID binding and
decoding, grouped query conditions, comparison operators and pluck. Rust
associated types and resource-branded builders prevent mismatched abilities,
fields and identifiers; runtime schema validation prevents incorrect mapping.
Use the uuid crate already present in the framework dependency graph; no
framework dependency in the core. Closed representations avoid arbitrary
conversion/ordering semantics. Direct custom IDs and SQL text collation
semantics are deferred until equivalence is verified.

Validate all rules before binding. Bind only the requested ability; normalize
after collecting required attributes so missing fields never become allowed.
Required constraints can restrict but never grant. Explanations use internal
reason codes. Persisted decisions remain native SQL.

Use canonical type-tagged revision keys with binary collation rather than
overloading a bigint column or hashing UUIDs. Forward migration retains
existing revision state. Coordinated deployment required; older adapter
fails closed on renamed column. No business resource IDs are converted to text.
The simple cache remains per-policy-instance, with typed context values.
