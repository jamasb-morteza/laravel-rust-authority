# ADR 0008: Resource-instance grants

Historical design record: tenant-only storage/API details are superseded by ADR 0011.

Accept initial opt-in GBAC through Permission::with_grants. A grant has a
tenant-qualified permission ID, typed resource ID, direct principal or
userset, Allow/Deny effect and half-open validity window. Independent grant
identities allow overlapping assignments and precise revocation. Revocation
is irreversible; no update or reactivation API. Userset membership uses
the existing ReBAC tuples and closure. There is no implicit delegation.

Lower Allow and Deny into the same validated PermissionCheck and native
correlated EXISTS compiler. Deny beats all allow models for the matching
object. Tenant and mandatory constraints cannot be bypassed. Use the fixed
PostgreSQL statement_timestamp() expression so activation and expiry are
observed by later statements even when the immutable plan is cached.
Expiration of Deny can restore an alternate allow path. Database wall clock
and writer snapshot are trusted; no durable proof for subsequent mutation.

Issue and revoke under RevisionStore::mutate. The host verifies domain
ownership, principal membership, allowed usersets and administrative
privilege. The database protects the tenant/permission relationship, not
arbitrary host entities. IDs must not be reused without cleanup.

Limits: no issuer/parent provenance, delegated administration, per-grant
attribute predicates, audit event stream, purge tooling or graph-scale
performance guarantee. These require additional phases.
