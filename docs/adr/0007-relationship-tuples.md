# ADR 0007: Explicit bounded userset relationships

Historical design record: tenant-only storage/API details are superseded by ADR 0011.

Accepted for the initial ReBAC slice. Use a tenant-scoped direct principal
tuple and explicit userset-to-userset implication edges. A node is a resource
namespace, native bigint/UUID identifier, and relation. Keep the graph a DAG
with at most 16 implication edges per path. Maintain closure transactionally
under the same tenant revision lock as RBAC. Additions extend closure;
removals rebuild it from direct edges. No principal membership is materialized
in closure: queries check the direct principal tuples at statement time.

Opt in through one static relation mapping per ability; provision the
permission catalog. The relational compiler adds direct/inherited EXISTS
as an alternative Allow path and retains all required constraints and
explicit denies. Native resource ID correlation avoids string casts on
business rows. No recursive traversal on the read hot path.

Tradeoffs: derived graph size can grow quadratically and removal rebuilds
a tenant graph. Benchmarks and capacity bounds remain open. No dynamic
relation schema or arbitrary relation expressions yet. ObjectRef is a
tenant-tagged reference, not an ownership proof. Host must verify endpoints,
principal membership, edge semantics and lifecycle cleanup. No ID reuse
without cleanup. Direct SQL writes bypass invariants and are unsupported.
