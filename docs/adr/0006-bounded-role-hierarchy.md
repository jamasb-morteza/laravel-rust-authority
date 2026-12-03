# ADR 0006: Bounded DAG role hierarchy

Historical design record: tenant-only storage/API details are superseded by ADR 0011.

Accepted for the initial role-inheritance slice.

## Semantics

A directed edge A -> B means role A inherits all Allow permissions from role
B. A principal assigned A receives A's permissions plus those of every
transitively reachable role. A role can inherit from multiple roles; diamond
graphs are valid. Role-derived Deny is not introduced. Direct Deny and static
policy Deny retain precedence over every Allow path.

## Graph and bounds

The graph must be a directed acyclic graph. The maximum path length is 16
edges. Self-inheritance, cycles and edges that would create a path longer than
16 are rejected. The tenant revision row is updated first in every mutation,
serializing package writes for one tenant. Validation and edge/closure changes
run in the same transaction, so concurrent package mutations cannot both
validate against the same stale graph.

## Storage

authority_role_inheritance stores direct edges. authority_role_closure stores
one row for each reachable ancestor/descendant pair, including a depth-zero
self row. It records minimum and maximum path lengths, allowing incremental
closure updates when an edge is added.

Adding A -> B combines every ancestor of A with every descendant of B. Removing
an edge or deleting a role rebuilds the tenant closure from remaining direct
edges. The rebuild uses bounded recursive CTEs, detects cycles and depth
violations, and commits atomically with the mutation. Existing roles receive
self rows in migration 000004.

## Authorization query

The SQL compiler joins principal-assigned roles to closure descendants and
role permissions using correlated EXISTS. The request hot path performs no
recursive graph traversal, N+1 queries or in-memory resource filtering.
Tenant keys are included in every relation.

## Consequences and limits

- Multiple inheritance and diamonds are supported.
- Closure reads are fast and predictable; writes are more expensive.
- Removal can rebuild closure for the tenant, so large-graph write benchmarks
  remain required.
- Direct database writes that bypass RbacStore are privileged and unsupported.
  A subsequent rebuild detects corrupt cycles/depth, but normal reads assume
  package-managed closure consistency.
- ReBAC, resource-instance grants, delegation, expiry, separation of duties,
  audit history, distributed invalidation and RLS remain separate work.
