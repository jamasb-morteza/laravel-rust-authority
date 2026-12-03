# ADR 0005: Tenant-scoped RBAC and direct permissions

Historical design record: tenant-only storage/API details are superseded by ADR 0011.

Accepted for the first Phase E slice. Keep RBAC and direct permission state in
PostgreSQL and lower it into the same validated authorization predicate used by
static ABAC rules. Do not fetch role IDs in Rust and post-filter resource rows.

A resource declares a stable authorization namespace (default: its table name).
A validated PermissionCatalog maps each typed Ability to one immutable,
lowercase dotted permission key. A tenant provisions that catalog before it
can assign permissions. Keys must never be reused for different semantics.

The schema contains tenant-scoped roles, tenant-scoped permission catalog
entries, role-permission assignments, principal-role assignments and direct
principal permissions. Every relationship has tenant-qualified composite
foreign keys. Principal and tenant identifiers use type-tagged canonical keys
so bigint and UUID values cannot collide. Role IDs are internal BIGINTs.

Role permissions grant Allow. Direct principal permissions may Allow or Deny.
A direct Deny and a static policy Deny override all allow paths. Static ABAC
allows, direct allows and role-derived allows are OR-combined. Mandatory
constraints and the tenant boundary remain AND-combined and cannot be bypassed.

The native SQL compiler uses correlated EXISTS subqueries, not an N+1 role
lookup. Permission checks include tenant, principal, resource namespace and
permission key. Direct denies are checked independently of role-derived
allows. Database errors fail closed.

All store mutations run through RevisionStore::mutate, so role changes,
assignments, direct permissions and permission provisioning increment the
tenant revision in the same transaction. Old scopes become empty after a
committed mutation. Failed cross-tenant operations roll back their revision
increment. The host still authenticates the administrator and verifies target
principal membership before using RbacStore; this package cannot query an
application-specific membership schema.

Not included: role hierarchy, inherited permissions, resource-instance grants,
relationship tuples, delegation, expiration, separation of duties, role
conditions, role discovery UI, audit events, RLS or distributed invalidation.
