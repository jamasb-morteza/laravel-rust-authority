# Security
Experimental; do not use as sole production protection. Host is responsible for
trusted context and schema mapping. No raw policy SQL, no fail-open, no global
admin bypass. Row scopes are not mutation proofs. Audit before deploying.

The revision store is trusted host infrastructure, not an administrative
authorization API. Membership and admin rights must be verified by the host;
all security-relevant mutations must increment the appropriate revision
in the same transaction. No stale-policy guarantee for unversioned scopes.
Read authorization is not mutation authorization. Versioned scopes use writer
statement snapshots, not global real-time revocation or durable proofs.
Independent review, concurrency, distributed failure, dynamic schemas,
delegation, field authorization and RLS verification remain mandatory.


## RBAC and direct permission administration

RbacStore is a privileged infrastructure API, not an authorization endpoint.
The host must authenticate and authorize every administrator operation and
verify the target principal's current tenant membership before assigning
roles or direct permissions. The package is intentionally independent of
the host's user/membership schema and cannot perform that check itself.

Tenant-qualified composite foreign keys constrain roles, permission catalog
entries, role assignments, role-permission links and direct permissions.
The resource query independently binds the verified tenant and principal
keys in correlated EXISTS predicates. Role IDs alone are not authorization
credentials. Do not trust a role ID or permission key supplied by a client.

The permission catalog is immutable application configuration. Permission
keys must not be reused for changed semantics. Role grants provide Allow only;
direct Deny and static policy Deny override all allow paths. All RbacStore
mutations run through the tenant revision transaction. Failed operations
roll back both data and revision. The row-only Rust evaluator cannot resolve
database permission state and returns Indeterminate for unresolved permission
nodes; persisted checks must use the SQL-lowered VersionedPolicy.

Role hierarchy uses tenant-serialized cycle/depth validation and a
tenant-scoped closure table. Cycles are rejected, maximum path depth is 16,
and edge removal/role deletion rebuild closure transactionally. Authorization
queries consume closure through correlated EXISTS; they do not recursively
traverse untrusted graphs at request time. Direct database writes that bypass
RbacStore can still corrupt the graph; the bounded rebuild detects cycles and
over-depth paths and fails the mutation closed.

Declarative relationship schemas, delegated grants, expiry cleanup,
separation of duties, audit history, RLS, multi-process stress tests and
independent security review remain outstanding. This implementation is not
production ready.

## ReBAC trust boundary

ObjectRef carries a tenant and typed ID; mismatching endpoint tenants are
rejected before writes. This is not a trusted attestation of membership or
domain ownership. Host code must authorize relationship administration,
verify principal membership, validate both endpoints and allowed relation
semantics, reserve unique stable namespaces, and prevent stale-ID reuse.
No declarative relation type registry or automatic lifecycle hook exists yet.
The database tenant foreign key and query predicates isolate stored tuples;
they cannot validate arbitrary host object tables. Direct SQL writes bypass
closure invariants and are unsupported. All implication edits serialize
through the revision lock. Closure rebuild may be expensive for large
tenants; no production graph capacity or performance claim is made.

## GBAC trust and time

GrantStore is a privileged host API, not an authorization endpoint. Typed
resource IDs and tenant-bound usersets do not prove existence or ownership.
Host checks must cover issuer authority, target ownership, recipient
membership, allowed relation semantics and object lifecycle. Grant-enabled
catalog mappings are part of the immutable policy version; do not disable
grants without treating existing Deny records and policy publication as a
security-sensitive change. Grant Allow never bypasses mandatory constraints
or explicit Deny. Expired Deny may restore access via another Allow.
Time is evaluated by PostgreSQL per statement; synchronize database time.
No durable proof for a later mutation, automatic purge, provenance,
delegation, independent security review or production-scale benchmark yet.


## Polymorphic principal requirement (P0, not implemented)

Do not mix entity types in the existing unqualified principal namespace:
User(42) and Contact(42) could collide. AUTH-B09 requires registered stable
entity types, validated ID kinds, complete identity equality, explicit
actor/effective-principal verification, eligibility-aware role inheritance,
and type-aware cache/audit/mutation paths. Authentication alone never
authorizes assuming another entity. Legacy records need a verified
namespace mapping; ambiguous migrations must fail closed. No delegation
before cross-model identity integration/security tests pass. See ADR 0009.


## Optional tenancy requirement (P0, not implemented)

Standalone use must not require a tenant model or fake tenant ID. Mode and
boundary resolution are trusted configuration. A tenancy-enabled request
without verified current tenant context fails closed, never falls back
to standalone. Tenant-owned resource mappings must prove ownership;
optional custom scopes cannot replace isolation. Cache, graph, grant,
audit and revision keys use the complete boundary and identity. Changing
mode/storage mapping requires coordinated validation and migration, never
silent flattening of existing tenants. See ADR 0010 and AUTH-B10.

## Retrospective hardening

Permission-enabled legacy plans now require the versioned query path,
even if normalization eliminated permission predicates. A missing
provisioned catalog entry for a mapped ability is fail-closed in SQL,
including against a matching static allow. Revision and policy version
updates use the exact native transaction handle; nested SQL lowering
uses the supplied connection. Absent graph validation probe results
abort the mutation. These fixes retain existing tenancy behavior; they
do not enable multi-entity or standalone authorization yet. See the
identity/boundary review for outstanding P0 findings.
