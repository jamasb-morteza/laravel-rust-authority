# ADR 0010: Tenancy is optional; authorization boundaries are explicit

Status: accepted architectural requirement; implementation pending.
Date: 2026-12-03

This decision supersedes mandatory tenancy as a general package requirement
in ADR 0002 and the tenant-only identity/storage assumptions in ADR 0009.
The earlier implementations and their tenant isolation guarantees remain
unchanged until the coordinated migration is complete.

## Required behavior

Authority is a general-purpose authorization package, not a tenancy
framework. Every authorization model must work in an ordinary application
without a tenant model, tenant_id column, tenant provisioning, tenancy
middleware or a dummy tenant supplied by application code. Standalone
operation is a first-class mode, not a tenant emulation API.

Tenancy is an optional integration. Hosts may enable tenancy and provide a
trusted adapter to resolve the current tenant, verify membership and map
resource ownership and storage/connection routing. The package does not
create tenants, select tenants from untrusted input or impose a tenancy
framework. Support for specific tenancy providers must be verified against
their real APIs before claiming compatibility.

Distinguish these concepts:
- Security identity: stable registered entity type and typed ID, qualified
  by its trusted identity namespace. Tenant qualification is required where
  the host IDs are tenant-local; globally shared identities may be supported
  only under an explicit verified host contract.
- Isolation boundary: standalone application boundary, or an explicitly
  resolved tenant boundary when tenancy is enabled. Every operation must
  have a known boundary. A standalone boundary is internal infrastructure,
  not a business tenant or an unrestricted superuser.
- Authorization scope: optional narrower organizational, workspace, project,
  object or custom context. Scope does not replace tenant isolation when
  tenancy is enabled. Scope containment and inheritance require explicit
  validated policies; no implicit global-to-local or local-to-global rights.
- Actor, effective principal and resource: independent concepts governed by
  ADR 0009, not interchangeable with tenant or scope.

Mode is trusted application configuration. Missing/invalid tenant context in
a tenancy-enabled application must deny or return an authorization error;
it must never fall back to standalone mode. Missing tenant columns must not
be silently interpreted as shared resources. Tenant-owned and explicitly
shared resources require distinct validated mappings. Cross-boundary
delegation, role inheritance, usersets and grants are denied by default.
Any future shared/global policy capability must have an explicit security
contract; it must not bypass isolation.

## Storage, compiler and cache requirements

Use an explicit internal boundary discriminator and non-null canonical
boundary key (or internal boundary ID) in authorization metadata. A
standalone application can use one package-managed boundary, with no host
tenant model or fake tenant ID. Do not rely on SQL NULL equality or nullable
unique keys to represent standalone operation. Keep native bigint/UUID
resource ID correlation and tenant-qualified FKs for tenant mode, generalized
to boundary-qualified FKs. Final schema and APIs are implementation decisions,
not claims about the existing adapter.

Replace the mandatory Resource::Tenant/TENANT_FIELD contract with validated
resource boundary mappings that permit standalone resources without any
tenant column. The compiler always applies the configured isolation
predicate: for standalone resources, no invented tenant column comparison;
for tenant-owned resources, verified ownership filtering is mandatory.
The same validated IR must govern individual checks and row scopes.

Role assignments, direct permissions, ABAC, ReBAC, GBAC, delegation,
field/action/target policies, organizational scopes, RLS, audit and
simulation must share this boundary contract. Revisions, cached plans and
distributed invalidation must include application/storage namespace, mode,
boundary, full polymorphic identity and other bound context dimensions.
Neither identical IDs nor identical tenant keys across applications may
cause cache or database leakage. Preserve explicit Deny and default deny.

Expose trusted integration contracts for context resolution and persistence
routing. Begin with standalone and shared-database tenancy; separately
validate schema/database-per-tenant routing, connection and transaction
isolation before advertising support for those deployment topologies.
A statement-level revision fence must use the same authoritative storage
and transaction boundary as the authorization facts. Never switch to a
different connection or stale replica implicitly.

## Migration and sequencing

AUTH-B10 and AUTH-B09 are joint P0 prerequisites for AUTH-E08 delegation.
Design the boundary and identity contracts together before finalizing the
polymorphic registry schema; avoid implementing another tenant-only API.
Keep historical migrations 000001-000006 immutable. Forward migrations must
preserve existing tenant IDs, facts, policy versions and revision semantics
under explicit verified mapping. Do not silently flatten existing tenants
into standalone storage, reinterpret legacy principal namespaces, or change
mode while incompatible readers/writers are active. Require an explicit
coordinated cutover and validation; ambiguous mappings fail closed.

## Acceptance

- Standalone application with actual resource tables lacking tenant_id:
  provisioning, RBAC, direct Allow/Deny, ABAC, ReBAC, GBAC, row scopes,
  pagination, revisions and revocation work without any tenant API.
- Same package and authorization semantics with a trusted tenancy adapter:
  two tenants with identical local entity/resource IDs, no cross-boundary
  grants or graph traversal, and correct SQL row filtering.
- Missing, invalid, stale or spoofed tenant/actor context in tenant mode
  fails closed; standalone is never a fallback. Explicitly shared/global
  resources are rejected unless a validated policy contract supports them.
- Independent custom scopes do not weaken the configured tenant boundary;
  ambiguous or mismatched scope context is denied.
- Cache keys, revision fences, mutations and migration rollback isolate modes,
  applications/storage namespaces, boundaries and polymorphic principals.
- Real PostgreSQL equivalence and compile-fail tests; verified native
  Laravel adapter contracts. Tenancy provider/topology claims require
  provider-specific integration tests.
