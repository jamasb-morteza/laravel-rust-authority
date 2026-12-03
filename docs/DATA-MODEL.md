# Data model
Application owns users, tenant membership and business resources. Resources
declare ID/tenant/principal representations (BIGINT or UUID), with boolean,
BIGINT and UUID attributes. Resource identifiers must be unique and stable
within the tenant. Native database schema must match trusted descriptors.
The application continues to own users, tenant membership and business
resources. The package now owns tenant-scoped roles, permission catalog
entries, role assignments, role-permission links, direct principal
permissions, and relationship tuples with derived closure. Resource grants are now also stored by the package. Policy schemas and outbox remain planned. No duplicate domain tables required.

## Implemented PostgreSQL migrations
Migration 000001 creates authority_tenant_revisions (tenant_id BIGINT PRIMARY
KEY, policy_version BIGINT > 0, revision BIGINT >= 0).
Migration 000002 converts the existing key into TEXT COLLATE "C", prefixes
existing values with i64:, renames it to tenant_key and adds a format CHECK.
UUIDs use canonical lowercase uuid: keys. These disjoint formats avoid
collisions between representations; business columns remain native BIGINT/UUID.
Existing policy versions and revisions are preserved. The database CHECK
enforces format; only the trusted host API generates keys from valid i64/UUID.
Tenant rows must be explicitly provisioned by trusted host code.

Upgrade requires downtime for older processes: migration renames a column
used by the old adapter, and PostgreSQL may take an exclusive lock during
the conversion. No backward-compatible rolling deployment is claimed.
Forward migration and pre-existing revision preservation verified in the
local PostgreSQL 18.7 fixture.

Migration 000003 creates:
- authority_roles: tenant-qualified role key and internal BIGINT identity.
- authority_permissions: tenant/resource namespace/stable permission key.
- authority_role_permissions: tenant-qualified role-to-permission links.
- authority_principal_roles: tenant-qualified typed principal-to-role links.
- authority_principal_permissions: direct principal permission with effect
  1=Allow or 2=Deny.

Composite foreign keys include tenant_key on both sides. A role or permission
cannot be linked across tenants even if an application supplies a foreign
role ID. Principal keys are canonical i64:/uuid: strings. Indexes support
principal-to-role, role-to-permission and direct-permission EXISTS queries.
Permission keys are provisioned from a validated immutable Rust
PermissionCatalog and must never be reused for different semantics.

Role permissions grant Allow only. Direct permissions can Allow or Deny;
direct Deny overrides role and static Allow. The permission compiler uses
correlated EXISTS, with tenant/principal/resource/key predicates, in the same
resource SQL statement. All RbacStore writes use RevisionStore::mutate.
RbacStore cannot validate membership in the host's user table; the host must
authorize administrators and verify target membership.

Migration 000004 creates:
- authority_role_inheritance: direct DAG edges. The left role inherits
  permissions from the right role. Composite tenant-qualified FKs and a
  no-self-edge constraint prevent cross-tenant and trivial self links.
- authority_role_closure: transitive ancestor/descendant pairs with minimum
  and maximum path depths. Self rows have depth zero. The schema enforces
  maximum depth 16 and both role references are tenant-qualified FKs.

Role hierarchy is a DAG with multiple inheritance and diamond support. A
cycle is rejected before edge insertion. Depth validation combines the
maximum path to the inheriting role, the new edge and the maximum path from
the inherited role. The tenant revision row serializes package mutations,
so two concurrent hierarchy writes cannot independently pass validation and
create a cycle. Additions update closure incrementally; edge removal and role
deletion rebuild it from direct edges. The rebuild CTE is capped at depth 17
and rejects cycles or paths exceeding 16 before commit.

Permission checks join assigned roles to their transitive descendants through
the closure table in a correlated EXISTS subquery. No recursive CTE is needed
on the resource authorization hot path. Delegation, separation of duties and audit history remain unimplemented. Upgrade requires migrations 000001 through 000004 in
order; migration 000004 backfills self-closure rows for existing roles.

Migration 000005 adds authority_relationship_tuples (direct principal or
userset subject, relation, object) and authority_relationship_closure
(source userset, target userset, min/max depth). Both reference tenant
revisions. Native bigint/UUID columns have exactly-one checks and generated
canonical keys; unique constraints use NULLS NOT DISTINCT. Indexes support
target correlation and source lookup. Only userset implication edges enter
closure; principal tuples are read authoritatively at query time.

All graph changes use the tenant revision lock. Additions incrementally
extend closure; removals rebuild it with cycle detection and bounded depth.
There are no foreign keys into arbitrary host domain objects. Host code must
validate object existence/tenant ownership and clean up tuples when deleting
objects or principals. Closure tables assume package-managed writes.

Migration 000006 creates authority_resource_grants with an identity GrantId,
tenant-qualified permission foreign key, exactly one native resource ID
(bigint or UUID), typed subject key and optional userset relation, Allow/Deny
effect, finite starts_at, optional finite expires_at, created_at, and
nullable revoked_at. The database enforces a positive time window. Partial
indexes cover unrevoked native resource IDs by tenant, permission and effect.
Grant identity is independent of subject/resource uniqueness; overlapping
grants are permitted. Revocation is a one-way timestamp via GrantStore.
Expired grants remain stored; retention/purge tooling is not implemented.
No foreign keys into host domain resources or principals are possible with
this generic model. Domain lifecycle cleanup is a host obligation.


## Planned polymorphic identity migration (AUTH-B09)

Current principal keys distinguish bigint/UUID but not model type; they
must not be used to mix User and Contact with equal IDs. ADR 0009 requires
boundary-qualified registered entity identities, unique by trusted boundary
+ stable entity type + canonical typed ID (ADR 0010). Proposed registry uses internal identity
IDs and composite boundary FKs; native resource IDs remain queryable. Role
assignments, direct permissions, direct relationship subjects, grant
recipients, future delegation provenance and cache identities must migrate
together. Legacy entity type mapping must be explicitly supplied and
validated by the host; never assume User. Forward migration only, with
coordinated policy version/revision changes and rollback tests.

## Planned optional-tenancy migration (AUTH-B10)

Existing tables are tenant-only historical implementation. The future
metadata schema must represent an explicit standalone boundary without
requiring host tenant rows, and verified tenant boundaries when tenancy is
enabled. Use a non-null canonical boundary discriminator/key or internal
identity with boundary-qualified foreign keys. Do not use nullable tenant
IDs as an implicit global wildcard. Resource table mappings must allow no
tenant column in standalone mode; tenant-owned resources still require
authoritative ownership correlation. Coordinate forward migrations with
AUTH-B09, preserve existing tenant facts and revisions, and never merge
tenants by default. See ADR 0010.
