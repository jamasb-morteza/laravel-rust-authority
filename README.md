# Laravel Authority

Experimental, embedded Rust-native authorization for Laravel Rust. PostgreSQL-first.
No separate authorization service. Default deny, mandatory tenant boundaries,
one validated policy representation for checks and relational filtering.
Not production-ready. No publication or independent security review yet.

See docs/ROADMAP.md and docs/AUTHORIZATION-SEMANTICS.md.
Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.

## Local installation (experimental)

Add the facade as a path dependency:

```toml
laravel-authority = { path = "../laravel-authority/crates/laravel-authority" }
```

Register the native provider with the application's builder:

```rust
Application::configure().with_providers(|providers| {
    providers.add(laravel_authority::AuthorityServiceProvider);
})
```

Run the application's native Laravel migrate command. Trusted host code must
provision tenant revisions using RevisionStore::initialize_tenant, register
immutable VersionedPolicy instances, and construct Context only from verified
membership. See the compiled async native policy and real database example in
`crates/authority-laravel/tests/postgres.rs`.

```rust
let scoped = policy.query(&verified_context).await?;
let allowed = scoped.contains(ResourceId::new(file_id)).await?;
let count = scoped.count().await?;
let ids = scoped.ids_after(None, 50).await?;
```

For revocation-sensitive resources, use VersionedPolicy rather than unversioned
query. The host must authorize administrative operations and apply all
authorization-state changes through RevisionStore::mutate. See the explicit
consistency and threat model documents. Bigint and UUID identifiers, typed
static bigint/boolean/UUID fields, mandatory constraints and bounded set
membership are supported. Initial tenant-scoped RBAC and direct permissions
are now implemented, including bounded role hierarchy and initial ReBAC.
Initial resource-instance grants (GBAC) and statement-time activation/expiry
are supported. Delegation, field authorization and distributed cache remain planned. This is
still experimental and has no production security claim.

## Typed policy example

Each resource declares its own ability, ID, tenant and principal types. They
may use different supported storage representations.

```rust
use laravel_authority::*;

struct Deal;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability { View, Update }

impl Resource for Deal {
    type Ability = Ability;
    type Id = Uuid;
    type Tenant = Uuid;
    type Principal = i64;
    const TABLE: &'static str = "deals";
    const TENANT_FIELD: &'static str = "tenant_id";
    const FIELDS: &'static [Field] = &[
        Field { name: "id", kind: Kind::Uuid },
        Field { name: "tenant_id", kind: Kind::Uuid },
        Field { name: "owner_id", kind: Kind::Integer },
        Field { name: "locked", kind: Kind::Boolean },
        Field { name: "amount", kind: Kind::Integer },
    ];
}

const OWNER: TypedField<Deal, i64> = TypedField::new("owner_id");
const LOCKED: TypedField<Deal, bool> = TypedField::new("locked");
const AMOUNT: TypedField<Deal, i64> = TypedField::new("amount");

let policy = ValidatedPolicy::new(vec![
    Rule::allow(Ability::View, OWNER.eq_principal()),
    Rule::allow(Ability::Update, OWNER.eq_principal()),
    Rule::deny(Ability::Update, LOCKED.eq(true)),
    Rule::require(Ability::Update, AMOUNT.le(100_000)),
])?;
// Continue with policy.bind(&verified_context, Ability::View).
```

A mandatory constraint restricts an existing allow, never creates one.
`ValidatedPolicy` checks the entire rule set once; `bind` produces a
context-specific plan. `VersionedPolicy` validates at construction, then
reuses the validated definition while enforcing authoritative revisions.

See the live UUID and typed DSL fixture in
`crates/authority-laravel/tests/postgres.rs`.

### Upgrade from initial development commit

The second forward migration preserves all tenant revisions and converts the
old BIGINT revision primary key into a type-tagged text key. The third forward
migration creates tenant-scoped RBAC/direct-permission tables; the fourth adds
the bounded role hierarchy and transitive closure. Migration 000005 adds relationship tuples and userset closure. Stop older
Authority application processes before migration; the old adapter is not
compatible with the new column name. Run the native Laravel migration and
rebuild with the new associated types. No data migration of business tables
is required. Back up persistent application databases before applying schema
changes. This remains an experimental pre-release API.


## Tenant-scoped RBAC and direct permissions

Map typed resource abilities to stable permission keys. The permission catalog
is static application configuration; provision it for each tenant before
assigning roles or direct permissions.

```rust
let catalog = PermissionCatalog::<Deal>::new(vec![
    Permission::new(Ability::View, "deals.view"),
    Permission::new(Ability::Update, "deals.update"),
]).map_err(|error| laravel::abort_with(500, error.to_string()))?;

RevisionStore::initialize_tenant(TenantId(tenant_id), policy_version).await?;
let rbac = RbacStore::<Deal>::new(catalog.clone());
rbac.provision(TenantId(tenant_id)).await?;

let reader = rbac.create_role(TenantId(tenant_id), "reader").await?;
rbac.grant_role_permission(TenantId(tenant_id), reader, Ability::View).await?;
rbac.assign_role(TenantId(tenant_id), PrincipalId(user_id), reader).await?;

let policy = VersionedPolicy::<Deal>::with_permissions(
    policy_version,
    Ability::View,
    rules,
    catalog,
    256,
)?;
let scoped = policy.query(&verified_context).await?;
let can_view = scoped.contains(ResourceId::<Deal>::new(deal_id)).await?;

// Direct permission is an independent allow path.
rbac.grant_direct_permission(TenantId(tenant_id), PrincipalId(user_id), Ability::View).await?;

// Direct deny overrides static and role-derived allows.
rbac.deny_direct_permission(TenantId(tenant_id), PrincipalId(user_id), Ability::View).await?;
rbac.revoke_direct_permission(TenantId(tenant_id), PrincipalId(user_id), Ability::View).await?;
```

Roles can be looked up by tenant-scoped key and deleted; deletion cascades
assignments, role permissions and direct hierarchy edges. A RoleId from another tenant is rejected.

A role can inherit permissions from multiple roles. The graph is a DAG, so
diamonds are supported; cycles and paths deeper than 16 edges are rejected.
An assigned role receives its own permissions plus the permissions of every
transitively inherited role.

```rust
let reader = rbac.create_role(TenantId(tenant_id), "reader").await?;
let editor = rbac.create_role(TenantId(tenant_id), "editor").await?;
let manager = rbac.create_role(TenantId(tenant_id), "manager").await?;

rbac.grant_role_permission(TenantId(tenant_id), reader, Ability::View).await?;
rbac.inherit_role(TenantId(tenant_id), editor, reader).await?;
rbac.inherit_role(TenantId(tenant_id), manager, editor).await?;
rbac.assign_role(TenantId(tenant_id), PrincipalId(user_id), manager).await?;

// Remove one direct inheritance edge; other paths remain effective.
rbac.revoke_inherited_role(TenantId(tenant_id), manager, editor).await?;
```

All RbacStore writes use the tenant revision transaction. Hierarchy edges and
the closure table are updated atomically; removing an edge or deleting a role
rebuilds the closure so stale paths cannot continue granting access. The host
must authorize role administration and verify that target principals are
current members of the tenant before calling the store. Never expose
RbacStore as an unprotected HTTP CRUD endpoint.

The compiler combines static ABAC, direct permissions and role-derived
permissions in one SQL predicate using correlated `EXISTS` subqueries.
No role lookup or resource post-filtering occurs in application memory.
Role inheritance is resolved through a tenant-scoped closure-table EXISTS
predicate, not a per-request recursive traversal. Direct Deny and static Deny
take precedence over all Allow paths. The row-only
Rust evaluator returns Indeterminate for database-backed permission checks;
use the versioned PostgreSQL query for persisted resources.

## Relationship-based access (ReBAC)

Opt in per ability with a validated static permission mapping:

```rust
let catalog = PermissionCatalog::<File>::new(vec![
    Permission::new(Ability::View, "files.view").with_relation("viewer"),
])?;
let store = RelationshipStore::<File>::new();
let team = ObjectRef::new(tenant, "team", 42_i64);
let file = ObjectRef::resource(tenant, ResourceId::<File>::new(file_id));

// After trusted host membership, object and administration checks:
store.grant(tenant, RelationshipSubject::principal(principal), "member", team).await?;
store.grant(tenant, RelationshipSubject::userset(team, "member"), "viewer", file).await?;

// Provision the catalog using RbacStore and use VersionedPolicy::with_permissions.
```

A direct principal tuple or an explicit userset implication path can grant
access to a specific object. The SQL compiler correlates the target object
ID with the resource row (native bigint or UUID). Role/direct allows and
static allows are alternative paths; direct/static denies, tenant boundary
and required attributes/constraints still apply. Removing a userset edge
rebuilds the closure, preserving alternative paths. All writes are revisioned.

ObjectRef is a trusted host reference, not proof of existence or ownership.
The host must verify both endpoints and the permitted relation semantics,
authorize every mutation and ensure principal membership. Never expose the
store directly to untrusted clients. Object IDs and namespaces must be stable;
revoke associated tuples before reuse or deletion. The package does not yet
provide a relation-type registry, automatic domain lifecycle hooks, arbitrary
relationship expressions, relationship-specific denies, or expiring grants.


## Resource-instance grants (GBAC)

Enable grants explicitly for an ability in the immutable permission catalog.
Provision the catalog with RbacStore before issuing grants.

```rust
let catalog = PermissionCatalog::<File>::new(vec![
    Permission::new(Ability::View, "files.view")
        .with_relation("viewer")
        .with_grants(),
])?;
let store = GrantStore::new(catalog.clone());
let grant = store.issue(
    tenant,
    ResourceId::<File>::new(file_id),
    Ability::View,
    RelationshipSubject::principal(principal),
    GrantTerms {
        expires_at: Some(expires_at),
        ..GrantTerms::allow()
    },
).await?;

// Irreversible revocation of this grant, not every grant for this resource.
store.revoke(tenant, grant).await?;
```

A grant binds one resource instance, ability and direct principal or userset.
Userset membership is resolved live, including explicit ReBAC implication
paths. Multiple distinct grants can coexist. An active object Deny overrides
static, direct, role, relationship and grant Allow paths for that object.
Static and global direct Deny override grant Allow. Mandatory constraints,
required attributes and the tenant boundary still apply.

Validity is half-open [starts_at, expires_at) against PostgreSQL
statement_timestamp(); omitting starts_at means issuance time and omitting
expires_at means no expiry. Future starts are supported. Expiring a Deny can
restore another Allow path. No scheduler or cache invalidation is required
for time transitions; no decisions or time values are cached. Database wall
clock accuracy and statement snapshot semantics are required.

GrantStore is a privileged API. The host must authorize issuance/revocation,
verify target ownership/existence, principal membership and userset semantics,
and prevent stale ID reuse. Grant IDs identify distinct immutable records
with irreversible soft revocation. No delegation, issuer provenance,
arbitrary per-grant conditions, audit trail or automatic cleanup yet.


## Architectural direction: polymorphic principals (P0)

Authority is not User-only. Registered entities such as users, contacts,
employees, teams, organizations and service accounts must be eligible for
roles, direct permissions, ABAC subject checks, relationships and grants.
The identity contract is trusted namespace + stable entity type + typed ID.
Tenancy is optional; tenant-local IDs require verified tenant qualification. Authentication
and acting on behalf of another entity are separate authorization concerns.
This is accepted design, not an implemented API: do not mix model types
using today's unqualified principal IDs. AUTH-B09 and AUTH-B10 are joint mandatory
steps before delegation; see docs/adr/0009-polymorphic-security-principals.md
and docs/ROADMAP.md.

## Architectural requirement: optional tenancy

Authority must work in standalone applications with no tenant model,
tenant_id columns or tenancy setup. Tenancy is an optional trusted host
adapter, not a mandatory application dependency. When enabled, tenant
isolation is mandatory and missing context never falls back to standalone.
Narrower workspace/project/organization scopes are separate constraints.
This is accepted design, not an implemented API. Current releases still
require tenant context; AUTH-B10 and AUTH-B09 will replace that contract
together. See docs/adr/0010-optional-tenancy-and-authorization-boundaries.md.

### B09/B10 implementation status

Initial pure Rust boundary/identity types are implemented and tested:
BoundaryConfig, AuthorizationBoundary, SecurityId, EntityModel, ModelId,
IdentityRegistry, EntityIdentity and DirectIdentityContext. They are
configuration/identity building blocks only; the existing execution path
still requires TenantId and one principal namespace. Do not connect
new identities to the legacy authorization stores by discarding type or
boundary. No standalone database authorization or tenancy provider
adapter is available yet. See the [retrospective review](docs/reviews/2026-12-03-identity-boundary-review.md)
for the coordinated migration and security gates.
