# Laravel Authority

Embedded Rust-native authorization library for Laravel Rust. PostgreSQL-first.
One policy engine combining RBAC, ABAC, ReBAC and GBAC, with polymorphic
principals and optional tenancy. Experimental pre-release; not production-ready.

## Install from source

~~~toml
[dependencies]
laravel-authority = { path = "../laravel-authority/crates/laravel-authority" }
~~~

The facade defaults to the Laravel adapter. Use default-features = false
for the framework-independent core and relational scope. No public crate
release yet. Laravel Rust is pinned to 0.1.5 while its API evolves.

## Configure in the consuming app

Build BoundaryConfig and IdentityRegistry with trusted aliases and ID kinds.
Each registered model has explicit eligibility: principal, actor, resource,
relationship node and delegation positions. Non-login entities can
hold roles. A type is not an implicit authorization grant.

~~~rust
let config = BoundaryConfig::new("my_app", "primary", BoundaryMode::Standalone)?;
let registry = IdentityRegistry::new(config, entity_types)?;
let authority = Authority::new(registry, "postgres")?;
let provider = AuthorityServiceProvider::new(authority.clone());
~~~

Register provider with the native Laravel application, and run migrations
on the selected PostgreSQL connection. Provision the boundary and catalog
explicitly via trusted administration:

~~~rust
let boundary = authority.boundary(None)?;
authority.revisions().initialize(boundary, 1).await?;
let catalog = PermissionCatalog::<Document>::new(vec![
    Permission::new(Ability::View, "documents.view")
        .with_relation("viewer").with_grants(),
])?;
let rbac = authority.rbac(catalog.clone());
rbac.provision(boundary).await?;
~~~

For tenancy, use BoundaryMode::Tenant(IdKind::BigInt) or IdKind::Uuid and
supply the currently verified tenant. The resource maps its native tenant
column; standalone resources omit it. No tenant model or dummy ID required.

## Models and policies

Implement EntityModel for host model descriptors and Resource for protected
table/ability/schema. Use the registry to resolve a model-branded ID or
registered polymorphic identity. Host authentication and membership checks
are mandatory before issuing a verified actor context.

~~~rust
let user = authority.registry().resolve_model(
    boundary, ModelId::<User>::new(42),
)?;
let contact = authority.registry().resolve_model(
    boundary, ModelId::<Contact>::new(42),
)?;
// Trusted provisioning, once per actor:
authority.identities().enroll_actor(user, verify_domain_identity).await?;
// Each authenticated request, using the actual host session/membership:
let ctx = authority.identities().verify_context(
    user, AuthenticationMethod::Mfa, 300, verify_current_authenticated_actor,
).await?;

let reader = rbac.create_role(boundary, "reader").await?;
rbac.grant_role_permission(boundary, reader, Ability::View).await?;
rbac.assign_role(boundary, contact, reader).await?; // no Login required

let owner = TypedMorphField::<Document, i64>::new("owner_type", "owner_id");
let policy = authority.policy_with_permissions(
    1, Ability::View,
    vec![Rule::allow(Ability::View, owner.eq_principal())],
    catalog, 64,
)?;
let scope = policy.query(&ctx).await?;
let allowed = scope.contains(ResourceId::new(1)).await?;
let ids = scope.ids_after(None, 20).await?;
~~~

For fixed model FK use TypedField::eq_principal_of::<Model>(); for a
heterogeneous BIGINT/UUID owner reference use TypedIdentityField.
Type discriminators should use exact binary equality (TEXT COLLATE "C").
VersionedPolicy is the authoritative mutable authorization path; the
low-level static query is unversioned, requires verified live context and rejects database-backed plans.
No unrestricted query builder or mutation proof is exposed.

## Current features

- Boundary-qualified RBAC, direct Allow/Deny and immutable type-restricted
  roles with bounded role inheritance.
- Typed static ABAC with default deny, explicit deny precedence and required
  constraints, including polymorphic ownership.
- ReBAC direct typed tuples and bounded transitive userset implication.
- Resource-instance grants with validity windows, group membership and
  irreversible soft revocation and opt-in bounded direct grant delegation.
- PostgreSQL native query scopes, counts, keyset pagination and bounded
  check_many (up to 1000 IDs). Revision-fenced compiled-plan cache.
- Atomic trusted entity removal with domain deletion callback, fact cleanup,
  closure rebuild, grant revocation and terminal identity tombstone.
- Explicit actor enrollment, time-limited verified context, generation
  invalidation, acting suspension/resumption and authentication-method rules.
  See docs/IDENTITY-LIFECYCLE.md.
- Standalone and shared-database tenant mode with an explicit named connection.

See the compile-tested example in crates/laravel-authority/examples/consumer.rs.
Actual end-to-end PostgreSQL fixtures live in crates/authority-laravel/tests/postgres.rs.

## Narrow scope, read a field and update

The existing authorized scope can be narrowed with a same-context validated
static plan. FieldReadPolicy checks both row and independent field rules and
returns one typed authorized column; denied/missing differs from authorized
NULL. MutationPolicy supports typed single-row patches, an explicit writable
allowlist, current actor verification in the same transaction, authoritative
pre-state permissions, and a mandatory stored post-state constraint.

~~~rust
let patch = MutationPatch::<Document>::new()
    .set(TypedField::new("locked"), true)?;
mutation_policy.update(&ctx, ResourceId::new(1), patch, verify_actor).await?;
~~~

The host supplies the trusted mutation ability, policy and current actor
verification. See docs/MUTATION-AND-FIELD-POLICIES.md for the precise contract
and limitations. No arbitrary query builder or detached mutation proof.

## Administrative authorization and role separation

Use Authority::role_administration(version) for request-facing role assignment
and revocation. Trusted provisioning explicitly grants an actor authority
for one role, optionally requiring an independent approver. The actor
must currently hold that role and cannot assign it to itself or override
direct denies. A trusted host verifier checks membership, target ownership,
contextual scope and any operation-bound approval within the same transaction.

~~~rust
rbac.exclude_roles(boundary, maker, checker).await?;
let admin = authority.role_administration(policy_version)?;
admin.change(&ctx, RoleChange::Assign { principal: recipient, role: reader },
    verify_actor_target_and_approval).await?;
~~~

Role exclusions apply to effective roles, including inheritance. Both
assignment and graph changes are transactionally checked. Bootstrap and
other trusted mutation stores are not request-facing administration APIs.
See docs/ADMINISTRATION.md for modes, approval requirements and limitations.

Package-owned durable approval tickets, independent fact-change approval,
and protected static/dynamic publication are available through the
configured administrative services. See [APPROVALS.md](docs/APPROVALS.md).
Durable diagnostic approvals and protected role definitions are described
in [FINAL-WORKFLOWS.md](docs/FINAL-WORKFLOWS.md).

## Authorized resource service types

Define a resource-specific AbilityMarker, construct an AuthorizedPolicy
from a versioned row policy and independent field rules, then run a trusted
read-only service that requires Authorized<'_, '_, R, Marker>. The opaque
proof is bound to the exact writer transaction, verified principal/boundary,
resource, ability, release and revision. It cannot be constructed, cloned or
returned by the caller. Reads revalidate row and field authorization at
statement time; supported revocation writers serialize with shared scope
locks. No raw model, arbitrary write or detached credential. See
[AUTHORIZED-RESOURCE-TYPES.md](docs/AUTHORIZED-RESOURCE-TYPES.md).

## Protected CRUD and bulk operations

CreatePolicy authorizes an existing anchor and the actual stored resource
and independently guards each creation field. Optional native anchor FK
and tenant are supplied by Authority. DeletePolicy performs exact
authorized terminal deletion and lifecycle/fact cleanup atomically.
MutationPolicy::update_many and DeletePolicy::delete_many support 1..64
distinct resources in a single transaction with complete rollback and
bounded affected-resource audit. AuthorizedMutationPolicy issues a
single-use AuthorizedUpdate permit for the existing guarded update
executor. See [PROTECTED-CRUD.md](docs/PROTECTED-CRUD.md) for trusted host
constraints and the remaining dynamic/bulk operation slices.

## Bounded delegation and protected fact changes

Permission::with_delegation opts an ability into finite direct Allow grant
chains. Trusted provisioning explicitly issues a delegable root. The current
versioned policy issues an attenuated child only after transaction-bound
issuer authorization and host verification. All ancestors remain subject
to live validity and Deny checks. Parent revocation cascades; principal-
dependent static Deny/Require restrictions are rejected for delegated
abilities. See docs/DELEGATION.md.

FactAdministration supports protected direct and role permission,
relationship and ordinary grant changes via a separate administrative
policy and an exact typed command. Host verifies exact scope and indirect
escalation paths. See docs/ADMINISTRATION.md.

## Audit and events

Authorization changes commit with a durable revision envelope and
allowlisted security-fact before/after snapshots. Actor, independent
approver, operation, revision/version, time and optional host correlation
UUID are recorded without application field values. Trusted workers can
page the committed feed and dispatch native AuthorizationRevisionChanged
events with a durable checkpoint. Opt-in native queue/scheduler workers
provide bounded batches, retries, lease recovery and privacy-safe metrics.
At-least-once delivery, not exactly-once. See docs/AUDIT-AND-EVENTS.md
and [REVISION-WORKERS.md](docs/REVISION-WORKERS.md).

## Dynamic record duties and runtime schemas

Record-level duty exclusions constrain conflicting workflow actions by the
same actor on one record, with history recorded in the existing mutation
and audit transaction. Runtime logical object schemas map custom field
and ability names to trusted typed backing storage; mandatory object
discrimination and bounded structured rules use the existing validated
policy IR and native revision-fenced read path. These are initial slices,
not arbitrary runtime DDL or a full workflow engine. See
docs/DYNAMIC-DUTIES.md and docs/DYNAMIC-SCHEMAS.md.

## Organizational and target scopes

Compose live direct/inherited relationships with typed ABAC and mandatory
Require rules. Native organizational FK/morph scopes reuse the same
relationship graph and compiler. TargetAssignmentPolicy separately checks
the source and destination in the protected mutation transaction, writes
only the exact polymorphic identity and rechecks both constraints.
Standalone and optional tenancy are supported. See
docs/ORGANIZATIONAL-AND-TARGET-SCOPES.md for host contracts and limits.

## Persistent runtime policy schemas (optional)

Enable Cargo feature dynamic-policy for the bounded text manifest parser
and native registry. Declare host-backed Resource and DynamicResource
ability slots, prepare each logical object, publish a complete immutable
versioned snapshot, then load the current object policy through
Authority::dynamic_schemas(). History, release CAS, backing contract,
revision fencing and audit use the authoritative PostgreSQL transaction.
No parser dependency in the default build. See docs/DYNAMIC-SCHEMAS.md.

## Typed state transitions

Compose before()/after() field comparisons and changed()/unchanged() in a
mandatory TransitionConstraint attached to MutationPolicy. The protected
transaction evaluates the proposed patch and actual stored state against
the locked original, preserving existing permissions, target checks, SoD,
revision and audit. See docs/STATE-TRANSITIONS.md.

## Dynamic object-specific permissions

Optional dynamic-policy manifests may declare permission paths for each
logical object and ability: RBAC/direct permissions, optional ReBAC
relationships and GBAC resource grants. Existing typed ABAC, mandatory
object/tenant predicates and explicit Deny remain authoritative. Catalogs
are provisioned in the immutable release transaction; loaded policies
expose trusted revisioned fact administration. Replacing a permission-
enabled release requires explicit reset or a revision-fenced retention
preview for unchanged permission-bearing manifests. Retention keeps
permission/grant IDs, all effects and validity windows. DynamicFactAdministration
guards exact object/ability/action changes with a separate administrative
policy and host verification. See [DYNAMIC-PERMISSION-RETENTION.md](docs/DYNAMIC-PERMISSION-RETENTION.md)
and docs/DYNAMIC-SCHEMAS.md for the contract and limits.

## Independent field authorization

FieldProjection provides bounded multi-field read/redaction in one
writer statement, with Hidden distinct from an authorized NULL.
FieldRule supports independent static permissions and transactional
write checks; dynamic manifests can declare read_field/write_field
rules per logical ability and field. Dynamic protected updates use the
same mutation, context, revision and audit paths. See
docs/FIELD-AUTHORIZATION.md.

## Field-aware search and reports

Static FieldProjection and published DynamicPolicy expose search with
a bounded SearchRequest. Every filter/sort field must be independently
readable on each included row. Supports native typed comparisons,
literal substring and NULL predicates, deterministic sorting,
count, IDs, one-statement redacted pages and integer summaries.
Hidden values do not contribute to matches, order or aggregates.
See [FIELD-AWARE-SEARCH.md](docs/FIELD-AWARE-SEARCH.md) for the operator
contract, visibility semantics and privacy/performance limits.

## Distributed consistency and durable event consumers

Ordinary authorization reads use the current named PostgreSQL writer
outside ambient transaction snapshots. Optional distributed-cache
enables native Laravel Redis caching of digest-verified immutable
dynamic manifest source with owner-token fill locks and bounded
fallback. No cached final decisions or Redis-authoritative revisions.
RevisionConsumer provides durable, leased, at-least-once delivery of
committed revision envelopes. See
[DISTRIBUTED-CONSISTENCY.md](docs/DISTRIBUTED-CONSISTENCY.md).

## Authorization and cache observability

Opt-in AuthorityMetrics provides fixed-cardinality counters and wall-time
measurements for authorization scopes, native SQL, plan and shared manifest
caches, inspector and revision mutations. Host-owned export; no identifiers,
raw SQL or authorization decisions cached in telemetry. See
[OBSERVABILITY.md](docs/OBSERVABILITY.md).

## Distributed stress and benchmarks

Run `scripts/bench-distributed.py` on Linux with PostgreSQL and a
Redis-compatible server/client installed. It uses disposable services,
checks authorization during load and outages, and reports throughput,
latency and sampled CPU/RSS. See
[DISTRIBUTED-BENCHMARK.md](docs/DISTRIBUTED-BENCHMARK.md) for the recorded
baseline, fixture and limitations.

## Authorization inspector and policy simulation

GuardedOperator adds explicit separate operator/approval policies,
exact resource scope, transaction-bound diagnostics and durable operator
audit. Simulation and impact require independent approval; summary-only
impact omits row reports. See [GUARDED-OPERATORS.md](docs/GUARDED-OPERATORS.md).

Trusted operator APIs inspect_many, simulate and dynamic
simulate_manifest report actual row decisions, native permission-path
evidence, denial reason, revision and sampled current/proposed impact.
Both policies are evaluated on the same writer statement and facts.
No policy publication or authorization capability is returned.
Host must separately authorize and audit inspection; never expose
reports as public denials. See
[AUTHORIZATION-INSPECTOR.md](docs/AUTHORIZATION-INSPECTOR.md).

## Optional PostgreSQL tenant RLS

Enable postgres-rls for explicitly configured ordinary tenant tables
and a dedicated non-owner PostgreSQL login. RlsTenantPolicy provides
trusted owner installation, transaction-local tenant/lifecycle/revision
fences, structural bypass diagnostics and an authorized native ID page
using the existing policy compiler. This is defense in depth, not
automatic full row/field RLS or a defense against hostile SQL. See
[POSTGRESQL-RLS.md](docs/POSTGRESQL-RLS.md).

## Executable reference integrations

Run `scripts/test-references.sh` for the independent Cargo application
in examples/reference-app. Five backend scenarios demonstrate
standalone authorization, UUID-tenant SaaS with RLS, RoxiFile-inspired
sharing and guarded CRUD, RoxiRM-inspired dynamic CRM, and distributed
revocation plus durable consumers. Uses the public facade and native
Laravel on disposable PostgreSQL/Redis. See
[REFERENCE-APPLICATIONS.md](docs/REFERENCE-APPLICATIONS.md).
No real application credentials or external project changes.

## Developer experience

Optional derive generates existing typed Resource, EntityModel and
AbilityMarker implementations and FIELD_* constants. Native
Authority::current and typed model/resource ID extension traits
reuse live lifecycle and row-scope APIs. Enable trusted read-only
console commands via AuthorityServiceProvider::with_console_commands;
enable test-helpers for assertions over native query results.
See [DEVELOPER-EXPERIENCE.md](docs/DEVELOPER-EXPERIENCE.md).

## Verification

~~~sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p laravel-authority --no-default-features --locked
scripts/test-postgres.sh
scripts/test-consumer.sh
~~~

The service-backed scripts use disposable test resources; never point
tests at a real application database. No automatic application database resets.

Run `scripts/validate-release.sh` for the integrated pre-release suite,
including generated policy/SQL cases, bounded parser mutation fuzzing,
upgrade fixture, stress/fault baseline, LLVM libFuzzer and exact lockfile
advisory matching. A verified local source bundle can be created from a
clean commit with `scripts/package-source.sh`; registry publication is
still disabled.
See [RELEASE-GATES.md](docs/RELEASE-GATES.md) for the automated and manual gates.

## Documentation and readiness

Read docs/RESOURCE-CONTRACT.md, docs/DATA-MODEL.md, docs/SECURITY.md and
docs/ROADMAP.md. The package remains experimental and **not production-ready**:
bounded dynamic policies, field/mutation/transition guards, delegation,
distributed manifest caching, operator audit and optional RLS are implemented.
Advanced administration/approval workflows, full provenance/retention,
broader custom scope/provider adapters, optimized and multi-host stress,
independent security review and registry packaging remain open.
Before the first release initial schemas/API can change; there is no
parallel schema or compatibility-only engine.


### Production operations

- [Protected administrative capability provisioning](docs/CAPABILITY-ADMINISTRATION.md)
- [Backup/restore admission gate](docs/RECOVERY.md)
- [Dependency/third-party notice review](docs/DEPENDENCY-INVENTORY.md)
- [Release gates](docs/RELEASE-GATES.md) — automated checks do not replace independent review.
- [Qualification matrix and physical recovery](docs/QUALIFICATION.md)
- [0.1.0 feature freeze and sign-off record](docs/RELEASE-CANDIDATE.md)
