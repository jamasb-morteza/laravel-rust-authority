# ADR 0009: Polymorphic security principals across all authorization models

Status: accepted architectural requirement; implementation pending.
Date: 2026-12-03

Boundary amendment: ADR 0010 supersedes mandatory tenant qualification.
Identity and registry design must support standalone and optional tenancy
under an explicit trusted boundary; AUTH-B09 and AUTH-B10 are joint prerequisites.

## Motivation

Authority must not assume a User model or one principal ID representation per
resource. Users, contacts, employees, teams, organizations, service accounts,
and future registered domain entity types may independently receive roles,
direct permissions, relationships, grants and (where eligible) delegated
authority. Authentication is a separate concern: a role-bearing entity is
not necessarily a login identity. Similar to model_has_roles, but shared by
all authorization models rather than a special RBAC-only mechanism.

The current implementation distinguishes bigint from UUID, but not entity
types. PrincipalId<T>, Resource::Principal, Context<T,P>, permission keys,
relationship direct-subject encoding and the plan-cache key currently assume
one principal namespace. User(42) and Contact(42) would collide if used in that
namespace. Do not mix multiple entity types using the current API.

## Required identity contract

A security identity is (trusted identity namespace, stable registered entity
type, canonical typed entity ID). Tenant-local identities require verified
tenant qualification; standalone identities do not require a tenant. Entity type is a stable application-owned alias,
not a Rust struct path, table name guessed from client input, or mutable
display label. IDs support native bigint and UUID initially; per-type ID
representation is validated. The same numeric ID in different types is never
equal. Type/ID aliases must not silently change meaning or be reused.

Introduce a trusted entity-type registry with ID-kind and explicit
eligibility for security roles (principal, resource, relationship node,
acting identity, delegator/recipient). Do not require all models to implement
Authenticatable. A model may occupy multiple positions without implicit
authority between them. Typed Rust references should brand entity IDs by
entity type; a validated erased identity is needed for heterogeneous
contexts, persistence and SQL. Registry lookups and policy mappings are
trusted configuration. Clients cannot select their effective principal
merely by providing an entity type and ID.

Proposed storage design: a boundary-qualified entity identity registry with a
unique (boundary_key, entity_type, typed_entity_key), native bigint/UUID
representation checks, and internal identity IDs with boundary-qualified FKs
for subject references. See ADR 0010 for standalone and tenant modes. Keep domain resources in application tables; the
registry is identity metadata, not duplicate business records. Native object
ID correlation must remain indexable. Final schema and registry lifecycle
are subject to the implementation/source audit. No automatic discovery of
tables, arbitrary SQL, or guessed membership checks.

Separate authenticated actor from effective principal and target entities.
Acting on behalf of a contact, team or organization needs a verified,
explicit relationship or impersonation/delegation policy. Roles on a team
must not automatically become roles of every member without an explicit
authorized membership/inheritance rule. No cross-type implicit identity
merging, no confused-deputy elevation, no global administrator bypass.

## Cross-model requirements

- RBAC: polymorphic role assignments to registered entities; a role
  can be shared across eligible types, or restricted to explicit eligible
  types. Role hierarchy remains boundary-qualified. Entity type restrictions
  must be enforced during assignment and inherited-role evaluation; a child
  role cannot bypass a parent's eligibility rule.
- Direct permissions: Allow/Deny scoped to the complete entity identity.
- ABAC: typed subject attributes and entity-type predicates. Ownership and
  subject comparisons must compare complete identities (or require a verified
  single-type mapping); bare owner_id equality must never match another
  entity type. Missing or unsupported subject attributes fail closed.
- ReBAC: registered typed entities can appear as direct subjects, objects
  and usersets; distinguish direct entity subjects from relation-qualified
  usersets explicitly, not by an overloaded "principal" type name.
  Preserve graph bounds, tenant isolation and exact type/ID matching.
- GBAC: grants can target any eligible registered principal or userset.
  Recipient identity, resource identity, ability, effect and validity are
  explicit. A User grant never applies to a Contact with the same ID.
- Delegation: bind authenticated actor, issuer, effective subject and
  recipient by complete identity, with explicit type eligibility,
  attenuation, provenance, validity and revocation. No delegation based
  on a bare ID, inferred role membership or merely owning another entity.
- Row/field/action/object/target/organizational authorization, separation
  of duties, RLS, audit and policy simulation must use the same identity
  model and preserve subject/resource types and tenant boundaries.
- Cache, revision, request memoization and distributed invalidation:
  plan keys include full subject identity (and trusted contextual dimensions
  where applicable), never just the numeric ID or UUID. The boundary revision
  fence remains authoritative; entity lifecycle and type-policy changes must
  be revisioned. Policy versions include the registry and identity semantics.
- Application adapters: resolve stable registered entity aliases from
  trusted host models and verify membership, existence, status and the right
  to act as the effective entity. No package-owned login/user table.

## Migration and compatibility

Implement this as a prerequisite to AUTH-E08 delegation, before introducing
additional subject-dependent features. Existing migrations 000001-000006 are
historical and must not be rewritten. Use forward migrations and an explicit
trusted legacy namespace mapping per deployment/boundary (and per existing
subject population if needed). Never silently assume legacy rows represent
User. If the mapping is ambiguous, block activation and require remediation;
a mistaken mapping could transfer both Allows and Denies. Stop incompatible
old writers and readers, migrate role assignments, direct permissions,
relationship subjects, grants and affected policy descriptors, validate
counts/constraints/equivalence, and publish a new policy version with
revision invalidation. Do not enable multi-entity operation through a
compatibility fallback accepting unqualified IDs.

## Acceptance

- User:42 vs Contact:42, same tenant and same bigint ID, independently
  tested for RBAC, direct Allow/Deny, ABAC ownership, ReBAC and GBAC.
- Same UUID across two entity types, and bigint/UUID entity types sharing
  the same resource/ability catalog.
- Entity types across different tenants; role eligibility and hierarchy
  restrictions; explicit group membership vs direct role assignment.
- Cross-type actor/subject spoofing, ambiguous legacy mapping, malformed or
  unregistered types, wrong ID kind, inactive/deleted entities fail closed.
- Cache hit isolation, stale scope revocation, transactional lifecycle,
  migration preservation/rollback, SQL/single-check equivalence and compile
  failures for incompatible typed IDs.
- Standalone operation without a tenant model or tenant columns is mandatory;
  optional tenancy must retain isolation. See ADR 0010 and AUTH-B10.
- Delegation must not be started until this identity contract is implemented
  and tested end to end. Production readiness still requires security review.
