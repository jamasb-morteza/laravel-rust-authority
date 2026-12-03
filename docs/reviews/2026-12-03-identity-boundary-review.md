# AUTH-B09/B10 — Retrospective architecture and implementation review

**Superseding decision:** No released API or real data exists. The legacy mapping, backfill and forward-only migration proposals in this historical review are obsolete. Follow the single-schema pre-release rule in ROADMAP.md and ADR 0009/0010 instead.

Date: 2026-12-03
Baseline: f6498b4 (existing branch main).
Scope: existing workspace, core/relational/Laravel/facade crates, six
historical migrations, native adapter integration, revision/cache path,
RBAC, static ABAC, role hierarchy, ReBAC, GBAC, fixture and CI. The review
uses ADR 0009 and ADR 0010 as new acceptance requirements. It is an
implementation review, not independent security certification.

## Executive outcome

The existing tenant-only implementation is a useful, regression-tested
baseline, but is not compatible with standalone or polymorphic use. The
validated policy IR, default deny, explicit deny precedence, required
attribute validation, native parameter binding, restricted reads, closure
algorithms and statement-time grant windows should be retained. Do not
throw away these tested invariants or create a separate authorization
engine for standalone applications.

The first new core contract is implemented in
crates/authority-core/src/security_identity.rs. It is intentionally not
wired into the old compiler or stored facts. A coordinated migration is
required before the new types can participate in authorization decisions.
Never translate a new identity into an unqualified legacy PrincipalId or
emulate standalone with a fabricated TenantId.

## Source findings and disposition

| ID | Priority | Existing evidence | Required change / status |
|---|---|---|---|
| RV-01 | P0 | core identity.rs: Context requires TenantId and PrincipalId; PrincipalId contains only a scalar | Implemented new typed boundary/identity foundation. Legacy context remains until cutover. |
| RV-02 | P0 | core lib.rs: Resource has associated Tenant and Principal types, mandatory TENANT_FIELD; schema and bind_rules always validate and compare tenant column | Implemented: Resource has no Tenant/Principal associated types and an optional validated tenant field/kind; TenantResource preserves old tenant APIs. Standalone and tenant-aware identity binding share the same Plan/SQL compiler. Broader stores/migration pending. |
| RV-03 | P0 | core typed.rs and lib.rs: eq_principal/Operand::Principal compare bare ID with one associated type | Introduce typed subject identity/attributes and ownership mappings. Same-ID User/Contact must not match. Mixed ID kinds per ability must be supported. Pending B09.05. |
| RV-04 | P0 | permissions.rs: catalog validates static keys per resource, not unique resource/model aliases application-wide | Integrate registry and resource/ability mapping; reserve internal SQL namespaces and verify unique resource identities. Pending. |
| RV-05 | P0 | migrations 000001-000006: tenant_key required; principal_key encodes ID representation only | Forward boundary/identity migration; preserve all legacy tenants, versions and facts under verified type mapping. No silent User mapping or tenant flattening. Pending. |
| RV-06 | P0 | rbac.rs: assignment and direct permission use tenant + scalar principal key; role eligibility not modeled | Assign roles/direct permissions to full registered identity. Evaluate role eligibility across inherited roles. No implicit team-to-user privilege. Pending B09.04. |
| RV-07 | P0 | relationships.rs and 000005: direct subjects use sentinel type principal; graph object aliases are syntactically checked only | Distinguish entity subject vs userset variant, validate registered endpoint kinds/relations, use full boundary identity and lifecycle. Pending B09.06. |
| RV-08 | P0 | grants.rs and 000006: grant targets use resource IDs and principal/userset keys under a tenant | Full typed recipient and resource identity; validate registry eligibility and domain ownership. Keep independent grant IDs, deny precedence and validity. Pending B09.07. |
| RV-09 | P0 | revision.rs: Key contains tenant/principal scalar values; cache instance isolation relies on host contract | Full application/storage/boundary/entity/actor/context cache key; version identity configuration; authoritative revision fencing. New canonical core keys available, cache not migrated. |
| RV-10 | P0 | lib.rs: public query(plan) accepted permission-bound plans despite being documented static-only | Fixed: Plan records authoritative permission-state requirement independent of normalization; public unversioned query rejects it. Regression tested. |
| RV-11 | P0 | lib.rs: absent provisioned catalog entry caused both permission Allow and Deny EXISTS to be false; matching static Allow could pass | Fixed: missing mapped catalog contributes fail-closed denial in the same statement. Real PostgreSQL regression before/after provisioning. |
| RV-12 | P0 | revision.rs resolved ambient db::table within transaction; nested compiler queries used ambient db::table | Fixed preparation: resolve writer connection once, update revision/policy through the exact transaction handle, construct all nested SELECTs through supplied connection. Existing rollback/race/fence tests pass. Multi-storage routing still pending. |
| RV-13 | P1 | rbac.rs and relationships.rs: cycle/depth scalar probes used unwrap_or(false); a missing result would be treated as no violation | Hardened: absent scalar result is infrastructure error, aborting mutation. PostgreSQL EXISTS/aggregate normally returns one row; no observed production incident. |
| RV-14 | P0 | Identity/relationship/grant stores trust host object ownership, membership, namespace and lifecycle; no registry FK to domain objects | Define verified context and lifecycle/cleanup contract. The new core registry validates type and ID shape, not database existence or credentials. Pending. |
| RV-15 | P1 | Role and ReBAC closure depth limited to 16, but graph node/edge/closure cardinality unbounded | Retain DAG algorithms; add capacity limits, timeout/resource controls, integrity and large graph benchmarks. Pending. |
| RV-16 | P0 | read scopes are statement-level, no mutation proof, effective-actor switch or delegation provenance | Keep mutation/delegation gated until identity, boundaries and transactional revalidation complete. Pending. |
| RV-17 | P1 | tests/postgres.rs and CI validate tenant-only behavior, not standalone tables or model type collisions in persisted facts | Added core identity collision/mode tests and regression tests; full standalone/tenant SQL matrix, upgrade and routing tests still required. |

## Native framework capability review

Installed Laravel Rust database 0.1.5 source:
- db.rs exposes default_connection/connection and a context-specific
  using_connection mechanism. This does not independently certify a tenant
  or resource mapping.
- db/neutral.rs exposes AnyConnection::transaction with an AnyTransaction
  callback and explicit connection handles. RevisionStore now uses that
  handle for fixed UPDATE ... RETURNING statements.
- Native builder supports writer reads, bound scalar/UUID/timestamp values,
  correlated EXISTS, and fixed raw expressions for statement_timestamp.
  Keep query lowering and mutation parameters native.

There is no claim of integration with a specific tenancy provider or
separate-schema/database topology. Verify connection routing and isolation
with real distinct stores before offering these features.

## Implemented foundation

- BoundaryConfig: explicit Standalone or Tenant(IdKind), stable validated
  application and storage aliases, no implicit fallback.
- AuthorizationBoundary: non-null tagged canonical key; standalone is a
  separate variant, not a reserved fake tenant. Tenant zero and standalone
  are different keys.
- SecurityId: native bigint/UUID, no Boolean variant.
- EntityModel and ModelId: Rust model-branded ID; compile-fail test for
  exchanging User and Contact IDs.
- IdentityRegistry: immutable trusted alias/ID-kind/eligibility definitions,
  bounded entry count, duplicate/unknown alias and wrong-kind rejection.
- EntityIdentity: full boundary/type/ID equality and hash/key semantics.
  No host existence/membership claims. Application must ensure aliases
  are uniquely assigned to actual models and not reused.
- DirectIdentityContext: direct actor/effective principal fields with
  both eligibility flags required. No unchecked impersonation API.
  Role-bearing non-login entities can be registered independently.
  Represented actors and database-backed context validation remain pending.

The initial registry binds identities to the resolved authorization
boundary. A globally shared identity spanning tenant-local authorization
boundaries requires a future explicit host contract, not implicit merging.
Registry definitions are trusted startup configuration, not request data.
No storage schema has changed in this review commit.

## Coordinated implementation order

1. B09.01/B10.01: core identity and boundary contract (initial types
   implemented). Finalize model/descriptor registration and identity
   namespace lifecycle with host adapter.
2. B09.02/B10.02/B10.03: verified actor/effective principal contract and
   resource boundary mapping. Refactor the existing validated IR; reject
   Tenant operands for standalone resources and require typed identity
   ownership. Prove a real no-tenant-column standalone ABAC read scope.
3. B09.03/B10.04: audited forward migrations and authoritative storage
   boundary/identity registry. Explicit legacy mapping, no silent fallback,
   preserve counts and all grant/relationship/role semantics. Coordinate
   incompatible readers/writers and policy/revision publication.
4. B09.04-B09.07/B10.05: port RBAC/direct, hierarchy eligibility, ABAC,
   ReBAC, GBAC to the same full identities and boundary-qualified SQL.
   Preserve existing regression fixtures; add same-ID across models and
   mixed bigint/UUID in the same resource catalog.
5. B09.08/B10.06-B10.07: scope, cache/revisions, entity lifecycle,
   connection routing, audit contracts. Scope must not weaken boundary.
6. B09.09/B10.08: complete cross-model real PostgreSQL, migration,
   concurrency, type/ID collision, stale context, actor spoof and
   negative tests. Include standalone and shared DB tenancy; add topology
   and provider-specific tests only for adapters actually implemented.
7. Only then resume E08 delegation and further mutation-dependent features.

Do not rewrite historical migrations, silently map old scalar IDs to
User, flatten tenants, or introduce a legacy fallback for multi-entity use.
This review is not the final B09/B10 acceptance gate.

## Follow-up implementation — AUTH-B09.02 / B10.02 / B10.03 (2026-12-03)

The next implementation slice is now in the existing Core/Relational/Laravel
path; it is not a parallel authorization engine.

### Resource contract

- Removed Tenant and Principal associated types from Resource.
- Added APPLICATION_KEY/STORAGE_KEY and optional TENANT_FIELD/TENANT_KIND.
- Added TenantResource as a compatibility-only extension for the original
  scalar Context, compile, VersionedPolicy and tenant-scoped repositories.
- Validated tenant compatibility metadata before legacy compile/versioned
  policy construction; invalid legacy contracts fail closed instead of
  panicking or producing a usable scope.
- Standalone resources implement Resource only. No TenantId or tenant column
  is part of their Resource or bind_authorization API.

### Verified context and identity-aware ABAC

- Added AuthorizationContext alias for the verified direct actor context.
  Actor and effective-principal accessors are distinct; current construction
  intentionally only permits actor == principal. No impersonation setter.
- Added TypedIdentityField with eq_principal and eq_identity.
- Added static Text value/schema support for registered entity aliases.
- Added identity-aware predicate and native SQL lowering:
  discriminator equality + matching native BIGINT/UUID equality + NULL for
  the unused native ID column.
- bind_authorization checks application/storage boundary and enforces a
  mandatory tenant equality for tenant-mapped resources. A standalone
  context cannot bind a tenant resource, and a tenant context cannot bind a
  resource without a tenant mapping.
- New binding rejects legacy scalar Principal operands; no unsafe ID-only
  comparison fallback is available.

### Verification

- Core unit tests: 22 passed.
- Compile-fail doctests: 5 passed; positive doctest: 1 passed.
- Clippy strict mode and workspace check passed.
- Live PostgreSQL integration passed on the isolated ephemeral cluster.
- authority_test_documents has no tenant_id column. SQL scope and point
  checks allow User:42, deny Contact:42 and mismatched owner IDs, enforce
  locked-row denial, allow a UUID ServiceAccount:42 through the same table,
  and support an explicit fixed Contact:42 identity predicate.
- Core verifies the same identity-aware policy under a verified tenant
  boundary and rejects tenant/app/storage mismatches.
- No migration was created; historical 000001-000006 and stored authorization
  facts remain unchanged.

### Remaining limitations and next gate

This completes the first Resource/Context/ABAC execution slice only.
Authentication and membership are still host responsibilities. No provider
adapter, impersonation/delegation proof, standalone RBAC/direct permissions,
standalone ReBAC/GBAC, standalone revision store/cache or persistence
migration is claimed. Existing authorization stores remain TenantResource
compatibility APIs. The next work is the coordinated identity/boundary
storage model and RBAC/direct-permission cutover, followed by ReBAC/GBAC
and boundary-aware revisions/cache. Do not start delegation yet.
