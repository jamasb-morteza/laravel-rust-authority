# Roadmap

Status: initial development; an implemented subset is not a completed phase.
All items require security, equivalence, documentation and appropriate concurrency tests.

| Phase | Stable IDs and scope | Acceptance gate |
|---|---|---|
| A | AUTH-A01 capability audit; AUTH-A02 Rust/dependencies; AUTH-A03 semantics; AUTH-A04 threats; AUTH-A05 workspace; AUTH-A06 API compatibility | Installed source and compiled APIs; ADRs and dependency audit |
| B | AUTH-B01 IDs; AUTH-B02 context; AUTH-B03 resources/abilities; AUTH-B04 AST; AUTH-B05 validation; AUTH-B06 decisions; AUTH-B07 normalization; AUTH-B08 boundaries | Negative and compile-fail tests; missing/null behavior |
| C | AUTH-C01 provider; AUTH-C02 config; AUTH-C03 container; AUTH-C04 policies; AUTH-C05 queries; AUTH-C06 migrations; AUTH-C07 test app | Native framework boot and real PostgreSQL integration |
| D | AUTH-D01 compiler; AUTH-D02 checks; AUTH-D03 row filtering; AUTH-D04 composition; AUTH-D05 pagination/count; AUTH-D06 search/aggregates; AUTH-D07 batch; AUTH-D08 projections; AUTH-D09 equivalence | SQL and single checks match, no bypass |
| E | AUTH-E01 RBAC; AUTH-E02 hierarchy; AUTH-E03 direct permissions; AUTH-E04 ABAC; AUTH-E05 ReBAC; AUTH-E06 inheritance; AUTH-E07 grants; AUTH-E08 delegation; AUTH-E09 expiration/revocation; AUTH-E10 separation of duties | Transactional state and bounded graph tests |
| F | AUTH-F01 tenancy; AUTH-F02 objects; AUTH-F03 fields; AUTH-F04 dynamic schemas; AUTH-F05 organizational scopes; AUTH-F06 targets; AUTH-F07 mutation; AUTH-F08 transitions; AUTH-F09 proofs; AUTH-F10 administration | No cross-tenant/field leakage or escalation; transactional revalidation |
| G | AUTH-G01 request memo; AUTH-G02 bounded local cache; AUTH-G03 distributed cache; AUTH-G04 revisions; AUTH-G05 outbox; AUTH-G06 locks; AUTH-G07 single-flight; AUTH-G08 processes; AUTH-G09 recovery; AUTH-G10 revocation | Authoritative revision checks; multi-process failure tests |
| H | AUTH-H01 facade; AUTH-H02 extensions; AUTH-H03 derives; AUTH-H04 typed DSL; AUTH-H05 parser; AUTH-H06 diagnostics; AUTH-H07 commands; AUTH-H08 test helpers | Compile examples, malformed input denied |
| I | AUTH-I01 inspector; AUTH-I02 explanation; AUTH-I03 simulation; AUTH-I04 versioning; AUTH-I05 impact; AUTH-I06 audit; AUTH-I07 events; AUTH-I08 queues/scheduler; AUTH-I09 metrics; AUTH-I10 optional UI | Privileged inspection; durable audit; privacy tests |
| J | AUTH-J01 RLS feasibility; AUTH-J02 transaction context; AUTH-J03 policies; AUTH-J04 pool isolation; AUTH-J05 bypass auditing | Real PostgreSQL with non-owner role |
| K | AUTH-K01 basic; AUTH-K02 SaaS; AUTH-K03 file manager; AUTH-K04 dynamic CRM; AUTH-K05 distributed | End-to-end reference applications |
| L | AUTH-L01 unit; AUTH-L02 PostgreSQL; AUTH-L03 Redis; AUTH-L04 property; AUTH-L05 compile-fail; AUTH-L06 fuzz; AUTH-L07 stress; AUTH-L08 benchmarks; AUTH-L09 dependency review; AUTH-L10 independent review; AUTH-L11 docs; AUTH-L12 upgrades; AUTH-L13 release | Reproducible tests and independent review |

First slice: typed resource and ability, trusted host context, allow/deny and tenant
boundary, native policy/provider/query, real PostgreSQL equivalence, versioned cache,
revocation, initial tenant-scoped RBAC and direct permissions. The static expression
engine supports non-null typed boolean/integer/UUID schema values with missing/null
referenced fields failing closed. No feature is production-ready until all applicable
gates pass.


## Current implementation evidence (2026-12-03)

- AUTH-A03/A04/A05: initial semantics, threat model and workspace established; security review remains open.
- AUTH-A01/A02/A06: 0.1.5 source audit and compiled API evidence for the initial subset; full capability and transitive license/security audit pending.
- AUTH-B01/B02/B03/B04/B05/B06/B07/B08: bigint/UUID identifiers, typed static-resource DSL, validation, explanations and tenant boundaries implemented; richer attributes and dynamic schemas remain open.
- AUTH-C01/C03/C04/C05/C06/C07: initial service provider, container, async policy, native query, migration and integration fixture implemented; complete configuration, model extensions, HTTP integration remain open.
- AUTH-D01/D02/D03/D04/D05/D09: native SQL predicate lowering, resource checks, restricted ID scopes, counts/keyset pagination and basic in-memory/SQL equivalence verified. Arbitrary joins, projection, search, aggregates and batch execution remain planned.
- AUTH-G02/G04/G05/G10: bounded local compiled-plan cache, authoritative tenant revision, transactional mutation and sequential stale-scope/revocation tests implemented; distributed cache/outbox, atomic locks, single-flight, multi-process tests and TTL remain planned.
- AUTH-H01: experimental facade implemented, with core-only feature configuration.
- AUTH-L01/L02/L05: initial unit, live PostgreSQL and compile-fail tests passed; not comprehensive.
- First vertical slice now includes static ABAC/ownership, tenant-scoped RBAC, direct permissions and bounded DAG role hierarchy, locked-resource denial, PostgreSQL revision fencing and transactional revocation. Initial opt-in ReBAC and GBAC now participate in the same SQL predicate; production security and mutation authorization are not implemented.

## Phase B / H04 progress (2026-12-03)
- AUTH-B01/B02/B03: associated resource, tenant and principal IDs with native
  i64/UUID representations; context and resource-branded IDs. Custom
  representation mapping, guest/service/delegation identities, richer trusted
  contextual attributes and non-tenant resources remain open.
- AUTH-B04/B05/B07 and AUTH-H04: typed static DSL, bounded membership,
  field-to-field and context comparisons, complete static policy validation
  independent of context, normalization and immutable ValidatedPolicy.
  Dynamic schemas, strings, decimals, time types and richer expressions remain.
- AUTH-B06/B08: internal reason codes and non-overridable required constraints;
  no per-policy matched IDs, obligations or audit traces yet.
- AUTH-C05/C06, AUTH-D01/D02/D03/D05/D09: native UUID/integer SQL lowering,
  typed pagination, 243-case live SQL equivalence fixture; migration upgrade.
- AUTH-G02/G04/G10: type-tagged revision keys, upfront policy validation,
  bigint and UUID revocation isolation verified. Distributed guarantees remain.
- AUTH-L01/L02/L05: initial 13 unit, 4 compile-fail, 1 positive doctest, 1 provider and 1 live
  PostgreSQL test. No production-readiness claim.
## Phase E progress (2026-12-03)
- AUTH-E01 (partial): tenant-scoped role create/find/delete, role-permission
  grants, principal-role assignment/revocation, composite tenant FKs and
  correlated EXISTS lowering.
- AUTH-E03 (partial): direct principal Allow/Deny/revoke. Deny overrides static
  and role-derived Allow.
- AUTH-E04 (partial): static typed ABAC is composed with permission paths in
  the same predicate. No dynamic attribute schema or request-supplied policy.
- AUTH-E09 (partial): immediate revocation through the existing tenant revision
  fence; no expiration scheduler or TTL grants.
- AUTH-G04/G10: role, permission and catalog mutations invalidate old scopes;
  failed cross-tenant assignment rolls back its revision increment.
- AUTH-L01/L02: live PostgreSQL 18.7 verifies bigint and UUID principal/tenant
  paths, tenant isolation, role grants, direct Allow/Deny, static Deny
  precedence, cascades and stale-scope rejection.
- AUTH-E02: bounded DAG role hierarchy with multiple inheritance, diamond
  paths, cycle detection, maximum depth 16, transactional closure updates and
  SQL EXISTS integration implemented.
- AUTH-E06 (partial): role permission inheritance is transitive through the
  closure table; non-role inheritance models remain open.
- AUTH-L02: live PostgreSQL tests verify transitive permissions, cycle rejection,
  diamond path preservation, edge removal, closure rebuild, depth-16/17
  boundaries, concurrent opposite-edge serialization, cross-tenant rejection,
  revision rollback and stale-scope invalidation.
- AUTH-E05 (partial): direct principal tuples, explicit userset implication
  edges, one optional relation per ability, bigint/UUID target correlation,
  tenant-bound ObjectRef, native EXISTS integration.
- AUTH-E06 (partial): bounded userset DAG (16 implication edges), incremental
  closure and transactional rebuild on edge removal, alternate paths,
  cycle/depth rejection and concurrent opposite-edge serialization.
- AUTH-L02: live ReBAC tests exercise direct and multi-hop access, mixed
  IDs, missing attributes, static/direct deny, required constraints,
  tenant boundaries, revocation and revision fencing.
- AUTH-E07 (partial): opt-in typed resource-instance Allow/Deny grants for
  direct principals and direct/inherited usersets, native bigint/UUID SQL
  correlation, independent grant identities and irreversible soft revocation.
- AUTH-E09 (partial): half-open validity windows evaluated by PostgreSQL
  statement time; scheduled activation and expiry require no scheduler or
  plan-cache refresh. Revisioned explicit revocation. Expiry cleanup,
  delegation-chain invalidation and operational lifecycle tooling remain open.
- AUTH-L02: live PostgreSQL grant tests cover independent overlapping grants,
  deny precedence across static/RBAC/direct/ReBAC paths, tenant isolation,
  membership revocation, UUID targets and live time transitions in the same
  cached scope.
- Still open: declarative relation schema and typed edge constraints,
  automatic domain lifecycle cleanup, richer relationship expressions,
  role listing, grant-specific conditions, issuer provenance, delegation,
  separation of duties, audits, mutation revalidation, multi-process stress
  and benchmarks.
- Next (joint mandatory P0 prerequisites): AUTH-B10 optional tenancy and
  generic authorization boundaries, designed together with AUTH-B09
  polymorphic security identities and cross-model migration. AUTH-E08
  delegation is blocked until both integration/security gates pass.

## AUTH-B09 — Polymorphic security principals (P0)

Architecture accepted; implementation pending. See ADR 0009 amended by
ADR 0010. Applies to every authorization model, not just role assignment.
Design identity and boundary contracts together before database/API migration.

| Task | Deliverable | Status |
|---|---|---|
| AUTH-B09.01 | Stable entity aliases, typed IDs and validated heterogeneous identity registry | Core foundation implemented; host/storage integration pending |
| AUTH-B09.02 | Separate authenticated actor, effective principal and target; verified context and model adapters | Direct context types only; adapters pending |
| AUTH-B09.03 | Forward migration and explicit legacy namespace mapping; boundary-qualified entity references | Planned |
| AUTH-B09.04 | RBAC polymorphic assignments, role type eligibility, inherited-role checks and direct permissions | Planned |
| AUTH-B09.05 | ABAC typed subject attributes and type-safe ownership comparisons | Planned |
| AUTH-B09.06 | ReBAC direct typed entities, usersets and typed graph endpoints | Planned |
| AUTH-B09.07 | GBAC polymorphic grant recipients and typed resource targets | Planned |
| AUTH-B09.08 | Full identity cache keys, revision/lifecycle invalidation, diagnostics and audit contracts | Planned |
| AUTH-B09.09 | Cross-model collision, migration, tenant, eligibility, actor spoofing, SQL equivalence and compile-fail tests | Core identity tests and model-ID compile-fail passed; SQL matrix pending |

Gate: no type-ID collision, no implicit authority from another model, no
ambiguous legacy backfill, no insecure unqualified-ID fallback. Test both
bigint and UUID entities against the same resource. Only after this gate and AUTH-B10,
continue AUTH-E08 delegation (full actor/issuer/recipient identity,
attenuation, temporal and parent revocation constraints), AUTH-E10 and
remaining phases. Extend the identity contract to row/field/action/target/
organizational scopes, RLS, audit and distributed cache.

## AUTH-B10 — Standalone authorization and optional tenancy (P0)

Architecture accepted; implementation pending. See ADR 0010. Tenant is
not required in the public API, domain schema or application setup.
Standalone authorization and optional trusted tenancy integration share the
same engine. This supersedes tenant-only assumptions in earlier phases.

| Task | Deliverable | Status |
|---|---|---|
| AUTH-B10.01 | Explicit standalone/tenant boundary contract and trusted configuration; no dummy tenant API | Core foundation implemented; execution integration pending |
| AUTH-B10.02 | Optional tenancy resolver/adapter and verified actor/membership context; fail closed if tenant absent | Core missing-context validation; host adapter pending |
| AUTH-B10.03 | Validated resource boundary mappings without mandatory tenant columns; shared policy IR and SQL | Planned |
| AUTH-B10.04 | Boundary-qualified metadata, identities, revisions and forward migration coordinated with B09 | Planned |
| AUTH-B10.05 | RBAC, direct permissions, ABAC, ReBAC and GBAC in standalone and tenant mode | Planned |
| AUTH-B10.06 | Optional organizational/workspace/custom scope constraints; no implicit scope escalation | Planned |
| AUTH-B10.07 | Boundary-aware cache, audit, connection routing, transaction and invalidation contracts | Planned |
| AUTH-B10.08 | Real standalone/no-tenant-column and tenant isolation tests, migration and compatibility gates | Planned |
| AUTH-B10.09 | Provider-specific and separate schema/database topology adapters after capability audit | Planned |

Sequence: establish B10.01 and B09.01 together, design verified contexts
and mappings, then implement the coordinated identity/storage/compiler
migration. No delegation before both P0 gates. Standalone and shared-DB
tenancy are initial mandatory acceptance targets; other topology/provider
support is not claimed until verified.

## Retrospective review — 2026-12-03

See [identity and boundary review](reviews/2026-12-03-identity-boundary-review.md).
The source review covers all previously implemented authorization models,
migrations, the compiler, the cache and native framework integration.
B09/B10 remain P0 and block delegation.

- Initial core contract: BoundaryConfig, AuthorizationBoundary, SecurityId,
  EntityModel/ModelId, IdentityRegistry/EntityIdentity, DirectIdentityContext.
  Standalone has no dummy tenant; type and boundary keys are distinct.
  No integration with stored facts or existing Resource/Plan yet.
- Existing path hardening: permission-bound plans cannot use public
  unversioned query; an absent mapped permission catalog fails closed.
  Revision and publication use the explicit transaction handle; all native
  nested SQL builders use the supplied connection. Missing graph validation
  results abort mutation. Existing live PostgreSQL regression suite passes.
- Next: B09.02/B10.02/B10.03, verified context and validated resource boundary
  mappings integrated into the existing IR; first real standalone resource
  without tenant_id and type-aware subject ownership proof. Coordinate the
  subsequent forward migration and all authorization-model cutovers.
