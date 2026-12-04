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

## Current implementation (2026-12-03)

Pre-release, library-first. One engine, one public identity contract and six
initial PostgreSQL migrations. No previous release or real authorization data
requires compatibility code. Rewrite initial schema/API as needed before first
release; never reset a host database automatically.

| Area | Verified subset | Remaining |
|---|---|---|
| A | Five-crate workspace (optional derive crate), native Laravel 0.1.5 source audit, ADRs, semantics | Full dependency/license/security audit, version matrix |
| B | Typed native IDs, polymorphic identities, registry, direct context, static AST/validation/normalization and fail-closed boundaries | Host-verified time-limited actor context, lifecycle enrollment/rotation/suspension/retirement implemented; richer subject/context attributes and represented actors pending |
| C | Configured Authority, named native connection, provider/container, migrations, native async policy and PostgreSQL test app | Full host integration, auth resolver adapters, console UX |
| D | Shared IR/SQL, point checks, restricted row IDs, count, keyset, bounded batch checks (D07), AND-only scope narrowing, independent single/multi-field projections, bounded field-aware search/sort/count/integer aggregates and sorted redacted pages | Grouped aggregates, global/full-text search, sorted keyset, richer masking and ability projections |
| E | RBAC, direct allow/deny, immutable entity-type role restrictions, bounded DAGs, static ABAC, ReBAC and expiring/revocable GBAC in standalone and tenant modes; static role exclusions, independent role approval, transactional record-level action SoD and bounded grant delegation | Rich policy expressions, declarative relation schema, advanced delegation E08, general cardinality/workflow-instance SoD E10 |
| F | Standalone/optional shared-DB tenant mapping, typed resource/identity, revisioned entity removal, separate field read rules, typed single-row updates with postconditions and root-transaction revalidation, guarded role and fact administration, runtime logical schemas on trusted typed backing resources, independent static/dynamic field rules, typed transaction-scoped read/update proofs, anchored creation, terminal deletion and atomic bounded update/delete, revision-fenced exact-manifest dynamic permission retention, guarded dynamic fact changes and field-aware static/dynamic query operations | Arbitrary dynamic storage, reviewed changed-manifest permission remapping, guarded dynamic publication, advanced organizational/target scopes, dynamic field permission catalogs, cross-record/nullable transitions, dynamic CRUD, bulk create/target assignment, create/delete-specific proofs, broader administration |
| G | Bounded local immutable-plan cache with local single-flight, full actor/principal identity key, current writer revision fences, optional digest-verified shared manifest source cache and native atomic fill locks, durable leased revision consumers, cross-process revocation/recovery | Request memo, distributed compiled artifact cache, stronger coalescing, production metrics export/aggregation, multi-host failover and larger optimized-build benchmarks |
| H | Facade, typed DSL, dynamic manifest parser/diagnostics, typed model/resource extensions, optional derives, native opt-in read-only console commands, bounded test assertions and independent consumer | Broader derive declarations, host-specific CLI inspection/compilation/cache/graph workflows, reusable fixture/property helpers |
| I | Core and authoritative row explanation, bounded effective permission inspector with native permission-path evidence, static/dynamic same-fact simulation and sampled impact, monotonic policy version, durable administrative audit, replayable native revision event relay and leased durable consumer checkpoints; opt-in native queue/scheduler, aggregate worker metrics and authorization/cache/SQL observability | Full fact/field provenance, whole-release/fact impact, denial audit/retention, production metrics export/aggregation, optional UI |
| J | Optional native tenant/lifecycle/revision RLS, explicit install, scoped transaction and ordinary-login audit, same-transaction authorized ID page | Full row/field/mutation integration, broader schemas, pool/failover, performance, independent review |
| K | Independent locked executable facade consumer with five real backend scenarios: standalone, SaaS/RLS, file metadata, dynamic CRM, distributed | Full deployed HTTP/UI apps, production auth adapters and actual host integrations |
| L | Unit, compile-fail, real PG/Redis-compatible integration, strict lint, consumer smoke, bounded correctness-checked stress/fault and performance baseline, generated policy/SQL properties, parser mutation fuzz, forward upgrade and exact lockfile advisory screen | Broader property/coverage-guided fuzz, larger release-profile workloads, soak/multi-host failover, independent review, package/release |

## AUTH-B09 — Polymorphic identities (P0)

| Task | Status |
|---|---|
| B09.01 | Registered type aliases and native ID kind, persisted type registry; passed |
| B09.02 | Verified direct actor context with host verification, authentication method, generation and expiry; represented principals and broader contextual attributes pending |
| B09.03 | Single initial boundary-qualified schema and references; fresh PostgreSQL installation passed |
| B09.04 | Polymorphic role assignments/direct permissions, immutable type restrictions and inherited eligibility; passed |
| B09.05 | Fixed type FK, conventional morph pair, heterogeneous native ID owner mapping; richer subject attributes pending |
| B09.06 | Direct typed relationships/usersets and bounded graph closure; passed |
| B09.07 | Polymorphic direct/userset grant recipients and native resource ID kind FK; passed |
| B09.08 | Full verified context cache key, explicit actor lifecycle and revisioned terminal entity removal with audit; distributed invalidation and provider-specific lifecycle integration pending |
| B09.09 | Same-ID model separation, mixed kinds, tenant isolation, eligibility, cache/revision, fresh installation and compile-fail tested; full cross-model stress and adversarial matrix pending |

## AUTH-B10 — Standalone and optional tenancy (P0)

| Task | Status |
|---|---|
| B10.01 | Standalone and explicit typed tenant boundary, host-owned config; passed |
| B10.02 | Trusted host boundary/registry API and fail-closed resolution; native auth/membership provider adapters pending |
| B10.03 | Resource without tenant column or explicit native tenant field; shared IR; passed |
| B10.04 | Boundary-qualified initial metadata and revisions; fresh install passed |
| B10.05 | All four existing models and direct permissions work without tenancy and in shared-DB tenant mode; tested |
| B10.06 | AND-only static narrowing and graph/native-FK organizational predicates implemented; advanced scope registry pending |
| B10.07 | Explicit named connection, actor/principal cache keys, revision/transaction and durable change audit; distributed invalidation pending |
| B10.08 | Live PostgreSQL no-tenant-column, tenant isolation, mixed type IDs and explicit routing tests passed; broader concurrency/security gates pending |
| B10.09 | Provider-specific/schema-per-tenant/database-per-tenant adapters; pending |

## Execution order

1. Complete B09/B10 lifecycle/context, explicit safe scope composition,
   registry/role policy integrity and adversarial test matrix; establish host
   administration and transaction-bound resource revalidation contracts.
2. Finish D04/D06/D08, E08/E10 and F03-F10 in bounded vertical slices; no
   delegation until B09/B10 and mutation revalidation gates pass.
3. G distributed cache and revocation tests, H native API/DX, I observability
   and privileged audit.
4. J RLS feasibility and non-owner/pool tests; K reference apps.
5. L stress/property/fuzz, dependency review, independent security review,
   docs and release packaging. Do not mark the package complete until all
   applicable gates pass.

Library-first invariants: host supplies configuration, registry, identity
mapping, authentication/membership and actual connection. No duplicate domain
model database, fake tenant, implicit global access, guessed native APIs or
compatibility-only principal path. Keep tests and security invariants, not
obsolete source or schemas.

## Transactional update and projection execution slice (2026-12-04)

- AUTH-D04: implemented AND-only narrowing with the same resource/context
  and no permission-state or revision bypass; real PostgreSQL regression.
- AUTH-D08 / F03: initial single-field read policy intersects row and field
  rules; typed/nullable reads and keyset page tested. Multi-field projections,
  field permission catalogs and safe search/aggregate semantics pending.
- AUTH-F07: initial typed single-row UPDATE, immutable ID/tenant keys,
  writable allowlist, trusted host actor verifier, revision/row locks,
  current policy version, exact transaction, authoritative precondition in
  the UPDATE statement and mandatory stored postcondition. Real PG tests for
  Deny, revocation, expired Grant during row lock wait, rollback, bound text
  and tenant-local key collisions. Insert/delete/bulk/related-record
  mutations and full host lifecycle validation pending.
- AUTH-F08/F09: separate before/after predicates and no detached proof;
  general old/new transition expressions, scoped proof types and protected
  mutation administration remain pending.
- AUTH-F05: host-defined static scope restrictions possible; no scope
  registry or implicit inheritance.

See docs/MUTATION-AND-FIELD-POLICIES.md. Next gate: verified context/lifecycle
and trusted administrative mutation authorization; then separation of duties,
dynamic schemas and bounded delegation with attenuation and revocation.


## Administrative role assignment and separation of duties (2026-12-04)

- AUTH-F10: partial, guarded exact-role assignment/revocation in the current
  root writer transaction, explicit non-delegable actor/role capability,
  held-role and direct-deny checks, self-change prevention, policy-version
  verification and trusted host actor/target/approval validation. Explicit
  Manage, ManageWithApproval and Approve modes; approval identity and role
  authority independently rechecked. Bootstrap is separate trusted
  maintenance. No user-facing role-definition, permission, relationship,
  grant or policy-schema administration yet; contextual attenuation is
  host-owned and durable audit remains pending.
- AUTH-E10: static pairwise mutually exclusive effective roles implemented,
  including transitive inheritance and existing assignments; symmetric
  add/remove, transaction rollback, revision fencing and concurrent
  assignment race tested. Initial independent four-eyes approval contract
  tested; the approval workflow itself belongs to the host. Multi-role
  cardinality, dynamic permission/action SoD and cross-alias person-level
  separation pending.
- Standalone with UUID administrator and bigint Contact, same-ID User
  isolation, cross-tenant restrictions, capability revocation and actor
  removal covered in PostgreSQL. No new dependency or migration version;
  initial role hierarchy migration now contains the two needed tables.
- See docs/ADMINISTRATION.md for semantics, trust boundary, and remaining
  gates. Next: broader protected administration and verified context/lifecycle;
  delegation must not bypass the same authority and revalidation rules.

## Guarded facts and bounded delegation (2026-12-04)

- AUTH-F10: extended guarded administrative commands to direct/role
  permissions, relationships and ordinary resource grants using separate
  versioned administrative policies and shared transactional repository
  internals. Exact command/target, self-change and held-role protection;
  host verifier still responsible for contextual attenuation, indirect
  escalation, real identity and approval. Role definitions/schema publication
  and generalized comparison remain pending.
- AUTH-E08: implemented bounded direct Allow delegation (1..4 edges),
  opt-in ability and parent, native same-resource/permission/boundary scope,
  finite attenuated lifetime, typed issuer/recipient eligibility, current
  resource authorization and complete live ancestor validity including
  direct and userset Deny. Principal-sensitive Deny/Require configurations
  rejected. Revocation and entity deletion cascade; publication revokes
  descendants. No bearer/usage-limited/conditional/userset delegation.
- AUTH-E09: extended temporal and revision behavior to descendants.
  Independent grant paths remain separate; deny suspension can recover
  after deny removal, explicit revocation cannot.
- Next: durable audit and dynamic SoD, verified host identity lifecycle,
  dynamic policy schemas and organizational/target scopes. See DELEGATION.md
  and ADMINISTRATION.md for current semantics and limitations.

## Durable audit and native revision events (2026-12-04)

- AUTH-I06: initial committed administrative audit integrated in the shared
  revision transaction; typed actor/approver, optional UUID correlation,
  resource/operation, timestamp, version and revision. Actual allowlisted
  security fact before/after snapshots with cascade and rollback. Trusted
  boundary-filtered writer inspection. No business row payload or raw token
  logging. Denial/read auditing, retention/privacy and external tamper
  evidence remain pending.
- AUTH-I07: initial durable per-boundary event feed and native Laravel
  AuthorizationRevisionChanged relay, bounded pages, caller checkpoint,
  at-least-once replay, native listener failure and retry tested. Domain-
  specific event types, package checkpoint/retry and automated worker
  remain pending. AUTH-I08 queue/scheduler integration remains open.
- Regression: failed role exclusion after fact insertion rolls back the
  fact snapshot and revision; successful guarded approval records both
  actor and approver; history survives entity cleanup; native EventFake
  and real listener failure/replay tested on PostgreSQL. Default-stack
  integration regression fixed by boxing large async transaction/test
  futures. No increased stack requirement or new dependency.
- See AUDIT-AND-EVENTS.md for exact interfaces, privacy and trust boundaries.
  Next: dynamic SoD, verified host context/lifecycle and dynamic schemas.


## Dynamic duties and runtime logical schemas (2026-12-04)

- AUTH-E10: initial dynamic record-level pairwise action exclusion on
  protected single-row mutation. Host binds action; active exclusions
  require a label. Serialized revision and row transaction checks history,
  records only successful postcondition, retains first/last audit revision.
  Reversed pair, add/remove with tracked-history validation, concurrent
  conflicting actions, rollback and full polymorphic identity isolation
  covered. Real-person alias resolution, general cardinality, workflow
  instances/time windows and other protected operations pending.
- AUTH-F04: initial runtime logical object and field/ability mappings to
  host-declared typed backing storage, mandatory object discriminator,
  owned text and polymorphic ownership, bounded structured runtime
  expressions, validation through shared IR and revision-fenced native
  SQL read adapter. Actual runtime physical schema provisioning, persisted
  definition/version registry, parser, dynamic object-specific RBAC/ReBAC/
  GBAC, field policies and protected writes pending. Host publication
  version contract remains explicit; no arbitrary SQL/second engine.
- See DYNAMIC-DUTIES.md and DYNAMIC-SCHEMAS.md. Next: AUTH-F05
  organizational scopes and AUTH-F06 target scopes, with verified host
  context/lifecycle as a shared prerequisite.

## Organizational and target authorization (2026-12-04)

- AUTH-F05: initial composable direct/inherited relationship predicates
  in the existing IR; use Require to restrict existing permissions.
  Typed native FK and single-kind morph target mapping, registered alias
  and kind validation, shared SQL lowering, versioned read, field and
  mutation integration. Nested teams/departments modeled via the existing
  bounded userset graph. No fixed tenant or organization model. Advanced
  mixed-kind FK mapping, scoped role assignment and organization registry
  remain pending.
- AUTH-F06: initial protected single-record target assignment across
  registered resource types. Separate source and destination policies,
  same Authority instance/release/connection, internal typed identity
  patch, source/destination row locks, post-state identity and live target
  revalidation, same audit/revision transaction. Bigint/UUID target
  transitions, denied/foreign/inactive target, rejected source/host verifier,
  revocation and Standalone tested. General multi-target, bulk, moves,
  create/delete, contextual and administrative target restrictions pending.
- See ORGANIZATIONAL-AND-TARGET-SCOPES.md and ADR 0015. Next:
  AUTH-B02 advanced verified authorization context and host lifecycle,
  then persistent dynamic schema registry and parser.

## Verified context and identity lifecycle (2026-12-04)

- AUTH-B02: initial host-verified direct actor context with database-backed
  generation, bounded statement-time expiry, exact authentication method
  expression and fail-closed missing evidence. Native execution requires
  verification; pure structural context is core-only. Full context/revision
  plan cache key and authoritative writer checks.
- AUTH-B09.02/B09.08: explicit actor enrollment, context invalidation,
  suspension and verified resumption; terminal retirement integrated with
  transactional cleanup, native resource fence, grant cascade and audit.
  Suspended grant ancestors cannot authorize descendants. No automatic
  actor provisioning, tenant fallback or identity reuse.
- See IDENTITY-LIFECYCLE.md and ADR 0016 for trusted host contracts.
  Rich contextual attributes, represented actors, per-session revocation,
  provider-specific adapters and independent security/performance review
  remain pending. Next: persistent dynamic schema registry and parser.

## Published dynamic schema registry and parser (2026-12-04)

- AUTH-F04: immutable complete dynamic release snapshots in PostgreSQL,
  prepared typed manifests, exact backing contract/version comparison,
  expected-version publication under existing revision/audit transaction,
  writer-only current load and historical source inspection. No implicit
  carry-forward or same-version rewrite; restore under a new version.
  Standalone and shared database tenancy. Arbitrary physical storage,
  JSON/EAV, dynamic object-specific facts and dynamic fields/mutations remain.
- AUTH-H05: optional dynamic-policy feature, bounded UTF-8 manifest parser
  with declarations, boolean precedence, typed literals, comparisons and
  polymorphic ownership; same DynamicSchema/ValidatedPolicy/IR. No SQL,
  executable policy input or extra dependency. Fuzz testing and broader
  expression syntax remain open.
- AUTH-H06: initial syntax error category, byte offset and line/column,
  semantic schema/ability/policy validation categories. Full semantic
  source spans, richer diagnostics and impact tooling remain pending.
- AUTH-I04: immutable published source history and monotonic restore for
  dynamic definitions. Static release content registry and independent
  schema evolution/migration remain pending.
- See DYNAMIC-SCHEMAS.md and ADR 0017. Next: advanced state transitions
  (AUTH-F08), then dynamic object-specific permission and field policies.

## Typed state transitions (2026-12-04)

- AUTH-F08: typed before()/after() scalar operands, changed()/unchanged(),
  boolean composition and ordered integer comparison in a mandatory
  validated pair constraint. Same root mutation transaction, row lock,
  authoritative before policy and existing postcondition; proposed patch
  and actual stored state both checked against locked original. Composes
  with target assignments and Dynamic SoD. Failed checks roll back data,
  audit, revision and duty history. Pure core simulation and compile-time
  resource/value branding.
- See STATE-TRANSITIONS.md and ADR 0018. Initial single-record native UPDATE
  slice; nullable/heterogeneous identity comparisons, related-record
  transitions, runtime transition definitions, protected creation/deletion,
  merge/bulk and transaction-branded proofs remain pending.
- Next: dynamic object-specific RBAC/ReBAC/GBAC (AUTH-F04), advanced field
  authorization (AUTH-F03), authorized resource types (AUTH-F09).

## Dynamic object-specific permission paths (2026-12-04)

- AUTH-F04: published manifest permission declarations enable direct and
  inherited RBAC, optional direct/userset ReBAC and non-delegable
  direct/userset GBAC in the existing shared predicate IR. Stable typed
  backing resource discriminator fixed by DynamicResource; dynamic
  permission keys and generated terminal relations isolated by boundary,
  backing resource, release, object and logical ability. Catalog provision
  atomic with publication. Trusted fact operations require current
  release, exact object/tenant row and shared revision/audit discipline.
  Ordinary static catalog/relationship/grant paths cannot reuse reserved
  dynamic namespaces. Explicit Deny and Require still constrain Allow.
- New release permission facts do not implicitly carry forward.
  publish rejects replacing a permission-enabled release;
  publish_reset_permissions is explicit trusted replacement, disabling
  old Allows AND Denies. No same-name object resurrection. Atomic fact
  migration/retention, guarded dynamic fact administration, delegation
  and impact tooling remain pending. Backing ABI manifest2; old manifests
  must be re-published. No additional persistence tables or dependency.
- See DYNAMIC-SCHEMAS.md and ADR 0019. Next: AUTH-F03 advanced field
  authorization, including dynamic object field policies, then AUTH-F09
  transaction-branded authorized resource types.

## Independent field authorization (2026-12-04)

- AUTH-F03 / D08: FieldProjection with bounded multi-column redaction,
  explicit Hidden versus authorized NULL/native owned value, same writer
  statement and revision/context fences for all fields. Existing
  FieldReadPolicy shares the FieldRule guard implementation.
- Independent static field Read/Write rule sets and optional static
  permission catalog (no field delegation). Mandatory guards on each
  patched field, applied to locked source/UPDATE and actual stored state;
  whole patch rollback on failure. Existing transition, target, SoD
  and audit contracts retained.
- Dynamic manifests accept read_field/write_field declarations for
  logical ability/field, validated across all modes/abilities. Current
  published policy supports logical-name projection and typed protected
  update; boundary, version and discriminator remain fenced. Missing
  read rules hide and missing write rules deny. No native column access
  or implicit field Allow from row access. No new dependency/table.
- See FIELD-AUTHORIZATION.md and ADR 0020. Dynamic field-specific
  permission catalogs, inference-safe search/sort/aggregate, nullable
  updates, richer masking, field-specific audit, benchmarks and
  independent review remain open.
- Next: AUTH-F09 transaction-branded authorized resource types,
  followed by protected create/delete/bulk and dynamic permission
  migration.

## Transaction-branded authorized resources (2026-12-04)

- AUTH-F09: initial read/service proof types AbilityMarker<R>,
  AuthorizedPolicy<R,M>, opaque Authorized<'scope,'conn,R,M>. Match exact
  ability at construction; private non-cloneable proof, invariant borrow,
  fixed higher-ranked callback result, exact verified context, boundary,
  native resource ID, release and revision. Compile-fail wrong resource/
  ability, forged, cloned and escaping proof.
- Shared boundary revision and resource row locks on root named PostgreSQL
  transaction; revalidate after lock wait, on typed field reads and before
  returning the service result. Independent configured field policies,
  no raw transaction or model, no positive decision cache, no revision
  mutation for a read service. Real PostgreSQL grant expiry, concurrent
  revoke, standalone/tenant UUID and bigint scenarios.
- See AUTHORIZED-RESOURCE-TYPES.md and ADR 0021. Trusted read-only service
  contract; no detached authorization or arbitrary write permit. Optimistic
  resource-version binding, dynamic manifest proof interface and protected
  mutation-specific capability types remain open.
- Next: protected create/delete and bounded bulk operations (AUTH-F07/F09),
  then dynamic permission fact migration, inference-safe search/aggregation,
  and distributed consistency.


## Protected CRUD and bounded mutation permits (2026-12-04)

- AUTH-F07: CreatePolicy with existing independently authorized anchor,
  exact typed input field rules, context-derived tenant, optional
  fixed native anchor FK and actual stored-state/identity verification.
  DeletePolicy shares lifecycle retirement and fact/grant-chain cleanup
  with RevisionStore; exact tenant/ID and live policy in DELETE.
- AUTH-F07/D07: atomic update_many and delete_many (1..64 distinct
  resource IDs), deterministic key ordering, same guarded update
  executor, final postcondition/transition/field rechecks across batch.
  One transactional revision/audit envelope with bounded affected
  resource identities; no host values, alternate schema or dependency.
- AUTH-F09: AuthorizedMutationPolicy and consuming AuthorizedUpdate
  for one exact resource/ability, callback-scoped native transaction,
  successful apply required, final post-state check, no detached or
  arbitrary-write proof. Compile-fail and real PostgreSQL regression.
- See PROTECTED-CRUD.md and ADR 0022. Static execution slice; dynamic
  CRUD, generalized creation target mappings, bulk create/assignment,
  create/delete-specific proof types, nullable values, explicit domain
  versions and stress/security review remain open.
- Next: atomic dynamic permission fact migration/retention at policy
  publication; then guarded dynamic fact administration, inference-safe
  search/aggregation and distributed consistency.


## Dynamic permission retention and guarded administration (2026-12-04)

- AUTH-F04: explicit preview_retention and consuming publish_retained,
  full unchanged permission-bearing manifests and backing contracts;
  revision-fenced inventory, atomic version publication and permission
  key transition with stable IDs. Retain role/direct Allows and Denies,
  relationship terminal IDs/closure, grants and original validity/
  revocation; no copying, same-name resurrection or implicit reset.
  Audit old/new key; old manifests immutable. New definitions get new IDs.
- AUTH-F10: DynamicFactAdministration with exact action, loaded logical
  object/ability/release, separate administrative row policy, live actor
  and target locks, host verifier, direct self/held role/self grant
  checks. Reuse same executor for maintenance and protected operations.
- Real PostgreSQL regression: stale preview, changed/omitted manifest,
  exact identity/effect retention, original grant IDs, expiry/revocation,
  userset and role inheritance, stale policy/guard, cross-object grant
  and relationship denial, protected direct/role/relation/grant changes.
- See DYNAMIC-PERMISSION-RETENTION.md and ADR 0023. Changed-manifest
  remapping, partial retain/reset, guarded publication, full effective
  impact simulation, dynamic delegation and retention/compaction
  policy remain open. No new dependency or migration.
- Next: inference-safe search/sort/aggregation (AUTH-D06/F03),
  followed by distributed revision consistency/cache/locks.


## Field-aware search, sorting and aggregates (2026-12-04)

- AUTH-D06/F03: closed bounded SearchRequest, typed comparisons,
  literal text contains and NULL predicates; independent read guards
  on every filter/sort field, including sort-only count population.
  Native deterministic ordering plus ID tie-break and bounded offset.
- FieldSearch exposes count, IDs, independently redacted sorted
  page_fields and integer_summary (rows, non-null, sum/min/max/avg).
  One aggregate or projection statement on the writer, same row/field
  compiler, version/revision, context, lifecycle and tenant fences.
  SUM/AVG numeric text avoids lossy floats or i64 sum overflow.
- Static FieldProjection and published DynamicPolicy logical names use
  the same executor. Unknown fields/types/bounds fail closed; no raw
  caller SQL or hidden-to-NULL filtering. No new dependency or migration.
- Real PostgreSQL regression: hidden value perturbation, explicit
  field/row Deny, field permission revocation, stale policy/revision
  scope, NULL vs Hidden, literal wildcards, tenant-local IDs and
  dynamic object isolation, deterministic sorted redacted projection.
- See FIELD-AWARE-SEARCH.md and ADR 0024. Initial result-based
  inference protection; policy/visibility inference, grouped reports,
  global/full-text search, sorted keyset, cost/stress/independent
  security review remain open.
- Next: distributed revision consistency/cache/locks and event
  checkpointing (AUTH-G03/G05/G06/G07/G08).


## Distributed consistency, cache and durable consumers (2026-12-04)

- AUTH-G02/G07: synchronous bounded pure plan bind coalesced under the
  existing per-policy cache lock, no await or I/O while held.
- AUTH-G03/G06/G07: optional distributed-cache feature, native Laravel
  named cache/Redis driver and owner-token atomic fill lock. Cache only
  immutable manifest source, writer version/storage contract and
  SHA-256 digest mandatory on every load. Bounded timeout/lease,
  malformed/tampered/contended/unavailable cache falls back to writer;
  no positive decision cache or authoritative Redis revision.
- AUTH-G05/G06/G09: transactional audit envelope is the durable outbox.
  Canonical audit migration adds per-boundary/consumer checkpoint and
  finite owner lease. Atomic exact-next claim, handler outside claim
  transaction, owner/cursor/expiry CAS acknowledgement, retry/restart/
  crash recovery, no revision increment for checkpoint writes.
- AUTH-G08/G10: ordinary authorization queries explicitly bypass
  ambient host transaction snapshots and always use current writer.
  Regression with separate OS worker revocation during REPEATABLE READ;
  process crash after claim recovers same event by expiry. Dedicated
  isolated PostgreSQL and Redis integration runner. No existing app
  services changed.
- See DISTRIBUTED-CONSISTENCY.md and ADR 0025. First distributed slice:
  no cross-machine/failover/stress guarantee, no automatic worker,
  distributed compiled artifact cache, request memo, richer metrics/
  dead-letter/retention, independent security audit or exactly-once.
- Next: distributed stress/benchmark and failure/failover testing
  (AUTH-G08/G09/L03/L07/L08), then operational inspector/diagnostics.


## Distributed stress and benchmark baseline (2026-12-04)

- AUTH-G08/G09/L03/L07/L08: standalone Linux harness owns disposable
  authenticated PG/Redis-compatible servers; no existing service URLs.
  Bounded 1/4/16/32 worker point, batch, count, ReBAC/GBAC and manifest
  cache load tests with independent correctness assertions.
- Four-connection pool exhaustion fails closed; 16-reader concurrent
  Deny with 256 post-commit assertions; eight concurrent durable
  consumers, 146 revisions in order; same-key cold-cache wave.
- Actual Valkey stop/restart, authoritative fallback and native
  cache recovery; actual PostgreSQL stop/restart with warm cache
  fails closed and recovers against the same durable fixture.
- Baseline recorded with throughput, p50/p95/p99 and sampled CPU/RSS
  in DISTRIBUTED-BENCHMARK.md. Cache not faster for small manifest;
  no default change. No new production code/dependency/migration.
- Remaining: release-profile, larger representative graph/tenant
  workload, sorted/search/aggregate workloads, repeated trials,
  soak/open-loop, multi-host failover/partition and independent review.
- Next: operational inspector, explanations, diagnostics and
  policy impact/simulation (AUTH-I01/I02/I03/I05), then remaining
  security, performance and release gates.


## Authoritative inspector and rule simulation (2026-12-04)

- AUTH-I01/I02/H06: trusted inspect_many for exact typed resource IDs,
  bounded to 128 distinct IDs, native writer snapshot, current release/
  revision, actor/retirement/tenant and dynamic object fences. Same
  final SQL predicate and component flags as normal authorization.
- Native mapped permission-path evidence for direct Allow/Deny, role
  inheritance, relationship closure and live object grants, including
  catalog absence vs explicit Deny. Effective decision remains
  authoritative; overlap conflict is local, not a global solver.
- AUTH-I03/I05: validated proposed static rules and candidate dynamic
  manifest row rules for the same logical object/ability and unchanged
  selected permission mapping. Current/proposed reports in one
  statement, exact per-ID impact and aggregate counts. No writes,
  publication, grant reissue or mutation capability.
- See AUTHORIZATION-INSPECTOR.md and ADR 0026. Trusted host must
  authorize and audit inspection separately. Guarded operator
  workflow, full field/fact provenance, fact migration/whole-release
  impact, CLI/UI, historical and multi-context simulation remain open.
- Next: PostgreSQL RLS feasibility and transaction/pool isolation
  (AUTH-J01/J02/J03/J04/J05), then remaining security and release gates.


## Optional PostgreSQL tenant RLS (2026-12-04)

- AUTH-J01/J02: feasibility audit of native Laravel root transaction,
  current writer and existing policy compiler. Opt-in postgres-rls
  for public-schema ordinary bigint/UUID tenant tables only. Bound
  SET LOCAL context with full transaction ID, exact boundary/resource,
  current version/revision, actor generation and expiry.
- AUTH-J03: explicit owner installation of FORCE RLS, restrictive
  USING/WITH CHECK tenant/lifecycle/revision gate and exact role
  permissive policy. Reject existing configurations; native typed
  schema validation and no package-owned role/grant DDL.
  authorized_ids combines the existing compiled row predicate and
  RLS in one root transaction; raw run is tenant-only, not row/field
  permission or mutation proof.
- AUTH-J04/J05: structural actual-login/table/privilege/policy audit,
  expression fingerprints for DDL drift, root transaction/READ
  COMMITTED check and pooled transaction-local isolation.
  Disposable ordinary-role bigint/UUID integration fixture.
- See POSTGRESQL-RLS.md and ADR 0027 for trusted host contracts.
  Custom settings are not credentials; no hostile-SQL isolation,
  automatic full row/field/mutation RLS, partition/standalone,
  comprehensive denial audit or failover/performance guarantee.
- Next: reference consumer integrations (AUTH-K), developer
  experience/operational workflows, and release/security gates.


## Independent executable references (2026-12-04)

- AUTH-K01: standalone editorial app with verified domain membership,
  typed row/field read proof, guarded draft mutation and suspension.
- AUTH-K02: two UUID tenant boundaries sharing tenant-local invoice
  IDs, inherited RBAC, direct Deny, field-aware aggregation and
  separate non-owner RLS reader applying the same mapped ability.
- AUTH-K03: file/folder metadata, direct and userset sharing grants,
  locked-file Deny, anchored creation, guarded terminal deletion and
  revocation. No actual file transport or RoxiFile changes.
- AUTH-K04: logical invoice/ticket schemas, object-specific permissions,
  field redaction/search/write constraints, same-fact simulation and
  exact-manifest retention adding another object. No RoxiRM changes.
- AUTH-K05: native Redis-backed manifest cache, independent process
  commits Deny, stale/fresh scopes fail closed, durable consumer
  retry/checkpoint/restart. No multi-host capacity claim.
- examples/reference-app is an independent locked Cargo application,
  five backend scenario modules, public facade only. scripts/test-references.sh
  compiles and executes all five against disposable PostgreSQL/Redis
  and is included in CI. See REFERENCE-APPLICATIONS.md. Remaining:
  full deployed HTTP/UI reference apps and host-specific integration.
- Next: AUTH-H02/H03/H07/H08 — Developer Experience, native extension/
  derive feasibility, console commands and test helpers; then remaining
  observability, security verification and release gates.


## Developer experience and native console (2026-12-04)

- AUTH-H02: Authority::current native container resolution,
  verify_model_context and typed ModelIdExt/ResourceIdExt, with
  existing verification and authoritative scope semantics.
- AUTH-H03: opt-in authority-derive proc-macro crate, AuthorityResource,
  AuthorityEntity, AuthorityAbility and typed FIELD_* constants.
  Explicit native ID/tenant, validated metadata, core-only build,
  compiler diagnostics, manual traits remain supported.
- AUTH-H07: opt-in native authority:registry/status/audit/roles/health
  and dynamic authority:policies. Bounded exact-boundary read-only
  diagnostics, no generic administrative fact writes or reset.
- AUTH-H08: opt-in testing module, assert_policy/assert_batch/assert_page
  with native errors propagated; independent reference consumer uses
  derives, extensions and assertions. Core-only and compile-fail
  tests; native console integration with actual PostgreSQL.
- See DEVELOPER-EXPERIENCE.md and ADR 0028. Remaining: full CLI
  policy/cache/graph/cleanup workflows, dynamic/schema/relationship
  derives, broader reusable fixtures/property generators, real
  host authentication adapters and independent security review.
- Native queue/scheduler integration and initial operational metrics
  implemented in the following slice.

## Native revision workers and operational metrics (2026-12-04)

- AUTH-I08: explicit provider registration and native Laravel Rust job and
  scheduler integration. Trusted opaque alias, bounded 1..500 delivery
  batches, native retry/backoff/timeout, PostgreSQL owner-token lease and
  checkpoint; no queue-derived authorization decision. Native relay
  rejects ambient transactions before delivering/acknowledging events.
- AUTH-I09 (worker observability): aggregate process-local completion,
  failure, interruption, in-flight, idle, contention, acknowledged
  revisions, batch limit and runtime counters; exact-boundary writer
  status for backlog and lease. No tenant/actor/fact labels or raw listener
  error in the job result. Host owns exporters and failed-job storage.
- Dedicated disposable PostgreSQL test wired into CI: real scheduler,
  database queue payload, listener failure/retry, busy/idle outcomes,
  transaction rejection and metrics; unit tests for interruption and
  unknown worker configuration. See REVISION-WORKERS.md and ADR 0029.
- Broader AUTH-I09 package telemetry is implemented in the next slice.
  Custom dead-letter or configurable retry, retention, guarded/audited
  operator workflows and optional UI remain separate.

## Authorization and cache observability (2026-12-04)

- AUTH-I09: host-owned opt-in AuthorityMetrics shared across Authority
  clones and container-resolved policies. Fixed 14 operation buckets and
  18 event counters, cumulative elapsed time, success/failure/interruption
  and in-flight counts. No arbitrary labels, raw SQL, errors or identifiers.
- Local immutable-plan cache hit/miss/eviction/bypass and shared manifest
  hit/miss, digest rejection, read/store/write/lock/release failures and
  writer load counters. Writer digest/revision checks remain authoritative.
- Native SQL wall time for point/count/batch/page, fields/search/aggregate,
  inspector, writer revision and dynamic manifest reads, plus dynamic
  policy load, plan bind and recorded revision mutation timings. Boolean
  point/batch outcomes separate from SQL failures; no final decision cache.
- Dedicated PostgreSQL fixture and distributed cache regressions wired
  into CI; see OBSERVABILITY.md and ADR 0030. Production exporter,
  cross-process aggregation/retention, latency distributions and
  telemetry performance characterization remain host/release concerns.
  No independent security review or universal SQL instrumentation claimed.
- Guarded/audited operator diagnostics implemented in the following slice.

## Guarded operator workflows (2026-12-04)

- AUTH-I01/I03/I05: fixed-action GuardedOperator with separately configured
  operator and approval row policies, exact bounded IDs, live subject,
  independent approval for simulation and summary-only impact; static
  and dynamic same-fact diagnostics through the shared native inspector.
  Dynamic boundary/object/ability and permission mapping retained.
- AUTH-I06: root READ COMMITTED boundary/domain row locks and explicit
  native transaction-bound inspector SELECT. Recheck guards; separate
  append-only operator audit commits before disclosure, no revision or
  outbox increment. Explicit authenticated denials omit target identities.
  Fail closed on audit/commit failure. Dedicated PostgreSQL fixture and CI.
- Existing protected administrative mutation and role assignment SoD
  remain separate. Host approval evidence/replay policy and real-person
  independence, protected publication/role definition and independent
  fact-change approvals, broader denial audit/retention, full provenance,
  whole-release impact and optional UI remain open.
- See GUARDED-OPERATORS.md and ADR 0031. Next: AUTH-L security hardening,
  property/fuzz and release validation, with independent review as a
  separate gate.


## AUTH-L pre-release validation (2026-12-04)

- L01/L02/L03/L05: strict workspace/core/derive, native PG/Redis,
  compile-fail and five independently locked reference scenarios.
- L04: deterministic static 16384, dynamic 8192 and PostgreSQL 2016
  generated decisions plus metamorphic/malformed-input invariants.
- L06: bounded 250000-input mutation campaign on parser and compiler;
  coverage-guided fuzzing, corpus minimization and larger property
  generators remain pending.
- L07/L08: repeat disposable service stress/fault baseline; optimized
  profile option available, larger/optimized/multi-host/soak and SLOs open.
- L09: both lockfiles, 407 unique registry versions, OSV advisory match
  count zero on this run; full provenance/license/yank and MSRV review open.
- L10: internal readiness review, not independent review.
- L11/L12: integrated release-gate documentation and native six-to-seven
  migration test preserving existing decisions, audit and revision.
  Supported-version, backup/restore matrix remains open.
- L13: NO-GO; publish=false retained. No release publication or tag.
  scripts/validate-release.sh runs automated checks; RELEASE-GATES.md
  defines manual acceptance criteria. Next: resolve remaining L10/L06/
  L07/L08/L09/L12 gates and outstanding administrative workflow work.


## Final administrative hardening (2026-12-04)

- Durable tickets: additive migration 000008, exact SHA-256 typed command,
  requester/approver identity generations, active version/reviewed revision,
  short bounded TTL, terminal cancellation and atomic consumption with
  existing audit mutation. Independent real-person/target checks remain
  mandatory host verification. Strict intervening-revision invalidation.
- Configured role and static/dynamic fact administration: independent
  approval scopes, single-use tickets, no ticketless bypass on configured
  services, exact fact/anchor/object binding; existing executors reused.
- Protected static artifact version and complete dynamic snapshot
  publication with explicit reset/retention, exact candidate binding and
  shared atomic version/fact/audit changes. Host static artifact attestation
  and raw trusted maintenance separation remain explicit.
- AUTH-L06: stable-Rust LLVM libFuzzer coverage-guided parser/schema/
  compiler campaign with corpus, dictionary and disposable build. CI
  configured. Sanitizers, long/multi-target campaigns and DB fuzz remain open.
- AUTH-L13: pinned versioned path dependencies, package metadata,
  crate file inventory and locally verified clean-commit source bundle;
  full registry archive assembly blocked by unpublished internal crates.
  No public publication/tag/push; publish=false retained.
- See APPROVALS.md, ADR 0032 and RELEASE-GATES.md. Remaining:
  durable read-operator approval evidence, guarded role-definition changes,
  production host integration, independent security review, full supply-chain/
  license and supported-version review, optimized/long-soak/multi-host
  validation and coordinated public registry release.


## Final authorization workflows (2026-12-04)

- Durable read approvals for Inspect/Simulate/Impact, including dynamic
  manifests. Exact subject/IDs/candidate binding, append-only audit linked
  consumption, no revision increment, atomic disclosure after commit.
  Migration 000009. Configured durable workflows deny ticketless run().
- Protected role creation/deletion, type restrictions, inheritance and
  exclusions through RoleDefinitionAdministration and the existing shared
  RBAC executors. Independent approval, exact-command ticket, conservative
  held-role exclusion, existing graph/SoD constraints and rollback.
- Archive/license inventory: all 407 unique registry archives hashed
  against all three lockfiles; embedded metadata and notice names recorded.
  Independent legal/notice/provenance and yanked/maintenance review remains.
- See FINAL-WORKFLOWS.md, DEPENDENCY-INVENTORY.md and ADR 0033.
  Independent cross-process ticket test passed. Optimized profile build
  timed out at 300 seconds before measurements; temporary target removed.
  Actual multi-host network/failover, optimized workload evidence,
  independent security review and publication remain release gates.


## Production release gates (2026-12-04)

- Protected administrative capability provisioning implemented:
  fixed exact grant-mode replacement/revoke, active eligible recipient,
  separate actors and management/approval policies, durable ticket,
  shared RBAC predicate/executor, atomic target/approver audit.
- Logical backup/restore fixture passed: earlier snapshot resurrects
  revoked state, external exact data/sequence checkpoint rejects both
  earlier-revision and same-revision terminal-read rollback; current
  dump matches and preserves deny, generation, audit, consumed/cancelled
  tickets and durable consumer cursor. No automatic failover/admission.
- Third-party notices: 407 verified archives, 739 actual notice files,
  11 unresolved archive notice reviews, unsigned review bundle.
- See CAPABILITY-ADMINISTRATION.md, RECOVERY.md, DEPENDENCY-INVENTORY.md
  and ADR 0034. Independent security/legal/provenance review, actual
  multi-host failover/PITR, supported version matrix, production host
  admission/authentication and coordinated registry release remain open.


- Optimized benchmark retry (four jobs, 600-second cap) timed out
  compiling the integration test before workload execution. Temporary
  target removed; test-profile stress passed. Optimized and multi-host
  validation remain open.


## Final release qualification (2026-12-04)

- Split stress into independent distributed_bench test binary; shared
  disposable fixture model/identity contracts, no workload changes.
- Added explicit Rust/PostgreSQL CI compatibility matrix: stable x
  PG15/16/17/18 and Rust 1.99.0 x PG18, selected native fixtures.
  Local PG15 pull blocked (403), Rust 1.99.0 download timeout; no new
  version support claim or hosted CI run.
- Real local physical base backup verified, WAL archive and two named
  PITR points, streaming standby caught up before fenced old primary
  stop and promotion. Current rows/security state match, all eight
  sequence floors nondecreasing. Exact fingerprint mismatch due to
  WAL sequence reservation remains strict gate; diagnostic row-only
  marker is not admission. Multi-host failover and fencing not tested.
- Review packet and evidence in QUALIFICATION.md and RECOVERY.md.
  Independent review/legal/provenance/host production admission and
  registry publication remain blocked.


- Dedicated default release-profile benchmark completed: cold build
  8m 00s, workload 12.858s, all fault/correctness assertions passed.
  Full local automated pre-release validation passed, including
  physical PITR, 100000 fuzz executions and OSV/archives. No new
  production authorization feature or release publication. Remaining
  qualification is independent external review, version matrix,
  representative long-soak and actual multi-host fencing, legal and
  release-owner approval.


## 0.1.0 feature freeze

Feature freeze begins at the qualified baseline 773703c. No new
product capabilities, migrations, runtime dependencies or API changes
until release qualification. Only blocker fixes, CI/test and
documentation changes are in scope. See RELEASE-CANDIDATE.md for
open sign-off gates. Production and registry publication remain NO-GO.


- Final maintainer review: candidate 0f6f535 hosted CI 7/7, selected
  Rust/PostgreSQL matrix 25/25. Fresh registry/archive 407/407,
  zero yanked/advisory matches. Fixed package MIT notice omission
  and canonical repository metadata; added package content and
  isolated local assembly checks. No feature or runtime change.
  Independent security/legal, real multi-host and publication
  authorization remain open; see RELEASE-CANDIDATE.md.
