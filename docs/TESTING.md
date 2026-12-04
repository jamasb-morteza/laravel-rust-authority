# Testing

Run cargo fmt, check, strict clippy, workspace tests, core-only tests and
rustdoc. scripts/test-postgres.sh creates an isolated ephemeral PostgreSQL
cluster and executes the ignored integration test. scripts/test-consumer.sh
creates an independent temporary Cargo application with the facade dependency,
checks Laravel feature mode and runs core-only. Neither script creates a
Git worktree nor touches a host application database.

## Covered

- Registry aliases, model-branded compile failures, bigint/UUID identity
  equality and collision isolation, mode/config/boundary failures.
- Typed static IR validation and default/explicit deny, required fields and
  shape checks under negation/folding, owner mapping, native IDs.
- Real Laravel provider and native async policy; fresh initial migrations.
- 243-case UUID static policy/SQL matrix plus point/count/keyset equivalence.
- Role hierarchy depth/cycles/diamonds/race, immutable role type eligibility,
  direct permission precedence, cross-boundary rejection.
- Typed ReBAC and graph inheritance, cycle/depth, race, alternate paths,
  revocation. GBAC overlapping grants, usersets, time windows, deny and UUID.
- Standalone table without tenant_id: User:42 vs Contact:42, UUID service
  principal, non-login role holder, all four persisted models, revision cache
  isolation and grant/relationship deny precedence.
- Explicit named connection when ambient default is invalid, bounded batch
  checks (order, duplicates, missing and max size), revision/rollback and
  entity removal with rollback, ID reuse and grant revocation.
- Missing catalog fails closed; unversioned mapped plan rejected.

Additional implemented integration and generated tests are described
below. Remaining: full cross-model property matrices, graph cardinality,
coverage-guided fuzzing, multi-host topology and independent security review.
CI is configured; local success does not prove hosted CI or production security.


## Scope, field and mutation regression tests

Same-context AND-only scope narrowing, wrong-context rejection, row/field
intersection, nullable text projection, wrong field kind, typed patch
compile failures, immutable identity keys, denied field writes, actor
verification failure, absent/foreign/unauthorized row, rejected post-state
rollback, old-scope invalidation, successful lock/unlock transition,
tenant-local duplicate IDs, native bound owned text, direct Deny against
a grant, revocation and expiry during a real row-lock wait. These use public
interfaces with a disposable PostgreSQL fixture and verify observable
results through authorized reads. General mutation/transition/field
semantics and independent review remain pending.


## Administrative role and SoD regression tests

Real PostgreSQL: no capability, unheld role, lost inherited role, exact
capability scope, self and foreign target, failed host verification,
stale policy version, direct Deny, protected assign/revoke, mode changes,
approval required, approval-only initiator rejected, same actor/target
approval rejected, independent approver, revoked approval authority,
host approval consumption rollback, deleted actor/ID reuse, exact
User/Contact identity separation, UUID/standalone actor, direct and
inherited conflicts, intrinsically contradictory hierarchy, existing
assignments on exclusion creation, conflict removal, reversed order,
cross-boundary/self pair rejection, concurrent conflicting assignments
and preservation of revision fence on failure. No large-scale graph
or independent review claim.


## Guarded facts and delegation tests

PostgreSQL public interfaces: action mismatch, denied target/host verification,
self-targeted direct change, grant/revoke direct/role permissions, direct
relationship and ordinary grant issue/revoke. Delegation: explicit opt-in,
non-delegable root rejection, scope/issuer/expiry/depth attenuation, ancestor
recipient rejection, host refusal, cross-tenant recipient, child/grandchild,
current ancestor direct and inherited userset Deny, unsupported static
restrictions, cascade revocation and revision fences, intermediate entity
deletion, standalone UUID actor and bigint recipient, different ability,
live expiry and publication revocation. Large graph stress and independent
security review remain pending.


## Audit and event regression

Real PostgreSQL: initialization revision zero, exact action, UUID actor and
independent approver, typed Contact fact snapshot, request correlation,
ordered bounded pages, rejected cross-config boundary, failed guarded
operation, failed role exclusion after actual fact write, revision reuse
after rollback, historical attribution after entity deletion, policy
publication, native Laravel EventFake and real failing listener/replay.
Integration runs with the default stack; large async test stages and the
generic mutation transaction are boxed to bound debug stack frames.
No performance or independent review claim.


## Dynamic duties and logical schema regression

PostgreSQL: record-specific action conflict in either order, unlabelled
mutation rejected, independent typed actors and tenant-local key isolation,
concurrent conflicting actions, rollback after failed postcondition,
history inspection, exclusion removal and conflicting history rejection.
Dynamic schemas: logical object and tenant isolation, deny precedence,
NULL fail-closed, runtime text bindings, shared in-memory/SQL predicate,
stale revision/version and unknown/mismatched schema rejection. Core tests
cover inactive rules, bounded depth/size, duplicate mappings, invalid
fields, unknown principal, standalone tenant operand, and owned text.
Standalone UUID resources and polymorphic owner shape are tested in the
integration suite. No large-history performance or fuzz claim.


## Organizational and target scope regression

Core: external relationship constraint indeterminate without facts, no
implicit Allow, invalid relation and normalized-away external plan fencing.
PostgreSQL: RBAC intersected with nested team/assigned OR, distinct
polymorphic identities, unscoped/missing permission denial, graph revoke
and stale scope, explicit Deny and unsupported delegation constraints,
typed morph FK correlation, unregistered mapping rejection, independent
field projection, source/target/host verifier denial, inactive and
foreign-tenant destinations, bigint/UUID target slot switching, target
audit, same-release requirement and Standalone UUID source/actor.
No independent review or large-graph benchmark claim.


## Verified context and lifecycle regression

Core: authentication method, mandatory MFA versus password, missing evidence
including negation, invalid generation and unsupported delegation constraints.
PostgreSQL: explicit verified enrollment, missing/denied verification, context
expiry on cached and fresh scopes, generation rotation, stale mutation and
static read, actor suspension/resumption, polymorphic and tenant identity
isolation, delegated-ancestor suspension, deletion rollback and terminal
retirement. Existing native fixtures issue verified contexts through the
public lifecycle interface; fixture-only auto-bootstrap is not a host adapter.


## Persistent dynamic schemas and optional parser

Use --all-features for the full workspace; scripts/test-postgres.sh opts
into dynamic-policy. The independent consumer checks feature-enabled and
core-only installation. Parser tests exercise bounds, UTF-8/escaping,
precedence, numeric/UUID parsing, syntax locations, inactive rule and
unknown storage/ability rejection. PostgreSQL fixtures cover persisted
read equivalence, historical source, version publication, boundary
isolation, contract mismatch, restart load, immutable history, expected
version conflict, duplicate snapshot, concurrent publishers, restore and
empty release. Dedicated fuzz and performance testing remain open.


## Typed transition regression

Core: before/after ordered comparison, conditional state pairs, no-op,
changed/unchanged, missing/mismatched values including negation, schema
and depth validation, compile-fail mixed resource/type operands.
PostgreSQL: denied old state, invalid proposed state, owner preservation,
explicit pre-policy Deny, missing resource and NULL attribute, trigger-
rewritten invalid post-state, rollback, old-scope invalidation, tenant-local
ID isolation, concurrent approvals, SoD history, transition audit, and
Standalone UUID source with target assignment. All fixtures use disposable
PostgreSQL. Independent review, nullable/cross-record semantics and large
contention benchmarks remain open.


## Dynamic object permissions

Core: reserved names, fixed discriminator, duplicate and unknown
permission declarations, mandatory catalog object predicate and external
fact indeterminacy. PostgreSQL: inherited RBAC and direct Allow/Deny,
shared backing table object and ability isolation, same-ID polymorphic
principals, mandatory ABAC and explicit Deny, direct/userset ReBAC,
membership revocation, direct/userset GBAC and Deny precedence, exact
grant revocation, missing/wrong-object target, static catalog/graph
bypass rejection, current release fencing, explicit reset, omitted and
recreated object non-resurrection, Standalone UUID resources and actor.
No dynamic delegation, fact migration or performance claim.


## Field projection and guarded writes

Core: logical field read/write separation, inactive ability and invalid
logical field/type validation. PostgreSQL: multi-field Hidden/authorized
NULL/value, row denial, bounded keyset projection, independent static
direct field Allow/Deny (read and write), all-or-nothing multi-field
patch, post-state guard, wrong logical/physical name, duplicate patch,
wrong value type, boundary and object isolation, discriminator-changing
trigger rollback and stale published policy rejection. Existing suite
also exercises native typed field reads, state transitions and SoD.
Dedicated projection performance and inference testing remain pending.

## Authorized resource service proofs

Compile-fail: wrong ability/resource marker, private constructor, clone
and proof returned from higher-ranked callback. Consumer facade example
constructs the typed policy. PostgreSQL: exact authorized and denied/missing
rows, field Deny/unconfigured/wrong type/duplicate configuration, rejected
actor, stale policy version, statement-time grant expiry while in service,
revision remains unchanged for non-mutating reads, concurrent revocation
blocked by the shared scope then denied on next acquisition, UUID tenant
and standalone UUID with authorized NULL. Initial service/read slice;
optimistic domain version, mutation-specific proofs and load gates remain.


## Protected CRUD and mutation permit regression

Real PostgreSQL: unauthorized anchor/actor, denied stored state,
incomplete fields, native anchor FK and wrong-parent/tenant trigger
rollback, bound text, tenant-local identity collisions, terminal
retirement and grant cleanup, standalone UUID create/delete and no
reuse. Atomic update/delete with denied member, duplicates, empty and
oversized batch, successful two-record operation, exact audit IDs,
stale read scope; a later trigger invalidating an earlier row must
roll back the batch (red/green regression). Single-use update permit:
wrong ability, denied row, unused permit, swallowed invalid patch,
callback error after apply, successful update. Compile-fail checks
reject wrong ability, constructor, double apply and escaped permit.
Dedicated stress/performance and independent review remain open.


## Dynamic permission retention and guarded administration

Real PostgreSQL: reject omitted and changed permission-bearing manifests,
stale revision preview, preserve exact permission IDs and audited
key transition, role/direct Deny and Allow, userset closure, grant
IDs/windows, expired/revoked grants remain inactive, original grant
ID revocation, old policy/scope invalidated, reset/recreate no revival.
Guarded direct/role/relationship/grant operations reject wrong anchor,
verifier, action, self/held role, cross-object target/grant and stale
release; successful independent grants/revokes remain object-scoped.
Changed-manifest mapping and full effective-access impact simulation
are not implemented.


## Field-aware search and reports

Real PostgreSQL static/dynamic searches: hidden and readable NULL
distinction; changes to hidden text/integer values with unchanged
visibility do not affect match/count/order/aggregate; row/field Deny,
field catalog revoke and stale dynamic release, physical column and
unknown/type-invalid field rejection, literal LIKE metacharacters,
multi-filter and stable tie-break, bounded offsets, redacted sorted
projection, exact sum beyond i64, tenant and object isolation, standalone UUID
search/sort/projection, grant revocation and all-NULL summary.
No grouped/full-text, timing or performance claim.


## Distributed consistency and durable delivery

Disposable PostgreSQL integration exercises idempotent registration,
consumer retry/ack, concurrent claims, lease takeover, late-owner
rejection, independent groups, actual worker process exit before ack
and crash replay. Another OS worker commits direct Deny during the
parent's REPEATABLE READ snapshot; the old authorization scope must
return zero and fresh scope must deny. Red/green regression confirms
the need to bypass ambient snapshots.

scripts/test-distributed.sh starts isolated authenticated Redis and
PostgreSQL; exercises optional native manifest cache miss/hit,
digest-mismatched valid source, malformed cache value, contended
atomic lock, unreachable Redis, release version fence. All other
integration scenarios run with the distributed feature enabled.
No existing database or Redis is reset. Cross-machine failover,
writer-outage chaos, dedicated load/stampede benchmarks and independent
review remain open.


## Bounded distributed stress baseline

Run scripts/bench-distributed.py explicitly. Separate authenticated
disposable PostgreSQL and Redis-compatible instances; concurrent
point/batch/count/ReBAC/GBAC, manifest cache direct/warm/cold and
same-key wave, pool exhaustion, concurrent revocation, durable
consumer contention, real cache/writer stop and restart.
Correctness checked per operation, no brittle timing assertions.
DISTRIBUTED-BENCHMARK.md records one measured baseline, resource
sampling limitations and remaining release-scale tests.


## Authoritative inspector and simulation

Real PostgreSQL: exact native row decision equivalence, static
explicit Deny/required constraints/no Allow/NULL attributes, absent
permission catalog, inherited role/direct Deny, direct and userset
relationships, overlapping object Allow/Deny grants, UUID IDs,
other tenant/object and missing rows, expired/unverified context and
stale release. Current/proposed rule simulation compares bounded
population, conflict and impact counts without changing access;
dynamic candidate object/permission-map mismatch rejected.
Reports contain no raw domain data. GuardedOperator adds explicit separate
row authorization, independent approval and committed read audit; raw
inspection still requires trusted host access control.


## Optional PostgreSQL tenant RLS

The disposable integration runner provides a private Unix socket and
ordinary non-owner login with a one-connection pool when postgres-rls
is enabled. Tests cover explicit installation and audit, native bigint/
UUID tenant IDs, absence of context, pooled commit/rollback reuse and stale session settings,
cross-tenant insert/update/delete, native compiled row IDs under RLS,
stale version/revision, expiry/suspension, terminal resource retirement, nested transactions, owner
audit and policy fingerprint drift. scripts/test-distributed.sh enables
the feature; no real database or application role is modified.

For a fast isolated RLS iteration, set AUTHORITY_TEST_RLS_ONLY=1 with
scripts/test-distributed.sh; unset it for the complete integration suite.


## Independent executable reference application

scripts/test-references.sh builds/lints the independently locked
examples/reference-app manifest, then runs all five AUTH-K backend
scenarios on disposable PostgreSQL/Redis. Real native provider
migrations, domain membership verifier, standalone guarded services,
UUID-tenant RBAC and non-owner RLS, file sharing/anchored create/
terminal delete, dynamic CRM field restrictions and retention, separate
OS process revocation and durable consumer retry/restart. CI runs
this alongside the package integration suite. No existing host
service, authentication session or external product is used.


## Developer experience

Core-only derive tests validate generated metadata, typed fields and
compile-fail cases. All-features tests include ability markers.
Native console integration runs commands with the actual provider,
writer and typed boundary, rejects malformed/missing tenants and
page limits, validates registry and audit head, and tests native
typed actor verification and bounded query assertions (including
connection failure). The independently locked reference app uses
derive, ModelIdExt/ResourceIdExt and test-helpers in live scenarios.


## Release validation: generated properties, mutation fuzzing and upgrade

The core public-seam suite uses fixed SplitMix64 seeds, independently
specified Boolean oracles, rule-order invariance, additional Deny monotonicity,
and missing/wrong-type rejection. 512 static policies x 32 rows and 256
dynamic manifests x 32 rows. Native SQL tests exercise 32 policy/context
combinations x 63 nullable rows (2016 decisions), point/batch/count/keyset
equivalence against a separate oracle. The parser mutation campaign uses
valid UTF-8, structured seeds, insertion/removal/replacement/duplication,
Unicode/control characters, oversized and excessive-depth inputs; checks
diagnostic positions and accepted-plan tenant/discriminator invariants.
Default 20000 mutations, explicit AUTHORITY_FUZZ_CASES=250000 for validation.
No coverage-guided fuzzer or shrinker is claimed.

The separate migration fixture registers the historical six migrations
with the native app, provisions real authorization and audit state, upgrades
using the current provider and repeats migrate. Existing decisions, revision,
policy version and event history survive; the new operator audit works.
All cases run only on disposable PostgreSQL. See RELEASE-GATES.md.


## Durable administrative approvals and protected publication

Disposable PostgreSQL: separate actual initiator/approver permissions,
self-approval/unauthorized actor rejection, exact anchor/command mismatch,
wrong approver, host refusal, TTL, cancellation, intervening revision,
revocation, forced database error after ticket consumption (rollback),
concurrent single-use execution, immutable terminal history, audit
attribution, existing role approval modes, static artifact/version binding,
dynamic source/reset mismatch, object/grant validity mismatch, retained
release publication and old-scope fence. Configured guarded fact services
reject ordinary change() without approval. The migration fixture applies
both additive operator-audit and approval migrations with existing state.

scripts/fuzz-manifest.sh builds the actual core with LLVM SanitizerCoverage
and links system libFuzzer in a temporary directory. Corpus and dictionary
cover row/field rules, permission declarations, literals and malformed
syntax. It exercises parser/schema/field/compiler diagnostic and tenant/
discriminator invariants. It is coverage-guided crash/invariant testing,
not ASan/UBSan or comprehensive coverage of DB code. Bounded runs and
preserved failure artifacts under target/authority-fuzz-artifacts.


## Final guarded workflows

Migration 000009 links read approvals to the same boundary/revision's
operator audit and preserves terminal mutation tickets. The dedicated
workflow fixture covers static and dynamic exact read approval,
concurrent replay, audit rollback, and all six guarded role-definition
operations with graph/type/SoD validation. Separate native application
processes share only the disposable PostgreSQL writer, not caches/pools.
See FINAL-WORKFLOWS.md. Dependency archive verification and license
metadata inventory are described in DEPENDENCY-INVENTORY.md.


## Production gate fixtures

The protected_capability_provisioning fixture validates current recipient
eligibility, exact mode, independent actors, rollback, replay, actual
role administration and suspended-recipient revocation. The separate
test-backup-restore.sh fixture executes real custom pg_dump/pg_restore
against a disposable PostgreSQL cluster, demonstrating stale resurrection,
same-revision read terminal-state mismatch, current checkpoint match,
restored deny/lifecycle/approval/audit/consumer state. Both are included
in automated validation and CI. See RECOVERY.md.


## Final release qualification

The dedicated distributed_bench target contains the same stress
workload using common fixture definitions. test-physical-recovery.sh
tests real local PostgreSQL WAL archive, verified physical base backup,
two named recovery targets and a planned streaming standby promotion.
It is included in validate-release.sh and CI; no production DB or
multi-host service is used. test-postgres-matrix.py runs five native
security fixtures on isolated official images (no external DB URLs).
See QUALIFICATION.md for local evidence and unvalidated matrix cells.
