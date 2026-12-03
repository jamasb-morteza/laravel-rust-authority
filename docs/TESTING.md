# Testing
Unit: tenant, allow/deny, default deny, schema validation, missing values and
permission-catalog validation. Compile-fail: cross-resource ability and typed
field mismatches. Integration: native policy/provider, PostgreSQL SQL/row
equivalence, NULL/negation and transactional revision fencing. No production
readiness until Redis/distributed failure, concurrency and independent review.

Initial validation: cargo fmt/check/clippy -D warnings, workspace tests, core-only
tests and rustdoc pass. The initial baseline had 7 core unit tests, 1 compile-fail
doctest, 1 provider boot test and 1 live PostgreSQL 18.7 integration test. Live fixture exercises
native migrations/policies, SQL/point/in-memory equivalence, NULL protection,
tenant-separated cache, revision rollback, committed ownership revocation,
old-scope rejection and monotonic policy publication. The runner provisions
and cleans up an isolated loopback PostgreSQL cluster; no application database
is changed. Run `scripts/test-postgres.sh` (requires PostgreSQL server tools).
No benchmarks or distributed concurrency test results yet.

## Phase B expansion
12 core unit tests, 4 compile-fail doctests, 1 positive doctest, 1 provider boot test, 1 live
PostgreSQL integration test. Live fixture exercises 243 UUID deal rows
covering tenant, owner, amount, stage and lock state combinations. Compare
Rust evaluation against native SQL scope, count and every individual check;
test UUID keyset paging, stale UUID revision fencing, bigint/UUID tenant
separation and preservation of pre-existing revision values through the
forward migration. Test incorrect field declaration, invalid inactive
ability, ordered comparison type, unbounded list iterator and normalization
with missing fields. No performance benchmarks or multi-process tests yet.


## Phase E initial RBAC/direct-permission slice
13 core unit tests, 4 compile-fail doctests, 1 positive doctest, 1 provider
boot test and 1 live PostgreSQL integration test. The live test exercises
tenant catalog provisioning, role creation/lookup, role-permission grants,
principal-role assignment/revocation, direct Allow/Deny/revocation, Deny
precedence over role-derived and static allows, role deletion/cascades,
cross-tenant role rejection, rollback of failed-operation revision changes,
stale-scope invalidation, and UUID tenant/principal RBAC. SQL scopes are
checked against actual persisted rows. The hierarchy fixture additionally
covers transitive role grants, cycle rejection with revision rollback,
diamond inheritance, alternate-path preservation after edge removal,
closure rebuilding, exact depth-16 acceptance/depth-17 rejection, concurrent
opposite-edge serialization, cross-tenant inheritance rejection, and stale
scope invalidation after hierarchy mutations. Multi-process, stress, fuzz,
and performance tests beyond this focused concurrency case remain open.

## ReBAC integration

The isolated PostgreSQL fixture also covers direct and multi-hop
Team -> Workspace -> Folder -> File authorization, mixed bigint/UUID IDs,
wrong relation, static/direct deny, NULL and mandatory-constraint rejection,
tenant mismatch and tenant-scoped isolation, duplicate grants, diamond
alternate paths, direct/indirect revocation, cycle rollback, depth-17
rejection and concurrent opposite edges. UUID resource checks use native
UUID column correlation. These checks are in the existing live integration
test, not independent test binaries. Large graph, multi-process, and
independent security review remain open.

## GBAC integration

The same live PostgreSQL fixture covers opt-in validation, independent
overlapping grants, object-specific Allow/Deny, static/direct/RBAC/ReBAC
deny precedence, group and inherited userset membership, cross-tenant
rejection, stale scope revocation, UUID target correlation and mandatory
constraints. Time tests use PostgreSQL timestamps and pg_sleep to exercise
scheduled Allow and Deny activation, then expiry on the same query scope
without a revision change. The fixture rejects expired issuance and repeated
revocation. No large-scale grant benchmark or delegated-chain tests yet.

## B09/B10 foundation review tests

Core tests cover standalone versus tenant-zero separation, required tenant
context, unexpected tenant in standalone, tenant ID-kind mismatch,
application/storage/tenant key isolation, duplicate/malformed/unknown aliases,
same bigint or UUID across distinct model types, mixed registered ID kinds,
non-login role-bearing entity eligibility and direct actor eligibility.
A model-branded ID compile-fail case prevents User ID substitution for
Contact ID. Real PostgreSQL tests verify unprovisioned mapped catalog
fails closed despite static ownership and the unversioned query rejects
permission plans. Existing revision rollback, cycle/concurrency and time
window tests remain regression gates. These are foundation tests, not
evidence of persisted polymorphic or standalone authorization support.
