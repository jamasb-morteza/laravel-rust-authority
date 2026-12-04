# Internal production release gate review

Base: 86a234e. Scope: capability provisioning, native logical
backup/restore, external checkpoint, dependency notices, release gates.
Maintainer-side standards/spec/security review, not independent review.
No external reviewer or second authorized test host available.

## Checked invariants

- Capability issuance/consumption reuses the same writer boundary lock,
  current revision and policy version, independently configured management/
  approval row scopes and the exact durable ticket. Fixed grant mode or
  revoke, exact recipient/role/anchor, same boundary and current live
  participants. No self/peer provisioning or affected effectively held
  role. Grant requires active enrolled eligible holder and no direct Deny;
  revocation works for suspended/former holders. Shared runtime eligibility
  predicate and bootstrap executor prevent drift. Transactional target/
  approver attribution and audit, no ticketless public service method.
  Explicit trusted host authentication/alias/indirect scope and bootstrap
  maintenance trust remain. A provisioned Manage mode does not imply
  mandatory assignment tickets unless host config requires them.
- No migration/schema change; role administration retains the same
  effective-role/type compatibility and no-direct-Deny semantics.
  The shared predicate adds a query to existing mode lookup, within the
  existing boundary lock; not a new authorization decision or cache.
  Dedicated fixture passed concurrent single-use, changed mode/anchor,
  ineligible recipient/self/foreign anchor/wrong approver, actual
  administration grant and revoke, SQL failure rollback and stale ticket.
- Real pg_dump/pg_restore verified current security-state retention and
  deliberately demonstrated stale backup resurrection. The checkpoint
  must be independently authenticated and current; exact state of public
  authority_* tables, migration ledger and sequence counters is compared
  in read-only repeatable-read inspection with RLS disabled (insufficient
  privilege fails). Both stale snapshots were rejected, including a
  same-revision read-ticket consumption/cancellation divergence; current
  dump matched. This is not online fencing, cryptographic publisher
  authentication, physical recovery or schema/host-state attestation.
  Old runtime sessions/scopes and cache/consumer state need reconciliation;
  promotion/admission remain host-controlled. No production service touched.
- Notice inventory previously missed REUSE LICENSES/ directories; fixed
  and regenerated. 407 archives checksum verified, 739 actual notice
  members collected, 11 without recognized files. Source/README header
  indicators found for five of the unresolved archive versions, not a
  substitute for obtaining actual distribution terms. Bundle stores exact
  manifest inventory and review-required JSON, safe regular-file path
  validation, size bounds and SHA-256. No legal clearance.
- No publication, version bump, registry tag, new branch/worktree or
  new runtime dependency. Tests and scripts are intentionally local and
  disposable. Independent external security/legal review, true multi-host
  failover/PITR, production host integration, supported-version matrix
  and coordinated registry packaging/publication remain hard gates.

## Validation evidence

The dedicated provisioning test passed. The backup/restore test passed
all five native process phases, two independent checkpoint mismatches
and current checkpoint match. The notice bundle checksum was verified.
See RECOVERY.md, CAPABILITY-ADMINISTRATION.md and DEPENDENCY-INVENTORY.md.


The optimized benchmark attempt used the default release profile,
four Cargo jobs and a disposable target directory. It reached compilation
of the monolithic PostgreSQL integration test but timed out after 600
seconds (exit 124), before executing the benchmark. The temporary target
was removed. No optimized throughput/latency result or multi-host
validation claimed. The local test-profile stress/fault fixture passed.

Automated pre-release checks: PASS (native PostgreSQL/Redis, provisioning, restore, five reference apps, stress, 100000 libFuzzer executions and exact OSV/archive checks).
