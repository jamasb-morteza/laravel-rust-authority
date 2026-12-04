# Release candidate 0.1.0 — feature freeze and sign-off record

**Decision: NO-GO for production or crates.io publication.**
Feature freeze begins at the qualification baseline
`773703c761397d55086b8972e225e71af562da1d`.
No new product capabilities, migrations, runtime dependencies, version
bumps or public API changes during qualification. Only release-blocking
bug/security fixes, tests, CI and documentation are in scope. Any source
change invalidates applicable earlier evidence; repeat affected checks
on the final immutable candidate. No release tag or registry publication
until all required gates pass and the owner explicitly approves.

## Evidence at freeze

| Gate | State | Evidence / next action |
|---|---|---|
| Local automated suite | PASS | Qualification baseline: full validate-release.sh, strict Clippy, five references, native upgrade, RBAC/ABAC/ReBAC/GBAC, 100000 libFuzzer runs, zero OSV matches for 407 locked versions |
| Optimized local benchmark | PASS (bounded) | Default optimized profile; dedicated binary; 12.858s workload, correctness/fault checks passed; no production SLO |
| Local logical and physical recovery | PASS (fixture) | pg_dump/restore, pg_basebackup, WAL/PITR, local streaming switchover, eight nonregressing sequences |
| Strict production restore admission | OPEN | Physical sequence allocation differs; independent latest checkpoint and operator review required |
| Hosted CI at qualified candidate SHA | PASS at 0f6f535 | Run 47338775162: 7/7 jobs; repeat after packaging corrections |
| Rust minimum / PG majors | PASS (selected fixtures) | CI stable x PG15.20/16.16/17.12/18.7; Rust 1.99.0 x PG18.7; 25/25 selected fixtures; broader platform/host validation remains |
| Independent security review | OPEN | Independent qualified reviewer, reproducible findings, fixes and independent retest |
| Actual multi-host failover | OPEN | SSH transport fixture passes locally; reachable matching-version authorized peer required; controlled failover and representative soak remain |
| Dependency legal/provenance | OPEN | 407 verified archives, 739 collected notice files, 11 unresolved notices; review upstream provenance, license choice/obligations and fresh advisories |
| Local source package | PASS at baseline | Verified extracted archive build; regenerate against final candidate |
| Registry assembly / signed release | PARTIAL | Five local staged archives assembled without upload, leaf verification passed; exact final hosted checks, full verification, signed provenance and owner approval remain |
| Production deployment | OPEN | Host authentication/approval adapter, database least privilege, operator admission and recovery/rollback runbooks |

Baseline evidence: QUALIFICATION.md, DISTRIBUTED-BENCHMARK.md,
RECOVERY.md, DEPENDENCY-INVENTORY.md, RELEASE-GATES.md and the dated
review records. Passing a local fixture is not approval for deployment.
The repository's normal main-branch CI is distinct from a tagged release,
registry publication or a deployment.

## Independent review handoff

For each item record the exact candidate SHA, reviewer identity/role,
date, artifact SHA-256, test environment, commands, findings and
reproduction evidence, severity, disposition, fix commit and retest.
Do not put credentials, private policy data or exploit details for live
systems in the public issue tracker. Use a private disclosure channel.

Security review scope:
- Boundary and entity registry, fail-closed actor lifecycle and revision
  fencing, PostgreSQL privilege and optional RLS contracts.
- Static/dynamic policy equivalence, malformed input, explicit deny,
  relationship traversal, delegated grant attenuation, mutation atomicity.
- Administrative role/fact/capability changes, separation of duties,
  exact-command approvals, concurrent replay and diagnostic disclosure.
- Host authentication/verifier trust, audit/outbox and cache correctness,
  stale backup restoration and timeline divergence.
- Supply chain, supported versions and deployment integration.

Multi-host acceptance: use separately authorized test hosts, no production
traffic, independently fenced old writer, prove replica replay before
promotion, deny obsolete scopes/sessions/tickets after committed revocation,
verify audit/outbox and data/sequence checkpoint, document recovery
and destructive-test boundaries. Do not equate local multiple processes
or local PostgreSQL instances with multi-host.

Legal review: reconcile the actual third-party notice bundle with the
final target/feature graph, selected SPDX alternatives, source and binary
distribution obligations, native dependencies, upstream provenance,
unresolved archives and fresh advisory/maintenance status. Record explicit
reviewer approval or outstanding exceptions; no legal clearance is implied
by checksum matching.

## Sign-off entries (not yet signed)

| Role | Decision | Evidence reference |
|---|---|---|
| Release maintainer | Local qualification passed; production NO-GO | Baseline qualification and review packet |
| Independent security reviewer | Pending | — |
| Infrastructure / recovery owner | Pending | — |
| License / provenance reviewer | Pending | — |
| Release owner | Pending | — |

A reviewer must not self-certify independence. A report, checksum or CI
badge alone cannot replace a required human approval. The workspace's
publish=false is intentional. The final owner approves the exact immutable
release commit, artifacts, release notes, supported versions, package names
and distribution plan separately.


## Maintainer distribution review

See [dated review](reviews/2026-12-04-final-security-distribution-review.md).
The first candidate's exact CI run passed. Fresh index/archives 407/407,
zero yanked and zero matching OSV advisories. The Linux selected
normal/build graphs include 1/318/328 external packages with no
missing notice-member archive; full lockfile still has 11 unresolved
notice-member reviews. The five individual crates now carry the root MIT
notice and corrected canonical repository metadata. Package-file and
local registry-assembly checks are added to CI. These packaging-only
fixes create a new candidate SHA; do not attach the earlier CI success
to that SHA until it has completed its own checks. No independent
security/legal or production authorization.

Controlled failover harness and actual local SSH transport results: [MULTI-HOST-FAILOVER.md](MULTI-HOST-FAILOVER.md). The remote peer preflight was blocked; no multi-host qualification or admission is asserted.
