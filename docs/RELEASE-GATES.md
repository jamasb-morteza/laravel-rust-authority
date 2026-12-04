# Release gates — experimental 0.1.0

**Release decision: NO-GO for production / public registry publication.**
The package is a pre-release source dependency; workspace publish=false
is intentional. Passing automated validation is not authorization to
publish, change registry settings, tag, or deploy.

## Reproduce the automated checks

On a disposable Linux development/test machine with Rust, Python 3.11+,
PostgreSQL and Redis-compatible server/client tools, and Clang/LLVM libFuzzer runtime:

```sh
CARGO_BUILD_JOBS=3 scripts/validate-release.sh
```

All package tests and reference applications use isolated disposable
services. No host database URL, production Redis, application credentials,
Git worktree, release tag or publish operation is used. Cargo reuses the
existing target directory. The script runs strict format/check/clippy,
workspace/core-only/derive tests, rustdoc, independent consumer, live
PostgreSQL/Redis integration, dedicated fixtures, reference app, bounded
stress/fault baseline, coverage-guided manifest fuzzing and committed
lockfile advisory matching. The independent
consumer intentionally resolves its own dependency graph. An unsuccessful
test or incomplete/advisory-matched scan exits nonzero. Set
AUTHORITY_FUZZ_CASES to select the deterministic campaign length (default
250000 for release validation, 20000 for ordinary Cargo tests).

For larger optimized build measurements, explicitly select
AUTHORITY_BENCH_PROFILE=release scripts/bench-distributed.py. The release
profile may consume substantially more disk/build resources. Both test-profile and optimized local baselines are recorded; no
production SLO is asserted.

## Gate matrix

| Gate | Current evidence | Remaining acceptance criteria |
|---|---|---|
| L01 unit | Workspace/core-only/derive suites | Expand on new feature changes |
| L02 PG | Live regression and generated SQL equivalence, dedicated fixtures | Supported server-version matrix, real host adapters |
| L03 Redis | Real Valkey-compatible cache/fault/recovery | Multi-host/failover and deployment topology |
| L04 property | Fixed-seed generated static/dynamic oracle, metamorphic and native SQL cases | Larger cross-model graph/delegation/transition generators and shrinking |
| L05 compile-fail | Rustdoc compile failures for typed fields, model/resource IDs, permits and derive | Extend with new public proof types |
| L06 fuzz | Deterministic mutation campaign plus real LLVM libFuzzer coverage-guided parser/schema/compiler testing | Longer/multi-target campaigns, sanitizers and corpus minimization |
| L07 stress | Bounded local mixed concurrent workload, revocation, contention, pool/Redis/PG outages | Extended soak, graph/tenant scale, multi-host and restore fencing |
| L08 benchmark | Repeated test-profile and dedicated optimized local baseline | Representative workloads, independent trials and SLOs |
| L09 dependency | Public registry source/checksum inventory, OSV matching of three lockfiles; all 407 archive checksums and license metadata/notice paths | Full license/notice review, provenance, all platform/feature graph and fresh advisory scan at release |
| L10 security | Internal threat-model/readiness review and negative regressions | Independent external reviewer and disposition of findings |
| L11 docs | Current API, threat model, validation and known limitations documented | Independent review of operator/host integration docs |
| L12 upgrade | Six-migration historical state -> ninth with native runner; repeat no-op and authorization state preserved | Full supported PostgreSQL/toolchain matrix, backup/restore and first stable schema migration policy |
| L13 release | Source consumer and reference integrations, versioned package metadata, file inventory and verified local source bundle | Explicit publication approval, versioned registry packaging, independent review, signed release provenance and release gates |

L04 and L06 are partial, not claims of complete property/fuzz coverage.
L07/L08 are bounded evidence; L09 is advisory screening rather than
a comprehensive supply-chain or legal review. Do not equate no known
advisory with no vulnerability.

## Recorded automated validation

2026-12-04 on the development machine: Rust 1.100.1, PostgreSQL 18.7,
Valkey 9.2.1. The integrated script completed with
AUTOMATED_PRE_RELEASE_CHECKS=PASS. The expanded mutation campaign ran
250000 cases; the dedicated upgrade/generated SQL/operator/metrics/worker
fixtures and five reference scenarios passed. The two bounded distributed
stress runs passed, including service outage and recovery. All three lockfiles
matched zero advisory records in the live OSV response. Evidence and
benchmark conditions are recorded in the internal review and
DISTRIBUTED-BENCHMARK.md. This is not a hosted CI status.

## Dependency and advisory gate

```sh
scripts/audit-dependencies.py
```

The Python standard-library script checks all three tracked Cargo.lock files
for registry source and SHA-256 checksum metadata, verifies matching
checksum metadata for common package versions, and queries OSV's official
batch endpoint for exact public crates.io name/version pairs. Local
workspace/path crates are excluded. It sends no project source, paths,
credentials or private package data. Pagination is followed, API errors
fail closed, and every matching advisory fails the gate. This is not
binary provenance verification, reachability analysis, a check of
downloaded archive contents or a replacement for RustSec cargo-audit /
cargo-deny. Run the latter with current advisory data and review licenses,
yanked/maintenance warnings and supply-chain policy before publication.

Sources: https://google.github.io/osv.dev/post-v1-querybatch/ and
https://rustsec.org/.

## Release owner checklist

1. Confirm production feature/host contract requirements and outstanding
   roadmap work; do not remove or bypass authentication and verifier contracts.
2. Obtain an independent security review with findings and fix/retest
   evidence; run representative multi-host/failover and optimized stress.
3. Validate declared minimum Rust and supported PostgreSQL versions,
   backups/restores and migration order against realistic prior data.
4. Review full dependency provenance and licensing; re-run advisory scans
   on final resolved dependencies, including the independent consumer.
5. Approve an immutable version and package names; supply versioned
   workspace path dependencies and packaging metadata for registry publish,
   verify each package and exact release source. Keep publication disabled
   until approved. No package is published or tagged by this script.
6. Review API/semver/schema support, release notes, signed artifact
   provenance, incident reporting and distribution/rollback strategy.

Do not label the package production-ready simply because the automated
script passes. Durable diagnostic reads and protected role definitions are implemented.
Protected administrative capability provisioning and a logical backup/
restore checkpoint fixture are implemented. Host admission, retention
and broader authorization scope work remain in ROADMAP.


## Source packaging

```sh
cargo package --workspace --list --locked
scripts/package-source.sh
```

The package inventory includes native migrations and exact crate source.
Workspace dependency versions are explicit and publication remains
disabled. A clean committed Git source bundle is extracted in a disposable
directory and checked with locked all-features and core-only consumer
tests. It includes the root MIT license, migrations, docs and lockfiles,
excludes untracked/ignored files, and is written with SHA-256 checksum
under target/release-bundles. This is an unsigned source artifact, not
a registry release or a binary distribution. Actual full workspace
cargo package assembly could not resolve unpublished internal crates
with publish=false; ordered registry publication/verification and
license/provenance review require explicit release approval.


## Exact archive verification

See DEPENDENCY-INVENTORY.md. All 407 locked public registry archives
were present and SHA-256 verified. CI checks available archives; the
strict archive gate requires all platform archives. Legal notice
review, upstream provenance, yanked/maintenance warnings and fresh
advisory screening remain mandatory for registry release. Cross-process
approval tests do not establish true multi-host failover.


## Final workflow validation

Guarded durable read/role definition checks include a cross-process
single-use assertion against an isolated writer. The release-profile
attempt used two Cargo jobs and a disposable build directory; compilation
exceeded a 300-second timeout (exit 124), before benchmark execution.
Temporary build artifacts were removed. At that point the optimized benchmark remained
unmeasured; the subsequent dedicated target completed (see below). A real
multi-host topology and independent security/legal review remain open.


## Production release gate evidence

See CAPABILITY-ADMINISTRATION.md and RECOVERY.md. Guarded provisioning
and native pg_dump/pg_restore fixtures are part of validate-release.sh
and CI. Independent off-DB exact data/sequence checkpoint rejects stale
snapshots even when read-ticket consumption did not change revision.
Logical local recovery does not prove physical/PITR or multi-host
promotion/failover fencing; production admission is host-owned.

The strict third-party notice artifact contains 739 actual files from
407 verified locked archives, 11 unresolved notice-member reviews and
a SHA-256 checksum. See DEPENDENCY-INVENTORY.md. No legal sign-off,
upstream publisher attestation or external security review.


The second optimized build attempt (four jobs, 600-second wall-clock
budget) timed out compiling the PostgreSQL integration test before
measurement; temporary build artifacts removed. Execute the optimized
workload on a dedicated runner. Production decision remains NO-GO.


## Qualification follow-up

The benchmark now has an independent distributed_bench target and
shared fixture declarations. See QUALIFICATION.md for the compatibility
matrix and local physical WAL/PITR/streaming switchover results.
The physical fixture validates actual restored authorization facts
and eight sequence allocation floors; strict data+sequence marker
mismatch on physical replay requires operational review and must not
be bypassed with the separate data-only diagnostic. Multi-host
failover/fencing, external independent security/legal review, and
untested version combinations remain hard gates. The 1.99.0 download
timed out and local PostgreSQL 15 image pull was denied with 403.


The later dedicated release benchmark completed (default optimized
profile, cold compile 8m 00s, actual workload 12.858s, all correctness/
fault assertions passed). See DISTRIBUTED-BENCHMARK.md for raw
throughput/percentiles. This closes the missing local optimized
baseline only; representative load/long soak and true multi-host
validation remain open. The complete local validate-release.sh
run passed including logical and physical recovery, all five
reference apps, 100000 libFuzzer executions and exact OSV/archive
checks (407 versions, zero advisory matches). Publication remains
NO-GO pending manual release gates.


## Feature freeze and sign-off

The qualification baseline is frozen for 0.1.0. See
[RELEASE-CANDIDATE.md](RELEASE-CANDIDATE.md) for exact evidence,
scope, outstanding gates, independent review handoff and sign-off
roles. Only release-blocking fixes, CI/test and documentation changes
are in scope. Revalidate affected evidence on the final candidate.
Production and registry publication remain NO-GO.


## Final security/distribution review

See reviews/2026-12-04-final-security-distribution-review.md.
CI run 47338775162 on candidate 0f6f535 succeeded (7/7 jobs, 25/25
selected compatibility fixtures). Fresh OSV and archive/index
checks: 407 exact versions, zero advisory matches and zero yanked.
Package-content review found the root MIT text absent from individual
crate archives. All five now carry the identical notice and CI verifies
their inventory; canonical repository URL corrected. Local staged
registry assembly of all five succeeded in a disposable extracted
copy; no upload. Real leaf crate verification passed. Full staged
verification, repeat CI at the corrected SHA, independent review,
legal/provenance and multi-host sign-off remain open.
