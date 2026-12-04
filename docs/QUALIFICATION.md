# Final release qualification

## Scope and status

Qualification work is deliberately separate from product feature development.
The package is still version 0.1.0, with registry publication disabled.
The current work preserves the existing checkout and does not change
runtime authorization semantics, add runtime dependencies or migrations.

### Benchmark target

The stress workload is compiled as a dedicated `distributed_bench`
integration test target, requiring distributed-cache. The native integration
suite and benchmark share the same disposable fixture registry and typed
resource declarations under tests/support. The existing workload and
correctness assertions were retained, including the bounded writer/Redis
fault controller. Cargo no longer optimizes the monolithic postgres
integration test to produce the performance executable. This reduces
the target's code scope, not the cost of compiling all shared dependencies.

```sh
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 scripts/bench-distributed.py
AUTHORITY_BENCH_PROFILE=release CARGO_BUILD_JOBS=4 scripts/bench-distributed.py
```

Record profile, compile time separately from workload, exact toolchain,
server versions, fixture dimensions, throughput/latency and host load.
These local synthetic results do not set a production SLO or prove
multi-host capacity. The actual optimized build completed in 8m 00s with four jobs and
the workload completed in 12.858 seconds, passing all correctness and
fault assertions. Temporary optimized target removed. At 16 point
workers: 2838.677 ops/s, P95 7.436 ms, P99 8.178 ms; at 32 workers:
2020.968 ops/s, P95 28.487 ms, P99 32.276 ms. Full measured table and
conditions are in DISTRIBUTED-BENCHMARK.md. The cold compile remains
expensive; this is one uncontrolled local run, not a production SLO.

### Version matrix

Current executed native environment: Rust/Cargo 1.100.1, PostgreSQL
18.7, Valkey 9.2.1, pinned Laravel Rust 0.1.5. The declared minimum
Rust is 1.99, PostgreSQL target syntax 15+.

```sh
scripts/test-postgres-matrix.py --engine podman 15 16 17 18
# Hosted CI uses --engine docker.
cargo +1.99.0 check --workspace --all-features --locked
cargo +1.99.0 test -p laravel-authority --no-default-features --locked
```

The container matrix compiles the native test binary once, starts one
official image per major on a random loopback port, records actual server
version/image identity, and allocates an isolated fresh database for
each of the five selected SQL/upgrade/approval/role/provisioning fixtures.
It does not run the Unix-socket-specific RLS fixture against containers;
the native full regression remains responsible for that fixture. It
does not claim full workload, backup/restore or RLS qualification on all
majors. CI includes stable x PG15/16/17/18 and Rust 1.99.0 x PG18 jobs.

Local attempt: PostgreSQL 15 image pull failed with registry-1.docker.io
HTTP 403 RBAC access denied (Podman exit 125); no PG15 server started.
PG16 and 17 were not attempted against the same blocked registry.
The temporary Rust 1.99.0 toolchain install reached component download
but timed out after 120 seconds (exit 124); no 1.99 compilation ran.
Its isolated rustup directory was removed. No default/global toolchain
change, sudo installation, proxy bypass or image pruning. Hosted CI
matrix is configured but has not run from this unpushed commit.
Do not declare additional majors or the MSRV validated.

### Physical recovery and local planned switchover

```sh
scripts/test-physical-recovery.sh
```

A new loopback-only primary runs WAL archiving, a native verified
pg_basebackup and a streaming standby. The same application security
fixture creates a pending/consumed/cancelled read approval set, an
authorization deny, lifecycle invalidation, revision and outbox cursor.
The fixture creates named WAL recovery points before consumption and
after revocation, waits for required archive segments, and promotes an
independent local standby only after confirmed replay through the final
flush LSN and stopping the old primary. Two other isolated physical
copies recover via archived WAL to the exact named points.

On PostgreSQL 18.7 all current data-only fingerprints matched the
independently captured current marker, and all eight ascending
noncycling sequence allocation floors were nondecreasing with identical
configuration on both restored current and promoted standby instances.
Exact data-and-sequence fingerprints differed because WAL replay reserved
sequence ranges ahead. This is expected in physical recovery but must
not be silently ignored: the strict recovery gate continues to reject
the mismatch. The separate capture-data/verify-data diagnostic has a
distinct marker format and cannot be accepted by the strict verify
command. It is not a replacement admission gate.

The earlier PITR snapshot failed both the later same-revision read
checkpoint and final data checkpoint. Native application verification
showed the stale snapshot really could resurrect security state; the
current PITR and promoted standby preserved denied permission,
lifecycle generation, terminal tickets, audit links and worker cursor.
This is a verified physical-recovery/planned-switchover fixture on one
machine, not true multi-host failover, network partition, fencing or
automatic promotion/admission. All temporary clusters are removed.

## Independent qualification packet

An independent reviewer should receive the immutable candidate commit,
source-bundle checksum, ADR 0029-0034, SECURITY.md, THREAT-MODEL.md,
APPROVALS.md, FINAL-WORKFLOWS.md, CAPABILITY-ADMINISTRATION.md,
RECOVERY.md, RELEASE-GATES.md, current compatibility evidence and the
third-party notice bundle. Reviewer must be independent of the
implementation. Ask them to test tenant/identity/version fencing,
delegated grant attenuation and revocation, durable approvals/replay,
host verifier trust assumptions, RLS SQL privileges, recovery timeline
divergence and cache/consumer reconciliation, dependency provenance,
and any application-facing adapter. Record findings, severity,
reproduction, fix commit and independent retest. No independent review
or legal clearance was obtained by this work.

Publication requires approval of immutable version/package names,
registry assembly in dependency order, independent consumer verification,
legal/provenance clearance, supported-version and multi-host evidence,
and owner sign-off. Source bundle generation is not public release.
Do not flip publish=false, tag, or publish just because local tests pass.
