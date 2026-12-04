# Distributed stress and performance baseline (AUTH-G08/G09/L03/L07/L08)

Run from the checkout with Rust, PostgreSQL tools and a Redis-compatible
server/client installed on Linux (Valkey also works through the
redis-server/redis-cli compatibility commands):

```bash
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 scripts/bench-distributed.py
```

The harness compiles the independent distributed_bench test binary before
measurement (not the monolithic postgres integration suite), creates its own
authenticated disposable PostgreSQL and Redis instances on loopback
ports, and removes them afterwards. It ignores host database URLs.
Only fixture services can be stopped/restarted by the fault controller.
Never point this test at an application database. The test is ignored
by the ordinary Cargo suite and selected explicitly by the harness.
No timing threshold is used as a correctness test; the workload has
bounded per-operation and overall safety deadlines.

## Recorded baseline

Machine: Intel Core i7-6820HQ (4 cores/8 threads), 23 GiB RAM,
Omarchy, Rust 1.100.1, PostgreSQL 18.7, Valkey 9.2.1 (native Laravel
Redis-compatible driver). Test profile, not a release build; other
desktop workloads were not stopped. One local run, no network RTT
between hosts. Four Tokio runtime threads and four writer connections,
3-second pool acquire timeout, 15-second statement timeout.
PostgreSQL fixture shared_buffers=64MB/max_connections=24.
Fixture contains 3000 file rows in the tested tenant and 3000 rows
in a different tenant, plus 3000 dynamic object rows. Public
authorization APIs provision an inherited role, 64 relationship tuples
and 64 object grants; every tenth tested file is explicitly denied
by a static rule. This is a modest synthetic population, not a
production-sized fact graph or a capacity guarantee.

Recorded run on 2026-12-04, raw rounded values:

| Workload | Workers | Operations | ops/s | P50 ms | P95 ms | P99 ms |
|---|---:|---:|---:|---:|---:|---:|
| Point query + check | 1 | 128 | 455.702 | 1.808 | 3.510 | 8.407 |
| Point query + check | 4 | 512 | 1019.233 | 2.553 | 4.572 | 11.466 |
| Point query + check | 16 | 2048 | 1014.767 | 13.366 | 31.904 | 37.603 |
| Point query + check | 32 | 4096 | 1055.959 | 27.246 | 54.749 | 80.750 |
| Batch 64 | 8 | 256 | 427.648 | 16.105 | 40.610 | 51.163 |
| Authorized count | 4 | 64 | 39.646 | 74.702 | 225.730 | 322.210 |
| ReBAC/GBAC point | 8 | 512 | 1143.156 | 6.696 | 9.643 | 11.409 |
| Manifest direct | 8 | 1024 | 1986.316 | 3.835 | 5.414 | 6.265 |
| Manifest warm configured cache | 8 | 1024 | 1951.550 | 3.924 | 5.731 | 6.865 |
| Manifest cold distinct keys | 8 | 256 | 1181.235 | 6.420 | 9.284 | 10.792 |
| Manifest same-key cold wave | 32 | 32 | 710.030 | 38.293 | 43.182 | 43.606 |
| Redis unavailable | 8 | 32 | 76.010 | 104.812 | 106.171 | 106.420 |

Closed-loop operations include scope acquisition, native database work,
and assertions. Dynamic loads include manifest parsing and a point
check. Warm describes a prepopulated key, not instrumentation proving
every request hit; cold uses a distinct namespace per operation.
Same-key wave tests bounded completion and correct results, not exact
number of database fills. P99 for small populations is descriptive
only. Point throughput saturates around four workers in this setup;
higher concurrency increases tail latency. Batch throughput corresponds
to approximately 27,369 checked IDs/s, not that many independent
transactions/s. Counts over 3000 rows are materially more expensive.
For this small manifest, shared caching did not improve throughput;
keep distributed cache opt-in and measure a larger real workload before
enabling it as a performance optimization. Redis outage adds cache
timeouts (configured 50ms per operation); no automatic circuit breaker
is provided.

## Correctness and fault injection

- Three committed Deny waves, 16 readers each, stale and fresh scopes
  checked on every operation; restoring the permission restores access.
- Actual concurrent Deny against 16 readers: 256 assertions starting
  after commit notification, all denied; measured commit 5.249ms.
  Statements that began before commit are not claimed to be retroactively
  denied. Previous integration suite also exercises independent OS
  process revocation with a stale ambient snapshot.
- Occupy all four writer pool slots; fresh and existing scopes both
  return errors rather than cached Allows (3001.514ms), then recover.
- Eight consumers deliver 146 exact ascending committed revisions
  in 0.129s with no duplicate handler invocation in this healthy run.
  This is not an exactly-once guarantee; expiry/crash can redeliver.
- 32 simultaneous cold loads of one shared manifest complete correctly.
- Stop the actual disposable Valkey process, run 32 checks successfully
  via authoritative fallback, restart and confirm native cache read/write.
- Stop the actual disposable PostgreSQL instance with warm cache and
  a previously authorized scope. Both scope check and manifest load
  fail closed; combined measured time 3002.022ms. Restart the same
  fixture, verify authorization succeeds again. This tests outage/restart,
  not failover to a different server, asynchronous replica or lost data.

## Resource measurements

Entire integration fixture elapsed 19.379s (includes setup, faults and
waits, excludes compilation). Linux /proc sampled about every 250ms
while the child integration process runs. CPU seconds are sampled
deltas; short-lived processes and final intervals may be missed.
Peak summed RSS is not unique/PSS memory and can count shared PG
pages multiple times. Metrics cover owned process trees, not whole
machine utilization or per-request consumption.

| Process tree | Sampled CPU seconds | Peak summed RSS MiB | Peak processes |
|---|---:|---:|---:|
| Rust integration client | 22.290 | 57.11 | 1 |
| PostgreSQL | 12.680 | 201.85 | 13 |
| Valkey | 0.060 | 14.70 | 1 |

The harness prints BENCH/FAULT/RESOURCES lines suitable for recording
and comparing a fresh run. Do not compare absolute values across
machines, different compiler profiles, concurrent host loads or
fixture sizes as a regression gate. No additional runtime dependency
or migration.

## Remaining performance and release work

Repeat optimized-build benchmarks with larger representative data,
vary connection-pool size, graph depth/fanout, delegated chains and
tenant skew, measure field projection/search/aggregate workloads, and
inspect query plans for expensive counts. Include repeated trials,
warm-up, open-loop offered-load/soak tests, multi-host failover,
replica lag/restore fencing, network partition and process-kill
faults, Redis stampede fill-count instrumentation and independent
security review. No production SLO or maximum capacity established.


## AUTH-L validation reruns (2026-12-04)

Same local test-profile fixture (3000 rows per tenant, four worker pool
connections, 64 relationships and 64 grants), following guarded operator
and observability work. Two correctness-checked runs with the machine's
normal concurrent workloads. These are not controlled optimization trials.

| Workload | Workers | First ops/s | Second ops/s | Second P95 ms | Second P99 ms |
|---|---:|---:|---:|---:|---:|
| Point | 1 | 476.578 | 519.286 | 3.269 | 6.093 |
| Point | 4 | 965.048 | 1096.992 | 3.985 | 12.989 |
| Point | 16 | 1437.899 | 1473.338 | 13.482 | 15.313 |
| Point | 32 | 1507.046 | 1490.957 | 24.981 | 28.961 |
| Batch 64 | 8 | 697.995 | 782.876 | 19.847 | 24.841 |
| Authorized count | 4 | 65.788 | 91.727 | 65.130 | 67.382 |
| ReBAC/GBAC point | 8 | 1322.541 | 1499.669 | 7.377 | 9.348 |
| Manifest direct | 8 | 1690.049 | 2187.512 | 4.925 | 5.721 |
| Manifest warm | 8 | 2078.441 | 2225.844 | 4.869 | 5.484 |
| Manifest cold | 8 | 1243.602 | 1502.065 | 6.988 | 8.039 |
| Manifest same-key cold wave | 32 | 863.321 | 871.621 | 35.524 | 35.810 |
| Redis down | 8 | 76.104 | 76.208 | 106.450 | 106.677 |

Both runs passed concurrent revocation, pool exhaustion, outbox,
actual Redis/PG stop and restart, fail-closed and recovery assertions.
Second run: 256 post-commit deny assertions, 146 delivered revisions,
pool exhaustion 3002.541ms, PG outage 3002.598ms, 15.848s total
fixture time. Peak sampled summed RSS: Rust client 59.94 MiB,
PostgreSQL 207.17 MiB, Valkey 14.50 MiB.

The variation between runs and overlapping latency distributions
preclude a reliable speedup claim. Use AUTHORITY_BENCH_PROFILE=release
for an explicitly requested optimized build; no optimized build,
production-scale data or multi-host/long-soak result was recorded here.


## Dedicated release-profile result (2026-12-04)

Actual default optimized Cargo release build completed in 8m 00s
from a cold disposable target with four Cargo jobs. The independent
distributed_bench executable then ran the same correctness-checked
workload in 12.858 seconds on the same local machine, with background
desktop/development load not controlled. No source production
authorization changes; no performance regression/improvement claim
across uncontrolled runs. The disposable optimized target was deleted.

| Workload | Workers | Operations | ops/s | P50 ms | P95 ms | P99 ms |
|---|---:|---:|---:|---:|---:|---:|
| Point query + check | 1 | 128 | 839.109 | 0.872 | 1.959 | 6.904 |
| Point query + check | 4 | 512 | 2191.852 | 1.245 | 2.627 | 11.156 |
| Point query + check | 16 | 2048 | 2838.677 | 5.413 | 7.436 | 8.178 |
| Point query + check | 32 | 4096 | 2020.968 | 13.128 | 28.487 | 32.276 |
| Batch 64 | 8 | 256 | 1169.933 | 5.342 | 18.909 | 24.274 |
| Authorized count | 4 | 64 | 69.184 | 48.742 | 70.582 | 79.767 |
| ReBAC/GBAC point | 8 | 512 | 2865.841 | 2.661 | 3.759 | 4.507 |
| Manifest without cache | 8 | 1024 | 4795.571 | 1.525 | 2.670 | 3.475 |
| Manifest warm cache | 8 | 1024 | 4859.076 | 1.499 | 2.521 | 3.307 |
| Manifest cold keys | 8 | 256 | 3238.063 | 2.272 | 3.615 | 4.108 |
| Manifest cold wave | 32 | 32 | 1258.953 | 24.397 | 25.155 | 25.225 |
| Redis outage fallback | 8 | 32 | 76.882 | 103.228 | 105.099 | 105.259 |

Pool exhaustion failed closed at 3001.851 ms (configured 3-second
acquire timeout). Concurrent revocation: 16 readers, 256 post-commit
assertions passed, observed commit 3.449 ms. Eight outbox workers
delivered all 146 revisions in 0.081 s. PostgreSQL and Redis outage
and restart, explicit Deny and stale-scope checks passed. Sampled
client peak summed RSS 31.14 MiB, PostgreSQL 201.06 MiB, Redis 14.54 MiB.
These are closed-loop synthetic results, not production SLOs,
long soak, or cross-host RTT measurements.
