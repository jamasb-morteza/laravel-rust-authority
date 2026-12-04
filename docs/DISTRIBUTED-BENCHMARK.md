# Distributed stress and performance baseline (AUTH-G08/G09/L03/L07/L08)

Run from the checkout with Rust, PostgreSQL tools and a Redis-compatible
server/client installed on Linux (Valkey also works through the
redis-server/redis-cli compatibility commands):

```bash
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 scripts/bench-distributed.py
```

The harness compiles the test before measurement, creates its own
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
