# Testing
Unit: tenant, allow/deny, default deny, schema validation, missing values.
Compile-fail: cross-resource ability. Integration: native policy and provider,
PostgreSQL checks vs row results including NULL/negation, transaction revocation,
Redis loss and concurrency. No production readiness until independent review.

Initial validation: cargo fmt/check/clippy -D warnings, workspace tests, core-only
tests and rustdoc pass. 7 core unit tests, 1 compile-fail doctest, 1 provider
boot test and 1 live PostgreSQL 18.7 integration test. Live fixture exercises
native migrations/policies, SQL/point/in-memory equivalence, NULL protection,
tenant-separated cache, revision rollback, committed ownership revocation,
old-scope rejection and monotonic policy publication. The runner provisions
and cleans up an isolated loopback PostgreSQL cluster; no application database
is changed. Run `scripts/test-postgres.sh` (requires PostgreSQL server tools).
No benchmarks or distributed concurrency test results yet.
