# ADR 0030 — Opt-in authorization observability

Provide a host-owned cloneable in-process collector attached explicitly
to Authority. Use finite enum-indexed aggregate counters and elapsed time,
without identifiers or arbitrary labels, and no global state or exporter
callback. Instrument native query/manifest/transaction boundaries and cache
outcomes, preserving each existing result/error and all writer checks.
Count cancellation via a drop guard and use saturating arithmetic. No
metric affects authorization and no metric lock spans async work.

Record point/batch Boolean API results separately from infrastructure
errors; missing/stale/denied remain indistinguishable. Measure native
statements by elapsed local wall time, not inferred server-side execution.
Read-through cache telemetry records validation, failure, contention and
authoritative loader outcomes without retaining cache keys or payloads.
Do not install query logging, a network service, new dependency or public
endpoint. Host exports cumulative snapshots from each process and controls
aggregation, access, retention and cardinality. See OBSERVABILITY.md.
