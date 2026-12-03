# ADR 0013 — Transactional audit and committed event feed

Accepted for the initial slice. All revision mutations write a single
boundary/revision audit envelope in the same root transaction. Trigger
capture on authoritative facts uses an explicit per-table allowlist and
requires the matching transaction identity. No host data, arbitrary
context, credentials or closure snapshots. History does not reference
live domain identities by FK. Failure rolls back all writes.

Use the same committed envelope for event replay instead of a separate
outbox containing duplicate data. The trusted worker reads the writer
outside any ambient transaction and dispatches a minimal typed native
Laravel event. Host checkpoint and idempotent consumers provide at-least-
once replay when retried. No asynchronous correctness dependency on
delivery. No exactly-once or tamper-proof guarantee.

Host controls audit reader authorization, optional attribution and UUID
correlation, sensitive identifier privacy and database privileges. Denial
audit, retention, automated delivery and independent review remain open.
See AUDIT-AND-EVENTS.md.
