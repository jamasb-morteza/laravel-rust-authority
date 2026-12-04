# Internal final workflows review

Base dd6dd86. Scope: durable operator read approval, protected role
definitions, locked archive/notice inventory and release gate evidence.
Maintainer review, not independent review or penetration test.

## Security / design

- Additive migration 000009 gives existing approval tickets a mutually
  exclusive terminal read-audit pointer, referencing the same boundary
  and reviewed revision. Normal terminal updates/delete/truncate remain
  blocked. Existing mutation-consumption and cancellation checks reject
  read-consumed tickets; no new revision/outbox event for read consumption.
- Read approval binds verified subject identity, generation, expiry,
  authentication method, fixed action, exact ordered IDs, object/ability
  namespace for dynamic requests and the exact typed candidate structure
  (or manifest bytes). Static rule abilities must equal the configured
  target ability. The stable unique workflow key is a trusted host
  configuration identifier, not supplied by an untrusted request.
  Renewing a subject context requires reapproval. Issuance/execution
  check current row guards and host verification of exact intent.
- Audit insertion and conditional ticket consumption are atomic under
  the existing boundary/domain lock. A report escapes only after commit;
  a failed consumption rolls back the proposed allowed audit. Ticket
  expiry is a statement-time check, not a future commit-time promise.
  Concurrent calls/processes cannot both consume a ticket. Explicit
  denials follow the existing privacy-safe audit rules; malformed or
  unavailable ticket/infrastructure errors still need host security logs.
- Six role-definition mutations reuse extracted existing RBAC executors.
  Fixed typed action, independent approval and exact anchor/command binding
  are required. Both actors must be unaffected by effective membership
  of either affected role. Graph/type/SoD constraints and rollback remain.
  Indirect benefit, real-person aliases, scope and host authentication
  remain trusted verifier responsibilities. No new request-facing raw
  maintenance/administrative capability provisioning endpoint.
- Archive inventory hashes every cached locked public crate and reads
  its embedded manifest/notice filenames without arbitrary extraction.
  All 407 were present, valid, and had declared licensing metadata.
  Local cached sparse registry snapshot independently matched all 407
  checksums, with no yanked version in that snapshot. Not a current
  registry guarantee, legal approval, or publisher attestation.
  Fourteen archives have no conventional notice-filename match;
  inspect source headers and upstream terms. See DEPENDENCY-INVENTORY.md.
- The previous audit-failure regression fixture dropped the audit table,
  which is correctly blocked by the new foreign key. Replaced that
  fixture fault with a failing insert trigger, preserving its actual
  fail-closed intent without breaking referential integrity.

## Validation scope

Dedicated PostgreSQL workflow fixture passed, including two independent
native application processes attempting to consume the same read ticket,
exactly one successful report, and one committed allowed audit. This
covers shared-writer cross-process behavior without shared connection
pools or plan caches, not true multi-host network/failover.
Full integrated suite rerun after fixture adjustment. Release-profile
build attempted in an isolated temporary target with a two-job cap and
300-second wall-clock budget. It timed out during dependency compilation
(exit 124), before the workload began; the temporary target was removed.
No optimized throughput or latency result is claimed.

## Open release gates

Independent external security review, real multi-host/failover/restore
topology, optimized representative workload evidence, legal notices
and upstream provenance, supported version/MSRV matrix, production
host adapters, guarded capability provisioning, and coordinated public
registry publication remain open. No signed release or publication.
