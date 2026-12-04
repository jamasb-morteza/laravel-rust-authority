# PostgreSQL backup/restore admission gate

## Why a revision check is insufficient

An authorization database is security state. Restoring a historical
snapshot can resurrect revoked permissions, older policy releases,
identity lifecycle generations, pending or already consumed approvals,
cancelled tickets and worker cursors. Read-ticket consumption/cancellation
do not bump revision. PostgreSQL, a cache or the package cannot determine
from the restored database alone which later security facts were lost.
Do not reconnect live application instances or workers to an
unverified restore.

## Offline exact-state checkpoint

For a planned consistent backup or handoff, quiesce ALL writers (including
host membership/domain writes, workers, approval issuance/cancellation,
audit and sequences). Capture an independent trusted checkpoint of the
last known-good authorization state before backup:

```sh
PGHOST=trusted-writer PGUSER=recovery_reader PGDATABASE=application \
  scripts/recovery-checkpoint.sh capture /secure-independent-store/authority.checkpoint
```

Supply credentials through approved libpq configuration (.pgpass,
protected service environment), not command-line secrets. The capture
refuses to overwrite a marker. Retain the marker, backup manifest,
WAL timeline/LSN, artifact and deployment identity independently of
the database/backups, with access control, authenticated provenance and
a latest-known-good pointer. The plain SHA-256 marker is not a signature.
Do not trust a marker retrieved from the same historical backup.

Restore to an isolated instance; validate native migration ledger,
schema/functions/triggers/RLS and DB roles, host/domain data and deployed
policy artifact, and then compare against the independently retained
checkpoint:

```sh
PGHOST=isolated-restored-writer PGUSER=recovery_reader PGDATABASE=application \
  scripts/recovery-checkpoint.sh verify /secure-independent-store/authority.checkpoint
```

The script performs read-only repeatable-read inspection of all public
authority_* tables and the native migrations table, sorted SHA-256
row digests, and matching sequence last_value/is_called state. It emits
only a final digest (capture) or match/mismatch status (verify), not
raw fact values. RLS filtering is disabled so insufficient reader
permissions cause failure rather than a partial fingerprint. This is
an intentionally strict, full-scan offline data/sequence comparison,
not an online request guard or a general schema/provenance attestation.
Quiesce sequence users since sequences are not MVCC transactional.
It assumes the public native schema and compatible PostgreSQL
serialization; test supported versions in advance.

A mismatch or error is NO-GO. Do not recapture on the restored instance
to make it match. Recover missing WAL or reconcile all lost security
and host facts against an independent authoritative source (including
same-revision read approvals/cancellations, role/lifecycle changes,
outbox/checkpoints and external effects). Keep traffic fenced until
reviewed. A matching exact data checkpoint is necessary for this
procedure but not sufficient for admission: verify database privileges,
RLS/function integrity, host state and release identity, dispose all
old runtime scopes/pools and sessions, rotate or independently namespace
caches, reconcile durable consumers and invalidate obsolete external
verification evidence. A restore may reuse revision/ID values across
divergent timelines; do not rely on an increment or cache flush alone.
Promotion, failover fencing, latest-checkpoint freshness, backups/WAL
retention and admission orchestration are host/operator obligations.
Never expose these scripts as application endpoints.

## Disposable validation

```sh
scripts/test-backup-restore.sh
```

The script creates a private PostgreSQL cluster using the existing fixture
runner, reconstructs the local test URL, creates an earlier custom-format
pg_dump, consumes and cancels read approvals without a revision bump,
captures an independent checkpoint, revokes a permission and invalidates
actor contexts, advances a consumer, captures another checkpoint and
creates the current custom-format dump. Both dumps restore into separate
disposable databases. The old dump fails both independent checkpoints,
including the same-revision read-only checkpoint. The current dump
matches. Native application processes verify revision, audit linkage,
consumer cursor, denied permission, stale contexts, terminal ticket state
and denial of replay. A negative fixture deliberately demonstrates that
the older snapshot alone would resurrect previously valid security state.
No production database, network failover, physical/PITR recovery or
automatic promotion was tested. All fixture data is removed on exit.


## Physical PITR and planned standby switchover

Run scripts/test-physical-recovery.sh for the disposable native WAL
archiving/base-backup/standby promotion and named-point PITR fixture.
See QUALIFICATION.md. On PostgreSQL 18.7 the final restored data and
security state matched, and all eight relevant sequence allocation
floors were nondecreasing, but the strict full fingerprint differed
because physical WAL replay preallocated sequence values. Do not
reset sequences to force equality. The separate capture-data /
verify-data modes emit a different diagnostic marker format and
compare rows only; they cannot satisfy the strict verify command.
The fixture's additional sequence floor comparison is evidence for
this local test, not a general production admission policy. Review
sequence configuration, non-regression, ownership and actual domain
state with the authenticated current marker and timeline evidence.
A real multi-host partition/fencing topology, physical restore
operational admission and external identity/cache reconciliation remain
operator responsibilities.
