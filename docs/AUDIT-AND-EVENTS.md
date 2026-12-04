# Durable audit and native authorization events

Initial AUTH-I06/I07 slice. One committed revision envelope per boundary
revision, plus actual security-fact changes, using the existing named
PostgreSQL connection and transaction. No new dependency or service.

## Audit contract

Every package-managed revision mutation and initialization records an
envelope in authority_audit_events before the fact writes. The envelope
has a boundary-qualified revision, policy version, action, database
statement timestamp, optional typed actor and approver, optional resource
type and typed ID, and optional host-generated correlation UUID.
Initialization is revision zero; publication records the new policy
version. Even an idempotent successful mutation advances the revision and
records an envelope; it may have zero changed facts.

Authority::with_audit_correlation returns a request-local clone with a
trusted UUID. Authority::with_audit_actor accepts a host-verified context
for attribution of maintenance, not permission to administer. Do not
reuse a request-specific clone across requests. Protected operations record
the actual context actor, not the optional maintenance attribution;
approval records the verified independent approver. Maintenance with no
actor is explicitly unattributed (e.g. bootstrap). Correlation is optional;
a long-lived policy/store built without a correlation UUID has none.

PostgreSQL triggers on the authoritative identity-type, role, permission,
assignment, hierarchy edge, role conflict, administration, relationship
tuple and grant tables record actual INSERT/UPDATE/DELETE changes with
before/after JSONB snapshots. The trigger checks the current boundary
revision and database transaction identity, so a fact write without the
current audit envelope fails. Cascaded deletes/revocations are captured.
Derived closure tables and application business tables are not captured.
A static column allowlist for each fact excludes any future new columns
until explicitly reviewed. Store labels and opaque identifiers only;
never embed secrets in role, relation, permission or model aliases.

Every revision mutation requires the root transaction. Failure of an audit
insert, business mutation, approval or constraint rolls back facts,
revision and audit records together. No detached post-commit audit write.
The event envelope and its fact changes have no FK to live principals or
resources; deletion of a principal does not erase their historical trail.
The host owns the database schema and must restrict direct writes, DDL,
TRUNCATE, audit table access and closure maintenance. This is not a
cryptographically tamper-evident audit ledger, and database owners can
still alter it. The trigger does not replace authorization or RLS.

## Trusted inspection

~~~rust
let audit = authority.audit();
let events = audit.events_after(boundary, -1, 100).await?;
let facts = audit.changes_after(boundary, revision, 0, 100).await?;
~~~

Both methods use the configured writer, outside any ambient transaction,
and exact boundary filter. Events are ordered by revision, facts by their
unique change ID within a revision. Limit 1..500. Start revision cursor
at -1 to include provisioning; fact cursor at 0. No general SQL or
unrestricted query builder. Audit is a privileged maintenance interface,
not an HTTP endpoint; the host must authorize inspection of the requested
boundary and protect historical identifiers and permissions. Records are
pseudonymous, not anonymous. Do not expose snapshots in ordinary errors,
public logs, metrics labels or client responses.

## Native event relay

Laravel Rust 0.1.5 source provides event::dispatch for typed Send + Sync
events and Dispatcher::listen; native events within a transaction can
defer delivery until commit. To make delivery replayable, this slice
does not dispatch inline from authorization mutations. Instead the
committed audit envelope is the durable event feed.

~~~rust
// In a trusted worker, native Application::scope, outside all transactions:
let cursor = audit.dispatch_after(boundary, saved_cursor, 100).await?;
// Persist cursor in the host's durable checkpoint only on success.
~~~

Register a native listener for AuthorizationRevisionChanged. Event payload
contains boundary_key, revision, policy_version and action only, not
the actor or fact snapshots. All consumers must be internal and
idempotent by boundary + revision. A listener failure returns an error
without deleting the durable records; replay from the previously
persisted checkpoint may redeliver earlier successful events in the page.
The host supplies the checkpoint, retries, cadence and worker lifetime.
Call dispatch_after outside ALL database transactions (the native relay
rejects ambient transactions via the public after-commit API). For a
package-owned durable checkpoint use RevisionConsumer (see
DISTRIBUTED-CONSISTENCY.md); opt-in native queue/scheduler delivery is
available via RevisionWorkers (see REVISION-WORKERS.md). No exactly-once
guarantee.
Critical revocation still uses live writer revision and statement-time
grant validity, never asynchronous delivery.

## Remaining work

Denied/failed attempts are deliberately not committed administrative
changes and need a separate redacted denial audit policy. Read-decision
audit, request-context correlation for long-lived cached policies,
retention/erasure and privacy controls, privileged inspector, domain-
specific event types, custom dead-letter workflow and external immutable
export are pending.
Audit write amplification, large cascade and multi-process delivery
benchmarks and independent security review remain required.


Protected target assignment records resource_assigned with the source
resource identity and optional exact target_type/target_key in the
same audit envelope. These are historical identifiers, not live model
values, and remain excluded from the minimal native event payload.


Dynamic schema publication emits dynamic_schemas_published and allowlisted
manifest metadata (resource type, object key, policy version, publication
revision). Source and backing contract are deliberately not copied into
audit snapshots. History remains in the immutable schema registry.


Protected creation records resource_created with the exact anchor target.
Terminal deletion records resource_deleted; multi-delete records
resources_deleted. Bounded update_many records resources_updated.
Bulk envelopes include affected_resources (JSON array, max 64 resource
alias/key pairs) on the same revision, excluding host field values.
Rollback removes both the batch metadata and fact changes. The native
event payload remains minimal and unchanged.


Explicit dynamic retention preserves permission IDs and all dependent
facts; the existing authority_permissions update audit records exact
before/after release keys. Manifest publication and one revision commit
in the same transaction. Guarded dynamic fact commands attribute the
actual verified actor and administrative anchor, and actual target for
record-specific issuance/relationship changes. No grant reissuance or
new event feed.


RevisionConsumer reuses committed envelopes as the durable outbox.
Each independently named consumer has a PostgreSQL checkpoint and
finite owner-token lease, claims the exact next revision, invokes
an idempotent handler outside the claim transaction and acknowledges
only with its own live token and previous cursor. No event deletion,
security revision increment or new audit envelope on delivery.
Host owns scheduling configuration; native job retries and recurring
polls are opt-in. A crashed or cancelled worker is recoverable on lease
expiry. See DISTRIBUTED-CONSISTENCY.md and REVISION-WORKERS.md.
