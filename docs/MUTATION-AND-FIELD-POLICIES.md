# Transactional mutation, scope narrowing and field reads

Status: initial PostgreSQL implementation, not a complete mutation/field engine.

## Scope composition (D04 / F05)

AuthorizedQuery::narrow consumes an existing scope and adds an AND condition
from a validated static Plan of the same Resource and AuthorizationContext.
The original authorization predicate, connection and revision fence stay
intact. There is no OR, raw SQL, join, unrestricted builder or cross-context
replacement. This permits host-defined organization/workspace predicates
without weakening isolation. Dynamic scope/target registries remain pending.

## Field reads (F03 / D08)

FieldReadPolicy owns a versioned row policy, one schema-validated TypedField
and a separately validated static rule set for that column. Both row and field
conditions must hold in the same SQL statement; explicit field Deny and
default Deny apply. Rules are bound using the row policy ability. The host
configures the field policy at the trusted policy-version boundary.

read returns None for missing or denied, Some(None) for authorized SQL NULL,
and Some(Some(value)) for authorized data. page returns only authorized IDs
and that column in one bounded keyset query. No arbitrary projection,
aggregate, search, or unrestricted full-row materialization is provided.
Text decodes to owned String; bigint, boolean and UUID remain native.
As with other scopes, the host verifies context freshness. FieldProjection
now supports multi-column redaction and FieldRule supports independent
static permission catalogs and write guards. Dynamic logical field rules
use the same projection/mutation modules. See FIELD-AUTHORIZATION.md.
Inference-safe search and dynamic field permission catalogs remain pending.

## Update (F07 / F08 / F09)

MutationPolicy combines a separately configured VersionedPolicy for the
mutation ability, a trusted writable-column allowlist, and a mandatory
static postcondition. MutationPatch accepts native typed values (including
owned text), rejects duplicate/unknown/wrong-type columns and never accepts
primary-key or tenant-key writes. Up to 64 fields; NULL updates, raw
expressions, insert/delete/bulk update and arbitrary callbacks are not exposed.

update(ctx, id, patch, verify_actor) uses the configured writer's root READ
COMMITTED transaction. The trusted actor verifier must perform read-only
current authentication/membership/status validation on this transaction;
all relevant membership and authorization mutations must observe the same
boundary revision lock discipline. External effects are forbidden.

1. Acquire/increment boundary revision in the existing mutation transaction.
2. Require the current published policy version and a valid actor.
3. Lock a matching authorized row with the native compiled SELECT FOR UPDATE.
4. Re-evaluate the authoritative precondition (including grant windows)
   in the UPDATE statement after the lock wait. Match ID and tenant together
   when a tenant mapping exists; tenant-local IDs are supported.
5. Check the stored post-state using the validated static policy IR.
6. Commit only if exactly one row changed and its postcondition holds.
   Failure rolls back both the data change and revision.

Laravel Rust 0.1.5 exposes native Builder::to_sql and AnyTransaction::query,
but not a transaction-bound builder update compiler. Only validated identifiers,
generated placeholders and the compiled native SELECT are assembled into the
internal UPDATE. All values use native bindings. No unchecked query or
authorization token escapes the transaction. The host must ensure a unique
resource key per boundary, compatible native column types, trusted triggers
and consistent lock ordering. Database time is authoritative. Grant validity
is checked at the UPDATE statement, not guaranteed until commit time.

The ordinary postcondition is separate from before/after pair evaluation.
MutationPolicy::with_transition now adds a mandatory validated typed pair
constraint: read the locked source, check the exact proposed patch, then
recheck the actual stored result with the original snapshot. It composes
with existing postcondition, target authorization, SoD and audit. See
STATE-TRANSITIONS.md. Transaction-branded proof types, nullable pair
operands, cross-record predicates and general create/delete/bulk remain
pending.
