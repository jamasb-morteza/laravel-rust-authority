# Protected CRUD and bounded batches (AUTH-F07/F09)

Static, versioned resource execution on the existing named PostgreSQL
writer. No new engine, dependency, table or caller-supplied SQL. The
existing typed patch, validated policy compiler, identity lifecycle,
revision lock and durable audit envelope are shared by all operations.

## Create

CreatePolicy<A,R> holds two trusted versioned policies: a separately
authorized existing creation anchor A (folder, organization or other
resource) and the actual created resource R. The two must share the
same Authority registry instance, connection and policy version.

Every caller-supplied field is an explicitly configured FieldRule on R
for the creation ability. Empty or duplicate configuration is rejected.
Input must provide exactly the configured fields via MutationPatch;
omitted fields, unknown fields, NULL and caller-provided identity or
tenant values are not accepted. Domain defaults for other columns and
database constraints remain host-owned. The host chooses the actual
Create ability, allocates a fresh native ID and verifies current actor
membership and domain authorization in the provided transaction.

```rust
let create = CreatePolicy::new(
    folder_create_policy,
    stored_file_policy,
    creation_field_rules,
)?
.with_anchor_field(TypedField::<File, i64>::new("folder_id"))?;

create.create(
    &verified_context,
    folder_id,
    fresh_file_id,
    patch,
    verify_current_actor,
).await?;
```

With a fixed native foreign-key mapping, the package supplies the anchor
ID and rejects that field in the caller patch. The stored row must still
reference exactly that anchor; the host guarantees the mapping denotes
the correct domain type (including any discriminator). Without this
mapping the anchor is an application-defined administrative gate: the
host must enforce any necessary connection between it and the new row.
Do not use an unrelated accessible row as authority to create elsewhere.
For polymorphic or multi-column target mappings, use explicit mandatory
stored-state predicates and trusted host validation; automatic binding
of those mappings is not implemented here.

The root READ COMMITTED transaction takes the boundary revision lock,
checks resource identity eligibility (including tombstones), current
context, the actual anchor row under lock, and trusted actor verification.
Then it stages one parameterized INSERT with the native ID and tenant
derived from the context. RETURNING verifies the exact native identity;
the actual stored row must pass its policy, all creation field predicates,
the fixed anchor mapping if present, and live context/version fences.
The anchor is rechecked before success. Any failure rolls back the insert,
audit and revision together. Creation records resource_created and the
exact anchor identity as the audit target.

This checks the stored state, not a pure proposed-state evaluator before
insertion; trusted triggers must not have irreversible effects. There
is no implicit parent permission inheritance, grant issuance, actor
enrollment, generated-ID allocator or unanchored creation API.

## Delete

DeletePolicy<R> holds the application's exact terminal-delete ability
policy. The package checks and locks every requested resource row with
its complete native tenant/ID mapping and authoritative compiled
predicate. Re-evaluation after locking and in the DELETE statement
prevents an expired grant or unauthorized row from authorizing a delete.
The current actor/effective principal cannot delete itself through this
interface. Host verifies live membership and domain restrictions.

```rust
let delete = DeletePolicy::new(delete_row_policy)?;
delete.delete(&ctx, file_id, verify_actor).await?;
delete.delete_many(&ctx, &file_ids, verify_actor).await?;
```

Each exact deletion retires its identity and invokes the shared cleanup
used by RevisionStore::remove_entity: direct assignments, permissions,
administrative capabilities, relationship tuples and closure, object and
recipient grants and dependent grant chains. Historical duty/audit rows
remain. Cleanup happens before authorization of the next delete, so a
later target cannot rely on permission facts invalidated by an earlier
deletion. The resource fence rejects retired IDs even if a host incorrectly
recreates a domain row. No ID reuse or restore through this terminal-delete
path. Soft deletion/archive remains a separately configured update.
Host foreign keys/cascades/triggers must not delete other independently
protected resources without their own authorization and cleanup; no
generic authorization of domain cascades is claimed.

## Atomic bounded batches

MutationPolicy::update_many(ctx, Vec<(ResourceId<R>, MutationPatch<R>)>,
verify) and DeletePolicy::delete_many accept one resource type, one
boundary and 1..64 unique IDs. Empty, duplicate or oversized requests
fail closed. Canonical typed key ordering is deterministic. Update
executes the same internal guarded update operation as single-row update,
including optional field rules, transition pairs and duty checks.
Each member is checked in its mutation statement; all stored-state and
field/transition postconditions are checked again after the batch. A
later statement changing an earlier row into a forbidden state causes
complete rollback. No partial success, arbitrary filters, bulk target
assignment or bulk create. This is bounded sequential native statements
inside one transaction, not a high-throughput single SQL bulk engine.

The revision/audit envelope commits once per batch. For multi-row delete
and update, affected_resources records a bounded JSON array of exact
resource alias and canonical typed key, not domain values. Single delete
and single update retain their existing resource metadata. Failed batches
do not create committed change events.

## Single-use update permit

```rust
struct EditFile;
impl AbilityMarker<File> for EditFile {
    const ABILITY: FileAbility = FileAbility::Update;
}

async fn edit(
    permit: AuthorizedUpdate<'_, '_, File, EditFile>,
    patch: MutationPatch<File>,
) -> laravel::Result<()> {
    permit.apply(patch).await
}

let protected = AuthorizedMutationPolicy::<File, EditFile>::new(
    mutation_policy,
)?;
protected.run(&ctx, file_id, verify_actor, async |permit| {
    edit(permit, patch).await
}).await?;
```

An opaque private non-cloneable permit is issued only to the higher-ranked
callback after the exact versioned pre-state row policy, row lock, host
verification and configured duty check succeed. A marker must match
the policy's actual ability. Metadata is bound to the exact resource,
principal, version, revision and transaction. The permit only exposes
apply(self, patch), which consumes it and runs the same guarded mutation
executor. Field-specific checks happen when the actual patch is applied.
A callback that drops the permit, swallows an apply failure or returns
an error aborts the transaction. Stored-state constraints are checked
again after callback success. No raw transaction, arbitrary SQL, detached
proof or reuse. Rust compile-fail tests cover constructor, wrong marker,
double use and attempted escape. Trusted callbacks must not initiate
competing transactions or perform external effects.

## Remaining limits

Creation, deletion, bulk update/delete and the single-update permit are
initial static execution slices. Dynamic manifest-specific CRUD/permits,
polymorphic creation mappings, independent create/delete/bulk-specific
proof types, nullable input, bulk creation/target assignment, explicit
optimistic domain versions and general cross-record constraints remain
open. Permissions are checked at the relevant database statements; no
claim of continuous validity until commit or protection against malicious
deferred commit-time triggers. Host code, database owners, triggers,
domain IDs, foreign keys and boundary-first lock discipline remain trusted.
Dedicated stress/benchmark and independent security review are outstanding.
