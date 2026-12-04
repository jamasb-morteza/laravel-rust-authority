# Transaction-branded authorized resource types (AUTH-F09)

Initial protected read/service execution slice. A native authorization
proof is not a permanent credential, a domain record, or a mutation permit.

## Application interface

Define a resource-specific marker with its actual ability value, then
configure the service with a separately versioned row policy and the exact
independent readable field rules. Configuration is trusted host code, not
request input. The marker must match the policy's ability.

```rust
use laravel_authority::*;

struct ViewFile;
impl AbilityMarker<File> for ViewFile {
    const ABILITY: FileAbility = FileAbility::View;
}

async fn read_file_owner(
    mut file: Authorized<'_, '_, File, ViewFile>,
) -> laravel::Result<Option<i64>> {
    file.read(TypedField::<File, i64>::new("owner_id")).await
}

let protected = AuthorizedPolicy::<File, ViewFile>::new(
    view_policy,
    vec![FieldRule::new(
        TypedField::<File, i64>::new("owner_id"),
        owner_field_rules,
    )?],
)?;
let owner = protected.run(
    &verified_context,
    file_id,
    verify_current_actor_membership,
    read_file_owner,
).await?;
```

The higher-ranked service callback receives a private, invariant-lifetime
proof for exactly one native resource ID, actual actor/principal,
application/storage/tenant, policy version and authoritative revision.
There is no public constructor, Clone, Copy, serialization, raw builder,
transaction accessor or unchecked conversion from an ordinary resource.
A different resource or ability marker does not satisfy the service's
signature. The fixed generic return type cannot carry the transaction
borrow or the proof out of the callback. Compile-fail tests cover these
guarantees. Identity/version metadata can be copied, but it does not
constitute a live authorization decision.

The proof can call revalidate() or read(TypedField). Reads require an
independent configured FieldRule of the correct type. An authorized SQL
NULL is None; an unauthorized/missing field or row is an error. Field
access is checked by the existing predicate compiler in the statement
that returns the native value. No unfiltered model is returned and no
field rule can be supplied dynamically by the caller. A maximum of 64
distinct configured columns is supported.

## Transaction and revocation discipline

1. Validate the verified context and bind the actual versioned policy.
2. Open one root READ COMMITTED transaction on the named PostgreSQL writer.
3. Lock the exact boundary/version revision row FOR SHARE. This conflicts
   with the revision UPDATE used by all supported fact/lifecycle writers.
   Non-mutating services do not increment the revision or emit a change
   audit event. Multiple readers can hold compatible shared locks.
4. Verify current host actor/membership inside that transaction. Lock
   the exact native resource row with the full policy predicate, lifecycle
   fences and tenant mapping (FOR SHARE). Re-evaluate the exact predicate
   after waiting; a stale timestamp from the locking statement cannot
   authorize the callback.
5. Every revalidation and field read checks the same predicate and fences
   with the current statement timestamp. The service result is returned
   only if a final authoritative row check and transaction commit succeed.

A revocation writer either commits before the service obtains its revision
lock, in which case the new facts are evaluated, or waits for the service
to release it. Time-based expiry is not blocked by locks; expiry can deny
an in-progress service at its next statement or at the final row check.
Field values are authorized at their read statement; a final row check
is not a second field disclosure check. Previously returned data cannot
be recalled. All other security-relevant domain changes must follow the
existing boundary-first lock discipline or otherwise lock the affected
rows in a compatible order. Policy release, identity lifecycle and
resource row validity remain enforced; no cache of positive decisions.

## Trusted-service limitations

This is a transaction-scoped, read-only async host service interface
(not a network token, queue credential or generic SQL transaction).
Trusted host code must not write, initiate competing authorization
transactions, perform irreversible external effects, detach access
decisions or hold locks across slow external I/O. The host verifier is
trusted, has the existing native transaction contract, and must verify
membership and actual identity, not merely return true. The package
cannot sandbox arbitrary trusted Rust host code. Even an opaque proof
cannot retract a value already copied or sent out by a malicious callback.

MutationPolicy and TargetAssignmentPolicy still enforce their own
transactional pre/postconditions, independently authorized write fields,
transitions, duties and audit. No generic mutation via Authorized, no
arbitrary per-service SQL, no detached proof, and no dynamic-manifest
specific proof wrapper yet. Resource row locks protect the resource
during the scope; a separate optimistic domain-version column contract,
operation-specific create/delete/bulk proof capabilities,
distributed stress/benchmarks and independent security review remain
pending. No new dependency or migration.


The separate consuming single-update permit now lives in
PROTECTED-CRUD.md. It reuses MutationPolicy, including configured
transition and duty checks, without extending this read-only proof.
