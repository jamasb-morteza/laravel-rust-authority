# Typed state-transition constraints (AUTH-F08)

A mandatory constraint compares two snapshots of the same native resource.
The existing mutation ability, permission graph, field allowlist, actor
lifecycle, revision fence, SoD and postcondition remain authoritative.
A transition is never a separate permission grant.

## Define the transition

Use a resource-branded TypedField and its before()/after() operands.
Field/value and field/field comparisons are type checked by Rust and the
declared Resource schema. Ordered comparison is integer-only; text,
boolean and UUID support equality and inequality. Runtime snapshot text
is owned. As with the core policy contract, host text equality must have
deterministic binary semantics.

~~~rust
let status = TypedField::<Invoice, &'static str>::new("status");
let amount = TypedField::<Invoice, i64>::new("amount");
let owner = TypedField::<Invoice, i64>::new("owner_id");

let transition = TransitionConstraint::new(
    status.before().eq("draft")
        .and(status.after().eq("approved"))
        .and(amount.after().le_field(amount.before()))
        .and(owner.unchanged()),
)?;

let approval = MutationPolicy::new(
    approve_ability_policy,
    &["status", "amount"],
    TypedExpr::always(),
)?.with_transition(transition)?;

approval.update(
    &context,
    invoice_id,
    MutationPatch::new()
        .set(status, "approved")?
        .set(amount, 90)?,
    verify_current_actor,
).await?;
~~~

The host chooses and configures the approved transition and actual ability.
Use changed()/unchanged() to require a real change or preserve a field,
respectively. AND, OR and NOT compose conditional allowed transition
pairs. For example, permit draft -> approved OR approved -> archived,
with different extra constraints on each path. The constraint accepts no
request-supplied SQL, raw field names or arbitrary executable predicate.
An attached transition cannot be replaced by attaching a second one;
compose constraints before construction. The host must route sensitive
operations through the configured mutation policy and exclude their fields
from any less restrictive request-facing mutation. Do not equate state
labels with a permission or bypass ordinary authorization.

## Execution

The same root writer transaction and revision lock used by MutationPolicy:

1. Verify context and current host identity, lock the source under the
   authoritative before policy. Check record-level SoD and any separately
   configured assignment target.
2. After source/target lock waits, read only the validated required columns
   from the authorized, locked source. Do not accept client-supplied old state.
3. Overlay the exact typed MutationPatch on this snapshot, preserving
   untouched fields. Evaluate the mandatory pair constraint before UPDATE.
4. Execute the existing permission-fenced UPDATE (including composite
   tenant-local ID where applicable) with native bindings.
5. Read the actual stored fields under the existing postcondition and
   live context/revision fence. Re-evaluate the same pair constraint against
   the original locked snapshot. Recheck target authorization if applicable.
6. Only then record successful duty history and commit revision/audit/data.

Missing rows, missing/NULL/type-invalid attributes, denied state pairs,
failed before/after policies or invalid assignment roll back the mutation.
Required fields are the union of referenced columns across all branches;
both snapshots must contain all of them. Even a satisfied OR branch or
negation cannot turn an unavailable attribute into permission. Limit 64
referenced fields, 1024 expression nodes and depth 32. The core exposes a
pure TransitionConstraint::allows for simulations on complete snapshots;
that boolean is not a native authorization proof. Native execution obtains
both states internally. Host owns the actual scalar types and storage size
constraints. Only referenced columns are read; no domain values are
returned by mutation or copied to Audit.

A successful ordinary transition records resource_transitioned with the
source identity. Target assignment retains resource_assigned and exact
target attribution. Failed attempts roll back audit and revision. Repeated
or concurrent one-time transitions are rejected by old/new constraints:
only one competing request from draft may commit. A trigger that produces
a forbidden stored state is rejected even if the original Patch was valid.

## Limits

This is typed single-record UPDATE authorization, including state changes,
approval, archive/restore and other business transitions expressible as
native comparisons. It supports standalone and shared DB tenancy and
composes with target assignment and Dynamic SoD. It does not impose a
workflow table, domain state machine, particular tenant or CRM model.
Nullable transition attributes fail closed; heterogeneous identity slot
comparisons involving NULL, transition-specific arithmetic, contextual
old/new expressions over related rows, persisted/dynamic workflow
definitions and cross-record merge operations remain pending. Separate
anchored creation, terminal deletion, atomic update/delete batches and
consuming single-update permits are described in PROTECTED-CRUD.md;
read proofs in AUTHORIZED-RESOURCE-TYPES.md. No create/delete transition
pair or dynamic workflow claim.

Host triggers, deferred triggers, direct SQL and all other business writes
must preserve security-relevant invariants and follow the existing
consistency contract. A stored-state check is not a guarantee against
untrusted commit-time triggers. External side effects inside the
transaction are forbidden. No independent review or large-scale
contention benchmark claim.
