# Durable diagnostics and protected role definitions

This slice extends the existing approval, diagnostic and RBAC paths.
No parallel policy engine, authorization cache or new host authentication
mechanism is introduced. Application-facing services must be configured
by trusted code; raw provisioning and diagnostic APIs stay trusted-only.

## Diagnostic read tickets

```rust
let workflow = GuardedOperator::new(
    "invoice_simulation", &subject_policy, &operator_policy,
    OperatorAction::Simulate, Some(&approval_policy),
)?.require_durable_approval()?;
let ticket = workflow.approve(
    &operator, &subject, &approver, &ids,
    OperatorRequest::Simulate(&candidate), 300, verify_request,
).await?;
let report = workflow.run_approved(
    &operator, &subject, ApprovalUse { ticket, approver }, &ids,
    OperatorRequest::Simulate(&candidate), verify_request,
).await?;
```

All three actions (Inspect, Simulate and Impact) support durable tickets.
For Inspect, configure an independent approver before enabling this mode.
Dynamic workflows accept exact prepared manifest source using the existing
candidate compiler. For static candidates, all rules must target the fixed
ability; the structural command encoding covers effect, expression tags,
typed operands, literals and ordered children (not Debug strings).
The unique host-owned workflow key identifies the fixed target ability and
policy configuration; do not reuse it for different configurations within
a version. The command also binds action, resource namespace, dynamic
object/ability, verified subject identity/context generation, validity and
authentication method, and ordered distinct resource IDs (1..128).
The host verifies exact request, real-person independence and membership
on both stages; never accept caller-minted verification or unconditional
production verifiers. A renewed subject context requires a new ticket.

Issue locks boundary and authorized rows; both participants and the
subject remain live and in scope. Execution reuses the native inspector
under the same boundary and row locks. A read does not advance revision.
Migration 000009 adds consumed_operator_id to the existing approval table,
a composite foreign key to the same boundary/revision operator audit row,
and terminal-state constraints. Successful audit insertion and exact
conditional ticket consumption commit together; the report is returned
only after commit. If audit fails, the ticket remains unused. A mismatched,
stale, cancelled, expired or consumed ticket returns no report; unsuccessful
consumption rolls back the proposed allowed audit. Other explicit guard
denials preserve the existing privacy-safe audit contract.
An intervening revision invalidates the ticket. Ticket cancellation and
ordinary mutation consumption both reject a previously consumed read
ticket. No new revision or invalidation/outbox event from a diagnostic.
A report is a point-in-time observation, not a future authorization proof.
The host-only approval configuration remains supported; a workflow with
require_durable_approval denies ordinary run() and requires run_approved().
Do not expose a bypassing configuration.

## Protected role definitions

```rust
let admin = RoleDefinitionAdministration::new(
    management_policy, ApprovalPolicy::new("role_inherit", approval_policy)?,
    RoleDefinitionAction::Inherit,
)?;
let change = RoleDefinitionChange::Inherit { role, inherited };
let ticket = admin.approve_change(
    &requester, &approver, anchor, change, 300, verify_role_definition,
).await?;
admin.change_approved(
    &requester, anchor, change, ApprovalUse { ticket, approver },
    verify_role_definition,
).await?;
```

Supported exact actions: Create (unrestricted or immutable principal type
list), Delete, Inherit, RevokeInheritance, Exclude and RemoveExclusion.
No ticketless method. Fixed action and exact administrative anchor,
role IDs/key, type list and requested command are digested using the same
durable approval contract. Separate current row policies, same version and
Authority registry/writer, and both participants' trusted verifier are
required. Neither participant may effectively hold either affected role,
including inherited membership. Host must check real-person aliases,
affected role holders, contextual authority, indirect self-benefit and
organizational scope. Creation with restricted types is validated by
the existing native executor; approval does not guarantee a later
mutation will satisfy graph or eligibility constraints.

The shared RBAC executors preserve hierarchy type compatibility, cycle
and maximum-depth limits, closure updates, role conflict validation and
cascade deletion. Trusted maintenance methods call these same executors
inside their own revision transaction; guarded methods call them inside
the approved mutation. The exact ticket, audit attribution, graph/fact
updates and revision roll back together on any failure. A new role's
type eligibility is immutable; no rename/retype or permission mutation
is added here. Use existing guarded fact/assignment services for permissions
and memberships. Protected exact-role administrative capability provisioning is available
through CapabilityAdministration; see CAPABILITY-ADMINISTRATION.md.
Raw bootstrap remains trusted maintenance only.

## Validation

```sh
scripts/test-postgres.sh cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact workflows::final_guarded_workflows
```

Covers role definition create/restricted create/delete, inheritance,
incompatible types and conflicting exclusion rollback, edge revocation,
exclusion removal and effective-role self-benefit rejection; read audit
rollback, exact subject/ID/candidate/action binding, cancellation/expiry/
revision invalidation and concurrent single-use. Static and dynamic
diagnostics use the same read path. Independent OS-process workers
exercise separate application contexts/pools against the same disposable
writer. This is cross-process evidence on one machine, not a real
multi-host network or production failover test.
