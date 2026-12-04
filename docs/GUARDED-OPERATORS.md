# Guarded operator diagnostics (AUTH-I01/I03/I05/I06)

Use GuardedOperator for application-facing diagnostic services. Ordinary
resource access does not confer inspection or simulation authority. The
existing raw inspect_many/simulate/simulate_manifest methods remain trusted
maintenance APIs, not safe public routes. Do not expose them directly.
Ordinary denied application requests must still return generic responses.

## Configure a workflow

Build all policies from the same Authority instance (shared registry,
explicit writer, active version). Choose a stable, opaque workflow key
(1..63 lowercase letters/digits/underscores, starts with a letter),
a fixed subject policy, separate operator row policy and fixed action.
A simulation or impact workflow also requires a separately configured
approval policy. An inspection may optionally require approval. Configure
different capabilities in the host for inspection, simulation, impact and
approval; separate instances alone do not prove disjoint privilege sets.
The workflow is trusted configuration, not selected or constructed from
client-supplied policy definitions, permission catalogs or workflow keys.

```rust
use laravel_authority::{GuardedOperator, OperatorAction, OperatorRequest};

let workflow = GuardedOperator::new(
    "files_simulate",
    &subject_policy,
    &simulation_operator_policy,
    OperatorAction::Simulate,
    Some(&independent_approval_policy),
)?;

// All contexts are current, host-verified direct actor contexts, never
// caller-selected identities or impersonation credentials.
let result = workflow.run(
    &operator_context,
    &subject_context,
    Some(&approver_context),
    &requested_ids,
    OperatorRequest::Simulate(&candidate_rules),
    verify_exact_request,
).await?;
```

The trusted read-only verifier receives the same native transaction,
operator, subject, optional approver, exact bounded IDs and typed request
including candidate. It must check current host authentication/membership,
actual organization and target/subject scope, operation-bound approval for
this exact workflow/candidate/IDs, real-person independence (including
aliases/controlled identities), and any additional contextual limits.
Never use a production verifier that unconditionally returns true.
Host verification of approval evidence is mandatory, including freshness
and replay policy. Enable require_durable_approval to issue and consume package-owned
single-use diagnostic tickets (FINAL-WORKFLOWS.md). Without that
configuration the original host-owned approval/replay contract applies. The callback must not perform writes, consume
approval records, open independent authorization transactions or perform
external effects. Use host-owned read-only approval verification here.
Existing role-assignment approval consumption has a different contract.

Every requested native ID must be visible to the operator's separate
administrative row policy, and to the approval policy when required.
Missing, wrong tenant/object, retired or denied rows cause the entire
request to fail. No partial diagnostic disclosure, arbitrary SQL,
unbounded enumeration or context minting. IDs must be 1..128 distinct
typed native IDs. Approval identity must be distinct from both operator
and subject; no self-approval. A role exclusion can additionally prevent
one person from holding conflicting roles, using existing RBAC mechanisms.
The host owns cross-alias identity resolution and policy configuration.

- Inspect: returns bounded current reports (OperatorReport::Inspection).
- Simulate: returns full current/proposed reports (OperatorReport::Simulation).
- Impact: returns counts only (OperatorReport::Impact); not per-row details.

A workflow cannot execute a different action. For dynamic resources use
GuardedOperator::dynamic with the fixed loaded DynamicPolicy and
SimulateManifest/ImpactManifest requests. The existing native manifest
candidate compiler is reused and its exact loaded boundary, object
discriminator, logical ability and permission mapping are retained.
Neither simulation nor impact publishes a policy or mutates any facts.
The reports are same-fact samples, not a whole-release publication preview.

## Transaction and concurrency contract

The native root READ COMMITTED writer transaction locks the current
boundary revision row (the same row revisioned fact/lifecycle/publication
writes lock), then locks the exact authorized domain rows in ID order.
It verifies the operator, subject, approval and scoped policies, invokes
the trusted verifier, rechecks guards, and runs the existing inspector
SELECT using that exact transaction rather than a detached reader.
It rechecks live subject and operator/approver policies after the SELECT.
The operation returns a report only after the audit insertion and root
transaction commit succeed. Ambient transactions are rejected. Revocations
serialize with the operation; after a committed revoke a subsequent
request cannot reuse an old result as a permit. Reports remain observations
and can become stale immediately after commit. No revision bump, plan
invalidation or outbox event from an operator read.

Host must obey the same revision-lock contract for authorization-relevant
facts and domain writes; use consistent lock order, statement/lock timeouts
and request rate limits. Time-dependent guards are checked at statements,
not a future freshness guarantee. Large inspections hold the boundary lock
and should be bounded. No automatic RLS runtime adaptation is included.

## Durable operator audit

New migration creates authority_operator_audit, separate from revision
outbox. The record carries exact boundary, observed revision/version,
workflow/action, outcome, operator identity, resource type, optional
dynamic object/ability, bounded requested count, timestamp and optional
host configured correlation UUID. Allowed records include subject,
approver (if any), and exact bounded typed resource keys. Denied records
omit subject, approver and resource keys. Never record candidate source,
rule expressions, domain values, credentials, raw errors or report bodies.
Pseudonymous identifiers are sensitive; restrict database/export access.

Allowed reports are withheld if audit storage or commit fails. Explicit
guard/approval/host-verifier denials for authenticated operators are
recorded before returning a generic denial. Invalid operator contexts,
malformed requests, stale policy configuration, infrastructure failures
and candidate-validation errors are not guaranteed audit records; host
security logging must cover those categories, without sensitive payloads.
A callback error rolls back, unlike a successful false verifier result.

Authority::operator_audit_after(boundary, after, limit) is a trusted,
writer-backed exact-boundary reader, ID cursor and 1..500 bound. The host
must independently authorize audit readers. No public controller or CLI
is installed. Database triggers prevent UPDATE, DELETE and TRUNCATE;
trusted DDL/database owners can still bypass them. Retention and immutable
external export are separate operational work. Keep migration history
intact; no existing audit migration is rewritten.

## Tests

```sh
scripts/test-postgres.sh cargo test --locked -p authority-laravel --all-features --test postgres -- --ignored --exact operator::guarded_operator_workflows
```

The fixture covers exact configured action and scope, valid and denied
reports, mixed/missing/cross-tenant IDs, independent approval, static and
dynamic same-fact impact, dynamic object isolation, revocation serialization,
suspended subject, audit privacy/immutability, audit failure and ambient
transaction rejection.

Durable diagnostics, protected policy/schema publication, role-definition
and independent fact-change approvals are implemented in later slices
(APPROVALS.md, FINAL-WORKFLOWS.md). Remaining: independent security review,
full provenance/whole-release impact, external audit retention/export,
operator-specific load characterization and host-facing UI/API adapters.
