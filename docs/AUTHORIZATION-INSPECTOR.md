# Authorization Inspector, explanation and policy simulation (AUTH-I01/I02/I03/I05/H06)

The inspector is a trusted operator API, not a public authorization
endpoint. The ordinary denied HTTP response must stay generic. A host
must independently authorize access to inspection, especially inspection
of another principal, and enforce its exact boundary and administrative
scope. Reports can disclose existence of otherwise denied resources,
policy structure, visibility constraints and permission facts. Do not
accept untrusted raw policies, arbitrary principals or resource IDs
directly from a public route. Use GuardedOperator for application-facing diagnostic services (see
GUARDED-OPERATORS.md). The raw interfaces below remain trusted maintenance.
The package does not mint impersonation
contexts, bypass current actor verification, or provide a dashboard.

## Inspect live effective row permission

```rust
let reports = policy.inspect_many(
    &verified_context,
    &[file_id, another_file_id],
).await?;

for item in reports {
    if let Some(report) = item.report {
        inspect_in_trusted_service(report.explanation, report.permission_paths);
    }
}
```

VersionedPolicy::inspect_many inspects one exact configured resource
type and ability for a verified context, preserving request order.
1..128 unique typed native IDs are required. No arbitrary SQL, unbounded
table enumeration, joins from request input or raw domain values in
the result. Native UUID and bigint IDs use the same interface.

The same normalized Plan that is executed by ordinary row queries
supplies the effective SQL predicate, mandatory attribute/shape
checks, combined Allow and Deny predicates and required constraints.
All are selected from the same writer statement/snapshot together
with the exact active policy version and revision. The actual final
SQL predicate (TRUE only) determines the effective decision; the
diagnostic flags never reconstruct a different policy decision.
SQL NULL/UNKNOWN fails closed. Combined query compilation is bounded
to 32000 bindings and 2 MiB. Host must configure statement timeout,
indexes, request size/rate limits and trusted operator authorization.

The current writer is queried outside ambient host transactions.
Boundary, native tenant ID, live actor generation/auth evidence,
resource retirement and active version fences are mandatory.
DynamicPolicy also requires its exact loaded boundary and stored
logical object discriminator. A requested missing, out-of-scope,
retired or stale-version row, or a row with expired/suspended actor
context, yields report=None, not its sensitive existence/denial cause.
Structurally invalid contexts and database failures are errors.
A report is an observation, not reusable authorization evidence;
it may become stale immediately, and must not be used to authorize
a write. No authorization fact, audit envelope or revision is written
by inspection. Host owns separate administrative inspection auditing.

## Decision report

- explanation.decision: Allowed, Denied or Indeterminate. Only
  Allowed is effective permission; Indeterminate fails closed.
- explanation.reason: Allowed; MissingOrInvalidAttribute
  (includes required NULL/malformed identity shape); ExplicitDeny;
  RequiredConstraint; NoApplicableAllow; ExternalAuthorizationRequired
  when the mapped catalog has not been provisioned.
- valid_attributes, allow_matched, deny_matched, required_satisfied:
  native three-valued flags (Option<bool>). A missing catalog adds
  a fail-closed Deny in the normal compiler, not an explicit human
  Deny. The report differentiates missing catalog state. A missing
  required attribute takes diagnostic precedence. Other flags can
  still be useful when the effective decision is denied.
- policy_version and revision from the same statement snapshot.
  Not a versioned proof, freshness lease or historical record.
- permission_paths: None for an unmapped ability, otherwise exact
  current catalog presence, direct_allow, direct_deny, role_allow,
  relationship_allow, grant_allow, grant_deny. The same native
  permission path builder supplies both the combined authorization
  predicate and these per-path flags. Role Allow includes eligible
  inherited roles; relationship Allow includes userset closure;
  grants include time validity, revocation and applicable delegation
  chain checks. Flags are evidence of matching paths, not independent
  authorization. Mandatory restrictions still apply. Organizational
  relationship conditions inside ABAC rules are represented in the
  combined predicate, not in the mapped relationship flag.
- conflict(): both combined Allow and Deny predicates match on an
  inspected row, excluding synthetic missing-catalog denial. This
  is a local overlap signal, not a proof of a policy bug: an explicit
  Deny overriding an Allow is often intentional. Does not solve
  global policy satisfiability, SoD conflict analysis or privilege
  subsumption.

The Effective Permission Explorer is a bounded set of row reports
for one trusted configured ability. To inspect several abilities,
call their separately configured policies; those calls do not share
one database snapshot. No per-rule IDs, role hierarchy path trace,
grant chain ID trace, raw field values or field-read/write diagnostic
report is provided yet.

## Compare a proposed static policy without publication

```rust
let impact = policy.simulate(
    &verified_context,
    &candidate_resource_ids,
    proposed_rules,
).await?;
```

Proposed rules are validated with the same backing resource contract,
ability, registry, relationship target validation and existing permission
catalog/delegation restrictions. The candidate is bound only as an
internal Plan, not returned as an executable policy or scope.
Current/proposed final decisions, diagnostics and permission paths
are computed in a single authoritative SELECT on the same facts,
resource rows, boundary, current version/revision and statement-time
clock. This gives a sample of how changed rule predicates would affect
the current data; it is not a future release or permission-fact change.

PolicyImpact carries ordered current/proposed row reports, per-row
ImpactKind (NewlyAllowed/NewlyDenied/UnchangedAllowed/UnchangedDenied/
Unavailable), counts of each and proposed_conflicts. An Indeterminate
decision counts as not allowed. Missing/out-of-scope/stale rows are
Unavailable, not counted as denied. The proposed report's version and
revision describe the current evaluation snapshot, not a predicted
future version. No revision increase, policy publication, fact change,
audit write or mutation permit. Results cannot prove a future publish
safe; subsequent fact changes, expiry, different storage contracts,
manifest retention/reset or version publication can change decisions.

## Dynamic CRM manifest simulation

```rust
let invoice = registry.load::<CustomObject>(
    boundary, "invoices", "read", 64,
).await?;
let reports = invoice.inspect_many(&verified_context, &invoice_ids).await?;
let impact = invoice.simulate_manifest(
    &verified_context, &invoice_ids, proposed_manifest,
).await?;
```

Parse and validate the complete candidate using the same published
manifest grammar, trusted backing schema and logical ability mapping.
The current loaded logical object, discriminator and selected ability
slot must match. The selected ability's permission declaration (presence,
relationship and grant flags) must stay unchanged; facts for that
ability remain in the existing release namespace. No candidate
permission or relationship namespace is invented. The other abilities
and field rules are validated but not included in the impact report.
Only selected object's row-rule impact is compared. The current
release must still be active when the SELECT executes. Unknown
object/ability/contract or invalid candidate returns a validation error.

Do not treat this as a preview of actual publication of a changed
permission-bearing manifest: retention currently requires byte-identical
permission-bearing manifests and reset may remove all old Allows and
Denies. See DYNAMIC-PERMISSION-RETENTION.md. This report simulates
rules against existing facts, not reset/remapping/retention effects.

## Remaining work

GuardedOperator provides a separate privileged diagnostic guard and
audited operator workflow; see GUARDED-OPERATORS.md. Remaining:
full fact inventory and per-rule/role/grant/relationship provenance,
independent field/mutation explanations, proposed fact changes,
whole-release impact with explicit permission migration/reset,
historical evaluation, multi-context/ability snapshot reports, large
population streaming, CLI/UI integration, privacy/stress benchmarks
and independent security review remain open. Existing audit and
dynamic parser diagnostics remain separate. The original raw inspector slice required no migration; the guarded
operator workflow adds a separate audit migration, no runtime dependency.
