# Semantics
Mandatory tenant equality AND at least one allow AND no matching deny
AND all applicable required constraints.
No policies or no allow = deny; explicit deny wins. Unknown/missing referenced
fields, invalid schema and evaluation errors must never permit access.
Static schema supports required bigint, boolean and UUID fields; any missing or null
referenced field is indeterminate in memory and filtered out in SQL, even under
negation or a different matching branch. Empty all/any rejected at authoring.
Trusted application context is an explicit integration boundary, not a credential.
Only authenticated tenant members are represented initially. No global bypass.

Versioned mode adds an authoritative tenant revision and policy version fence.
A stale scope discloses no rows, not a fresh allow decision. A policy version
mismatch or database failure returns an error (the native async policy fails
closed). Current-state membership is a host responsibility. The core row
evaluator is for trusted fixtures and static checks; persisted-resource
authorization uses the relational path. Required SQL columns must have the
declared PostgreSQL types. Keyset ID pagination requires unique IDs per tenant.

Validation precedes binding, checks every rule (even other abilities) and
limits resource fields (256), rules (256), AST/operand budget (1024) and
depth (32). Empty conjunctions/disjunctions and empty sets are rejected;
explicit constant true/false expressions are available. Equality/inequality
supports bigint, boolean and UUID; ordering comparisons support bigint only.
Same-kind field-to-field comparisons, trusted tenant/principal operands, and
bounded literal membership are supported. All referenced fields (including
right-hand field operands) must be present and correctly typed. This strict
contract intentionally survives constant folding, flattened boolean groups
and double-negation elimination. SQL NULL produces no access even in a
logically irrelevant branch. Unsupported types and nullable/optional
attribute semantics are future work, not approximated.

Internal explanation priority: missing/invalid attributes (indeterminate),
tenant boundary, matching deny, failed mandatory constraint, no applicable
allow, allowed. The explanation is a reason code, not a policy-level audit
trace. Do not expose it directly to untrusted callers. Persisted resource
checks remain authoritative SQL operations.


## Tenant-scoped permissions

For a permission-enabled plan, the final predicate is:

`tenant boundary AND mandatory constraints AND NOT(static deny OR direct deny) AND (static allow OR direct allow OR role-derived allow)`.

Role-derived permissions and direct Allow are additional Allow paths, not
implicit administrator bypasses. Direct Deny is checked independently and
wins even when a role or static ABAC rule allows access. Role permissions
currently grant only; there is no role-derived Deny effect. The static
permission catalog maps one typed Ability to one stable key per resource.
Keys are immutable semantic identifiers and are provisioned per tenant.

Role and permission administration is trusted host functionality. The host
must authorize the administrator and verify target membership. The package
cannot validate membership against an application-specific users table.
Composite tenant-qualified foreign keys prevent a role or permission row
from being attached across tenants. Permission SQL also binds the verified
tenant and principal keys in every correlated EXISTS query.

The row-only Rust evaluator cannot inspect PostgreSQL role assignments or
direct permissions; such a plan returns Indeterminate unless a static
deny/boundary result is already decisive. Persisted resource checks must use
the SQL-lowered plan. Every role, assignment, role permission, direct
permission and catalog provisioning mutation increments the tenant revision
within the same transaction. A committed mutation invalidates older scopes;
a failed mutation rolls back its revision increment. These guarantees are
statement-snapshot guarantees, not durable mutation proofs or global
real-time revocation.

## Role hierarchy and permission inheritance

A role may inherit permissions from multiple other roles. The directed edge
role_id -> inherited_role_id means the left-hand role receives the
right-hand role's permissions. Inheritance is transitive, and the graph is a
DAG: diamond-shaped graphs are valid, cycles are rejected. An assigned role
contributes its own role permissions plus those of every reachable inherited
role. Role grants remain Allow-only; direct Deny and static Deny still win.

The maximum path length is 16 edges. The tenant revision row serializes all
package mutations for that tenant; cycle/depth checks, edge writes, closure
updates and revision increments therefore commit or roll back together.
authority_role_closure stores one row per reachable ancestor/descendant
pair, with minimum and maximum path depth. Permission queries use this table
inside the same correlated SQL EXISTS predicate. They do not execute recursive
graph traversal for every resource query.

Adding an edge updates closure rows using the cross-product of the new role's
ancestors and the inherited role's descendants. Removing an edge rebuilds the
tenant closure from direct edges, preserving alternate diamond paths. Deleting
a role also rebuilds closure after cascading its incident edges. Rebuild uses
bounded recursive CTEs, detects corrupt cycles and rejects paths over depth
16. A committed edge change invalidates all older versioned scopes through
the existing tenant revision fence.

Delegation, separation of duties,
conditional roles, audit trails, RLS and distributed invalidation remain open.

## Initial ReBAC

An ability may map to one static relation key. A principal tuple grants that
relation on an object. A userset tuple maps membership of a source
(type, ID, relation) to a target (type, ID, relation). Implications propagate
transitively along explicit edges, not arbitrary business relationships.
The graph is a DAG with at most 16 implication edges in a path (not counting
the initial direct principal tuple). Mixed bigint and UUID object IDs are
supported, using separate native columns and canonical type-tagged keys.

The opt-in relationship predicate is another Allow path beneath the provisioned
permission catalog entry. It does not override static/direct Deny, mandatory
constraints, tenant equality, or required attributes. Row-only evaluation
remains indeterminate for unresolved external predicates. All checks use
the same native SQL scope; no per-resource graph traversal.

Object references include tenant identifiers but do not certify actual domain
ownership or existence. Host administrators must validate principal membership,
both endpoints, allowed relation/type combinations and lifecycle changes.
Do not reuse namespace/ID pairs without removing old tuples. This slice
does not implement a declarative relationship schema or relation-specific
Deny, unions/intersections of multiple relation keys, automatic cleanup,
or expiring/delegated relationship tuples.

## Initial GBAC

For an explicitly grant-enabled catalog ability, a grant is scoped to the
tenant, provisioned permission, native resource ID and principal/userset.
Direct usersets and transitive relationship implication membership are
checked authoritatively in the resource SQL statement. A grant does not
create a relationship tuple or confer grant-administration rights.

An active Allow contributes one more OR path. An active Deny contributes
to the explicit-deny disjunction, including against unrelated allow models
on that same resource/ability. Other resource rows are unaffected. Multiple
grants are independent; revoking one cannot revoke another.

A grant is active iff revoked_at is NULL and starts_at <= statement_timestamp()
and (expires_at IS NULL or expires_at > statement_timestamp()). Validity is
half-open and uses the database clock, not the application or cache clock.
An expired Deny no longer blocks another Allow path. Scope reuse observes
time transitions on a subsequent SQL statement without a revision change.
This is statement-snapshot behavior, not a durable mutation proof. Wall
clock jumps can change temporal decisions; synchronize database time.

Issuance/revocation are revisioned, trusted administrative mutations. Grant
records are immutable except one-way soft revocation. Every semantic catalog
change (including enabling/disabling grants) requires a new policy version.
The host validates actual domain ownership, membership, relation semantics
and lifecycle. No issuer provenance, delegation, per-grant ABAC conditions,
or automatic expiry cleanup yet.


## Required polymorphic identity semantics (not implemented)

All models use trusted identity namespace + registered entity type + typed ID.
Tenant-local IDs require verified tenant qualification (ADR 0010). Equal IDs of
different model types are not the same principal. An entity's role does not
imply that a different entity or its authenticated operator has that role.
Any effective-principal switch requires explicit verified authority.
ABAC ownership comparisons must match type and ID (or an explicit trusted
single-type contract); direct permissions, ReBAC and GBAC must match the
full identity. Role type eligibility must survive inheritance. Preserve
mandatory tenant boundaries, explicit Deny and default deny. AUTH-B09 is
a prerequisite for delegation. See ADR 0009 for migration and test gates.

## Required standalone and optional-tenancy semantics (not implemented)

Mandatory configured isolation boundary AND mandatory constraints AND at
least one allow AND no matching deny. In standalone mode the boundary is
the application; no domain tenant column is required. In tenancy-enabled
mode verified tenant context and ownership predicates remain mandatory.
No missing-tenant fallback or implicit global access. Optional narrower
scopes cannot weaken isolation. All models and compiled row queries must
enforce the same contract; the historical tenant-only code remains in use
until AUTH-B09/B10 are implemented.

Legacy permission-bound plans require authoritative provisioned catalog
state: if the mapped permission does not exist in its scope, authorization
fails closed even when a static Allow matches. The public unversioned query
rejects permission-bound plans regardless of boolean normalization.
