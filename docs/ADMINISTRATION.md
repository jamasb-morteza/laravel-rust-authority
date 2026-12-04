# Administrative authorization and separation of duties

Status: initial AUTH-F10 and AUTH-E10 execution slice. This is not a general
administrator policy language or a complete workflow/audit system.

## Trusted provisioning and protected administration

The host constructs Authority with its immutable registry, explicit boundary
mode and named PostgreSQL connection. Existing RbacStore, RelationshipStore,
GrantStore and RevisionStore methods are trusted maintenance/provisioning
interfaces; do not expose them as raw request handlers. There is deliberately
no implicit superuser, global bypass or emergency override.

A trusted bootstrap establishes roles, permission catalogs and initial
administrative capabilities. For ordinary role-assignment requests, use
Authority::role_administration(version) and RoleAdministration::change.
The protected interface exposes only the typed RoleChange::Assign and
RoleChange::Revoke operations. It cannot change role definitions, permission
facts, relationships, grants, exclusions or administrator capabilities.

A capability is exact boundary + actor entity alias + native actor ID +
RoleId. It is not inherited, delegated or implied by an ordinary role.
Bootstrap/maintenance can set or replace one of three mutually exclusive
modes for that actor and role via RbacStore::grant_role_administration:

| Mode | Allowed |
| --- | --- |
| Manage | Initiate assignment or revocation after current host verification |
| ManageWithApproval | Initiate only with independent approval |
| Approve | Approve only; cannot initiate the change |

The mode applies to a particular actor/role pair, not every administrator
of that role. A host requiring universal approval must never provision
Manage for that role. RoleAdminMode is a typed enum, not a privilege rank.

For both initiator and approver the package also requires the exact role
to be currently held (directly or through role closure), registered actor
eligibility, eligible role types, and no direct Deny for any permission
from that role's effective permission set. This is deliberately conservative:
an equivalent set of direct permissions without holding the role does not
satisfy this condition. It prevents assigning a role not held by the actor
but does not prove a comparison of all contextual ABAC/ReBAC/GBAC resource
rights. The host verifier must enforce contextual attenuation and any
additional target or organization limits. No numerical privilege hierarchy.

~~~rust
// Trusted provisioning, not a request path.
rbac.grant_role_administration(
    boundary, manager, reader, RoleAdminMode::ManageWithApproval
).await?;
rbac.grant_role_administration(
    boundary, approver, reader, RoleAdminMode::Approve
).await?;

// Host has verified the current actor and prepares a trusted verifier.
let admin = authority.role_administration(policy_version)?;
admin.change(
    &context,
    RoleChange::Assign { principal: recipient, role: reader },
    verify_current_actor_target_and_approval,
).await?;
~~~

The verifier receives the same native transaction, verified context and
exact typed change. It must revalidate current authentication, membership,
target existence and status, contextual authorization, and independence
of real actors (including controlled identities or aliases representing
the same person). Its return is RoleAdminDecision::Denied, Verified, or
ApprovedBy(AuthorizationContext). The latter must come from a host-verified,
operation-bound, current approval, not a client-supplied approver ID.
The package checks boundary, distinct actor/target/approver identities,
exact approval capability and current held role/direct-deny state.
The host-owned approval mode can consume its own exact approval record
in the same transaction. Alternatively configure require_durable_approval
and use the package-owned exact-command, single-use ticket (APPROVALS.md). It must not change authorization facts or perform external
effects. If any later check fails, approval consumption and role change
roll back together.

Every protected change acquires the boundary revision lock, requires a root
READ COMMITTED transaction and matching published policy version, checks
current authority and host verification, and calls the same role assignment
implementation used by maintenance. No detached capability proof escapes.
Self-assignment/revocation is rejected. Revoking a role/capability or
deleting an actor invalidates later guarded changes; deleting a role cascades
its administrator capabilities. Failed checks roll back the revision too.

## Static separation of duties

Trusted configuration declares a symmetric pair of mutually exclusive roles
with RbacStore::exclude_roles(boundary, role_a, role_b). Each pair is stored
once with sorted RoleIds. Self-conflicts and cross-boundary roles are invalid.
Removing the pair via remove_role_exclusion is trusted maintenance.

The effective role set of a complete polymorphic principal includes all
assigned roles and inherited descendants. A pair cannot coexist in this set.
A role hierarchy also may not imply both roles even if no principal
currently holds that ancestor. Exclusion creation checks existing state;
inheritance insertion checks the resulting closure and all affected
assignments. Assignment checks just the target's effective role set.
Violations reject the transaction rather than silently dropping a role.
Revocation and deletion only reduce effective role sets; deleting roles
cascades exclusions. All these writes serialize through the same revision
row, preventing concurrent conflicting assignments from both committing.

~~~rust
rbac.exclude_roles(boundary, invoice_maker, invoice_checker).await?;
~~~

This is static pairwise role separation, not a general cardinality or
permission/action-level constraint language. Direct permissions, grants,
and relations are not themselves role assignments. The host must enforce
workflow and resource-level SoD separately; two aliases controlled by one
person are not automatically linked by the identity registry.

## Guarded fact administration (AUTH-F10)

FactAdministration<A,R> binds a separately configured VersionedPolicy<A>,
a catalog for R and exactly one FactAdminAction. A is the administrative
target (e.g. organization/management record), R the affected resource type.
The typed FactChange covers direct Allow/Deny/revoke, role permission
grant/revoke, relationship grant/revoke and ordinary grant Allow/Deny/revoke.
It does not confer delegation capability or edit roles, registries or policies.

The same writer transaction and revision lock verify current actor,
administrative target, configured action, policy version and host verifier
before executing the shared repository mutation. The target row is locked
and the administrative predicate rechecked after the verifier. Direct
self-target changes and edits to roles held by the actor (including inherited
roles) are rejected. The verifier is trusted application code and must
authorize exact subject/object/ability/relation and actual scope, current
identity and membership, all indirect self-escalation (usersets, controlled
aliases, removal or replacement of Deny), global permission changes,
contextual attenuation and any required approval. In particular a permitted
admin target is not automatically authority over every fact in its boundary.
No arbitrary mutation closure, raw SQL from requests or independent engine.

~~~rust
let admin = FactAdministration::new(
    administrative_policy, file_catalog, FactAdminAction::GrantAllow,
)?;
let result = admin.change(&context, management_id,
    FactChange::IssueGrant {
        target: file_id, ability: Ability::View,
        subject: RelationshipSubject::principal(recipient),
        terms: GrantTerms::allow(),
    }, verify_exact_change).await?;
~~~

Configure require_approval with an independent ApprovalPolicy to enforce
package-owned durable single-use tickets for this interface; otherwise
approval requirements are host-owned. Role assignment retains its separate
built-in approval modes. See APPROVALS.md. The host must not
pass unconditional verification callbacks in production. Built-in checks
do not establish a general comparison of effective administrative authority.

## Native integration and remaining gates

Uses the existing native Laravel named connection, transaction, bound
query macros, registered types and revision fencing. The typed command,
mode and verifier result constrain the protected interface; PostgreSQL
uses indexed set-based closure/assignment joins with no graph traversal on
the resource-read hot path. The constraint-insertion and hierarchy check
can examine the entire boundary; large-graph performance is not yet
benchmarked. No new dependency, compatibility schema or parallel engine.

Pending F10: protected role-definition and policy/schema administration,
general contextual effective-authority comparison and independent approvals
for fact changes. Pending E10: general multi-role
cardinality constraints, per-resource action separation, package-owned
approval workflow and cross-identity real-person resolution. Durable
administrative audit, denial audit and event integration belong to I06/I07.
No independent security review or production-readiness claim.


DynamicFactAdministration fixes a loaded object/ability/release and
one FactAdminAction, separate administrative row policy and trusted
scope verifier. It reuses the existing dynamic fact executor; no
caller-selected dynamic permission or relation key. Exact anchor and
record-specific targets are locked before final authorization, and
direct self/held-role/self-grant edits rejected. Host indirect escalation,
approval and attenuation checks still required. See
DYNAMIC-PERMISSION-RETENTION.md.

## Guarded diagnostic operator workflows

Use GuardedOperator for separately authorized inspection, simulation and
impact, with independent approval and a durable read audit. The existing
role assignment and fact change mutation interfaces remain separate; this
does not add protected publication or package-owned approval tickets.
See GUARDED-OPERATORS.md.

## Durable approval and publication

See APPROVALS.md for package-owned exact-command approvals, rollback and
replay protection, independent static/dynamic fact-change approval and
protected static/dynamic policy publication. Trusted maintenance APIs
remain separate and must not be used by untrusted request handlers.


## Administrative capability provisioning

See CAPABILITY-ADMINISTRATION.md for protected exact-mode grant/revoke,
independent approval, current eligible role/active recipient checks and
atomic audit. Do not expose the raw bootstrap methods to request handlers.
