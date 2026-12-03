# Organizational and target scopes

Initial AUTH-F05/F06 execution slices, independent of optional tenancy.
No new authorization engine, graph repository or external infrastructure.

## Organizational predicates

Use TypedExpr::<R>::related("assigned") for a direct or inherited relation
on the current resource. This uses the same boundary-qualified ReBAC tuple
and closure lowering as a mapped permission relationship. Host-defined
relation names are stable trusted configuration; membership facts are
managed through RelationshipStore and the shared audited revision lock.
Relationship scopes are not implicit role inheritance or a numeric scope rank.

~~~rust
let scope = TypedExpr::<Deal>::related("assigned")
    .or(TypedExpr::related("team_records"))
    .or(TypedExpr::related("shared"));
let rules = vec![Rule::require(Ability::View, scope)];
let policy = authority.policy_with_permissions(
    version, Ability::View, rules, catalog, 128,
)?;
~~~

Require intersects the applicable Allow paths with the scope; it is not an
Allow by itself. Explicit Deny, required attributes and tenant/object
constraints retain precedence. A separately configured Allow expression
may deliberately make a relationship an authorization path. The All scope
is a true constraint, not unconditional permission; None is false.
Use typed ownership predicates for own records and ordinary ABAC for custom
conditional restrictions, e.g. team AND not archived.

Assigned, shared, team, department, subordinate, managed, and organization
are application-defined relationship semantics. A principal may belong to
many teams or departments. Model nested departments, managers and team
membership using explicit userset edges and bounded acyclic closure.
No fixed organizational model, tenant requirement or implicit propagation.

## Native foreign-key correlation

Avoid materializing a relation per record when a registered organizational
entity is already referenced by a native domain column:

~~~rust
let team_scope = TypedField::<Deal, i64>::new("team_id")
    .related_to::<Team>("member");
~~~

Team implements EntityModel with a registered alias and native ID type.
The FK is declared by the trusted host as single-type, belongs to the same
boundary, and must not be used for a polymorphic identity. For a conventional
morph pair use TypedMorphField::<Deal,i64>::new("owner_type","owner_id")
.related_to::<Team>("member"), which also checks the exact stored type tag.

The shared compiler validates field type, identifier syntax, relation
syntax and the target alias/kind/eligibility against the configured
identity registry before executable policies are built. Required FK/tag
attributes use the usual strict missing/null contract. A conventional
single-kind morph scope is not a heterogeneous nullable BIGINT/UUID
scope union; missing declared fields fail closed. For heterogeneous
organizational targets use explicit per-record relationship facts until
a mixed-kind organizational mapping is supported. Actual FK target
existence, lifecycle and schema constraints are trusted host contracts;
the query follows authorization facts, not an arbitrary join to host tables.

Both forms compile into RelationshipCheck in the same Predicate IR.
Native SQL uses correlated EXISTS on authoritative tuples/closure, with
native ID correlation and the complete polymorphic principal identity.
Pure in-memory evaluation returns Indeterminate where an external fact
is necessary. Such plans require VersionedPolicy even when normalized
away; the unfenced Authority::query and public static narrow reject them.
FieldReadPolicy can compose validated relationship field constraints on
its already versioned row scope. The same IR works in protected mutations
and postconditions. Delegation-enabled abilities reject principal-sensitive
Deny/Require scopes, including relationships, until ancestor-specific
evaluation is supported.

## Protected target assignment

TargetAssignmentPolicy<R,T> combines a source MutationPolicy<R>, a
separate VersionedPolicy<T> authorizing the exact target and a typed
heterogeneous identity mapping on R. T is a registered resource, e.g. a
member, department, organization, team or workspace. Policies must be
built from the same Authority registry instance (clone the same Authority),
connection and policy release. The source policy's writable field allowlist
must contain exactly the distinct type, native bigint and native UUID
columns. The public assign method accepts a source ResourceId<R> and
target ResourceId<T>, no arbitrary patch, boundary or client type tag.

~~~rust
let assignment = TargetAssignmentPolicy::new(
    assign_deal_policy, assignable_team_policy,
    TypedIdentityField::<Deal>::new(
        "assignee_type", "assignee_bigint", "assignee_uuid",
    ),
)?;
assignment.assign(
    &context, deal_id, team_id,
    verify_current_actor_source_and_target,
).await?;
~~~

The target ID always resolves in the verified context's boundary.
The trusted verifier receives the current transaction, context, source ID
and exact registry-resolved destination identity. Verify actor/current
membership, target lifecycle, additional target restrictions and contextual
business constraints; use the same transaction and serialization discipline,
never external effects or caller-supplied authorization results.

The existing root READ COMMITTED mutation path locks the boundary revision,
checks policy version and source authorization, locks the source row, checks
dynamic SoD, locks the separately authorized target row and rechecks its
authorization after lock waits. It builds the assignment patch internally:
set type tag and native ID, clear the opposite nullable ID slot. Re-evaluate
source authorization in UPDATE, check existing postcondition AND exact
assigned identity, then recheck target access before committing. Audit event
resource_assigned contains source and typed target identifiers; rollback
removes both data change and audit/revision/history. No detached proof.

Host must route assignment through this interface and exclude assignment
columns from any general request-facing MutationPolicy. Trusted application
code and direct SQL remain outside package enforcement; correct native
columns, uniqueness, referential integrity and immutable entity semantics
are required. The same target-row and boundary lock order is used by this
protected route; host writes must follow the documented consistency contract.

## Remaining work

General organization discovery/management and declarative relation schema,
mixed-kind FK scopes, scope-specific role assignment/catalog grants,
host identity lifecycle adapters, contextual and multi-target policies,
target-specific administrative restrictions, bulk assignment, create/delete,
resource-tree moves/merge and full old/new transition expressions remain
pending. A single target resource may be any registered entity but no
implicit permission to administer users or organizations is provided.
No large-graph/lock-contention benchmark or independent security review.
