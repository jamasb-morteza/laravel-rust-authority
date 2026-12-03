# Runtime logical object schemas and policies

Initial AUTH-F04 slice. Runtime logical object names, fields, ability names and
structured rules compile into the same validated static Rule/Expr, Plan and
native SQL lowering. No parallel authorization engine, string interning or
leaked allocations. No SQL or executable policy input.

## Trusted backing resource

The host declares a Rust Resource with a native bigint/UUID ID, a non-null
text object discriminator, optional native tenant mapping, and typed backing
columns (e.g. flexible storage slots for CRM objects). The host owns the
actual storage types, uniqueness of native resource IDs within the boundary,
deterministic text equality/collation, and non-null discriminator contract.
Never reuse the backing resource's boundary or connection with different
storage semantics.

DynamicSchema::new takes a positive schema/policy release version, a runtime
object key, the trusted backing discriminator column, field mappings and
ability mappings. Logical names must be lowercase ASCII identifiers of at
most 63 bytes. Each field maps to a distinct declared native column of the
exact type; ID, tenant and discriminator cannot be remapped. Logical ability
names map one-to-one to host-declared typed ability slots within the schema.
At most 256 fields and 64 ability slots. Different logical objects may map
different names to the same storage slots. Object discriminator is a mandatory
Require predicate added for every mapped ability, not an ordinary Allow.

~~~rust
let schema = DynamicSchema::<CustomObject>::new(
    version,
    "invoices",
    "object_kind",
    vec![
        DynamicField::new("total", "number_slot", Kind::Integer),
        DynamicField::new("status", "text_slot", Kind::Text),
    ],
    vec![("read_invoice".into(), Ability::View)],
)?;
let rules = vec![DynamicRule {
    ability: "read_invoice".into(),
    effect: Effect::Allow,
    when: DynamicExpr::Compare {
        field: "total".into(),
        op: Compare::Ge,
        operand: DynamicOperand::Literal(DynamicValue::Integer(100)),
    },
}];
let policy = authority.dynamic_policy(&schema, "read_invoice", &rules, 128)?;
let ids = policy.query(&context).await?.ids_after(None, 100).await?;
~~~

This is a trusted host configuration/publication seam. Never select a schema,
field mapping or policy supplied by an untrusted request. Host stores its
logical definitions and publishes a new immutable boundary policy version
for every change to definitions, mappings or rules. Build from the trusted
published release only; the package does not yet persist/compare manifests
or reject a host reusing the same version with different definitions.

## Structured rules and shared validation

DynamicRule contains logical ability, Allow/Deny/Require, and a DynamicExpr.
Supported expressions: constant, comparison, All/Any/Not, native single-kind
polymorphic owner and bigint/UUID polymorphic owner. Operands support native
integer, boolean, UUID, owned text, another mapped field, registered
principal alias, or tenant. Ordered comparisons remain integer-only.
Text literals use Arc<str> inside existing IR/plan to share immutable
runtime values across cached bindings; SQL uses a bound owned string.
No arbitrary physical column names from rule input, no arbitrary operators
or functions. Unknown or invalid fields, abilities, entity types and kinds
are rejected. Identity and tenant contracts remain those of the core;
missing attributes and malformed polymorphic shapes fail closed.

All rules (including inactive abilities) pass validation. Bounds: at most
256 rules including mandatory object constraints, 1024 expression nodes,
depth 32, text literal <=4096 bytes without NUL. Empty groups rejected.
A structured AST is supplied by the host; parsing untrusted input into that
AST with bounded size/depth and source diagnostics remains AUTH-H05/H06.

## Read adapter and boundaries

Authority::dynamic_policy returns a read-only DynamicPolicy<R> which wraps
the existing VersionedPolicy<R>. Query, point checks, count, keyset and batch
operations use the same validated predicate and authoritative revision fence.
There is no unrestricted backing-table builder. Missing or stale policy
version fails closed; old query scopes become empty after revision change.
Standalone and shared database tenancy use the same resource contract.

The initial adapter is ABAC/static-fact rule evaluation compiled from
runtime definitions. It does NOT attach a backing-table-wide RBAC, ReBAC or
GBAC catalog: that would silently share permissions across logical object
types. Nor does it expose dynamic mutation or field projection through this
interface. Host must keep the discriminator immutable for its resource
lifecycle and avoid unrestricted host reads.

## Remaining work

Runtime-created logical objects/aliases on host-declared typed storage are
supported. Arbitrary new physical columns/tables, JSON/EAV attribute storage,
unbounded custom ability IDs, package-owned schema registry/version history,
canonical serialization, policy parser/migration, dynamic object-specific
RBAC/ReBAC/GBAC, field-specific projection/search and protected mutations
remain pending. Host storage provisioning, schema evolution and manifest
publication are explicit trusted responsibilities. No performance or
independent review claim.
