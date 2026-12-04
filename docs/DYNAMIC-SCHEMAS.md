# Persistent runtime logical object schemas and policies

AUTH-F04 / H05 initial published execution slice. Runtime logical object,
field and ability names compile into the same validated Rule/Expr, Plan
and native SQL lowering as static policies. No parallel policy engine,
arbitrary SQL or runtime DDL. The pure structured DynamicSchema API
remains available in core. Native runtime execution now loads only
published manifests; there is no second unpersisted dynamic query route.

## Optional feature and host storage

Enable Cargo feature dynamic-policy on laravel-authority (with its normal
laravel feature). Without laravel, dynamic-policy provides the parser and
pure compiler only. Default builds do not compile the parser/registry.
The initial package migration includes the empty registry metadata table
in every installation. No external service or additional crate dependency.

Implement Resource for a host-owned backing table with native bigint/UUID
IDs, a non-null text object discriminator, optional matching tenant column,
and typed storage slots. Implement DynamicResource to provide stable
ability names mapping to actual Rust ability variants. CONTRACT_VERSION
must be positive and changed whenever the host ability mapping or backing
storage semantics change. OBJECT_DISCRIMINATOR fixes the one immutable
object-kind column for this resource. Every manifest must use it. The publisher stores the exact deterministic
contract: ABI label, host contract version, resource alias, table, fixed discriminator, ID and
tenant columns/kinds and sorted declared fields/kinds. A restarted reader
rejects mismatched contracts. Host must coordinate code/schema changes and
new authorization releases; a contract does not introspect live DDL or
prove the meaning of arbitrary Rust code.

~~~rust
impl DynamicResource for CustomObject {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";

    fn ability_slot(name: &str) -> Option<Ability> {
        match name {
            "view" => Some(Ability::View),
            "edit" => Some(Ability::Update),
            _ => None,
        }
    }
}
~~~

Logical fields must resolve to distinct declared native columns of the
exact type. ID, tenant and discriminator cannot be remapped. Logical
ability names map one-to-one to typed slots within an object. Mandatory
object discrimination is a Require expression, not a removable Allow.
Host owns storage constraints, unique native IDs per boundary, deterministic
binary text equality, the immutable object discriminator, domain integrity
and lifecycle. There is no arbitrary dynamic DDL, JSON/EAV adapter or
automatic conversion of existing domain values.

## Manifest language

A UTF-8 manifest starts with an object declaration, then semicolon-terminated
field/ability/rule declarations. Example:

~~~text
object invoices discriminator object_kind;
field total integer number_slot;
field status text text_slot;
field closed boolean locked;
ability read_invoice view;
allow read_invoice when total >= 100 and status == "ready";
deny read_invoice when closed == true;
~~~

- Names: lowercase ASCII letter followed by lowercase letters, digits or
  underscores, up to 63 bytes. Keywords used in expression syntax are
  reserved in those positions. Declarations are explicit; no imports,
  comments, scripting, external calls or implicit permissions.
- Types: integer (signed i64), boolean, text, uuid.
- Operators: ==, !=, >=, <=, >, < (ordered comparison integer-only).
  Boolean precedence: not, and, or; parentheses override precedence.
- Operands: integer, true/false, double-quoted UTF-8 text, uuid("..."),
  field(other_logical_name), principal(registered_alias), tenant.
- Polymorphic predicates: identity_principal(type_field,bigint_field,uuid_field)
  or morph_principal(type_field,id_field,integer) (uuid also supported).
- Rule effects: allow, deny, require. No matching Allow means deny;
  applicable Deny takes precedence. The shared compiler validates every
  rule, even a rule for a different ability. Missing attributes and malformed
  identity shapes fail closed according to the existing IR contract.

Text supports escaped double quote, backslash, n/r/t; raw control characters
and other escapes are rejected. Values are bound as native SQL parameters.
The parser accepts at most 64 KiB of source, 256 fields, 64 ability slots,
256 rules, 1024 parser node steps and recursion depth 28. The existing
compiler independently caps expressions at depth 32, 1024 nodes and
256 rules including injected object constraints. Text literals are at most
4096 bytes. No unbounded recursion or unvalidated string-to-SQL interpolation.

DynamicManifest::parse returns ParseDiagnostic with stable error category,
byte offset, one-based line and column. Semantic errors identify invalid
schema, ability slot or policy validation. This is initial diagnostics,
not complete per-field/rule source spans or suggested corrections.
Diagnostics contain no source or literal text. Treat manifests themselves
as sensitive configuration; do not put credentials or PII in policy values.

## Prepare and publish

~~~rust
let registry = authority.dynamic_schemas();
let invoices = registry.prepare::<CustomObject>(invoice_source)?;
let tickets = registry.prepare::<CustomObject>(ticket_source)?;

// The boundary is already initialized at version 1.
// Supply the COMPLETE desired runtime snapshot for version 2.
registry.publish(boundary, 1, 2, &[invoices, tickets]).await?;

let policy = registry.load::<CustomObject>(
    boundary, "invoices", "read_invoice", 128,
).await?;
let ids = policy.query(&context).await?.ids_after(None, 100).await?;
~~~

prepare parses and validates against the immutable trusted resource and
identity registry, including inactive rules. Its private prepared artifact
belongs to the exact Authority registry instance and connection. Publish
accepts prepared artifacts from different registered resource types under
that same instance. Limit 128 manifests and 1 MiB aggregate source per
release; duplicate resource/object pairs are rejected. Every resource
must be registered in the selected database boundary.

The expected version is compared while the boundary revision row is
locked. A monotonic new policy version, dependent grant invalidation,
manifest inserts and audit commit together in one native root READ COMMITTED
transaction. Concurrent publishers using the same expected version cannot
both commit. Failure rolls back all inserts/version/revision. Published
rows are insert-only and guarded by the active audited publication
transaction; UPDATE and DELETE fail. Privileged database owners and DDL
remain trusted. No direct writes or TRUNCATE.

Each release is a complete snapshot of dynamic definitions for that
boundary. Omitted objects become unavailable, an empty release removes
all active dynamic definitions. There is no implicit carry-forward.
Static policy code must also match the new global policy version.
RevisionStore::publish without dynamic manifests makes old dynamic
definitions inactive. Hosts with mixed static and dynamic policy must
coordinate a common release. Restore previous source by preparing it
again and publishing under a NEW version, never changing historical rows.

source_at::<R>(boundary, version, object) provides trusted historical
inspection. Authorize inspection and publication in the host; neither
method is a general request-facing schema administration API.
Audit records release and manifest metadata, not source or storage
contract contents. Source is retained in the immutable registry.

## Object-specific permission paths

A manifest may explicitly declare one permission catalog entry for each
logical ability:

~~~text
object invoices discriminator object_kind;
field total integer number_slot;
field closed boolean locked;
ability read view;
permission read relationships grants;
require read when total >= 100;
deny read when closed == true;
~~~

permission read enables direct and inherited role permissions.
Optional relationships enables direct and inherited userset relationships
to records of this exact object and ability; optional grants enables
direct and userset resource Allow/Deny grants. The optional keywords are
in this order. Unknown abilities and duplicate permission declarations
are rejected even when inactive. No permission declaration retains the
existing pure ABAC behavior. The catalog does not grant anything by
itself. Existing Require and explicit Deny, including direct and grant
Deny, retain precedence. The object discriminator is mandatory both in
the manifest compiler and the dynamic catalog binding.

Publication provisions each opted-in permission atomically with the
manifest. Permission keys are qualified by backing resource, boundary,
release, logical object and logical ability, e.g.
dynamic.v2.invoices.read. Relationship names are generated from the
persisted permission ID (dynamic-<id>); these prefixes are reserved from
ordinary static catalogs and relationship operations. Dynamic relationships
can receive ordinary direct principals or ordinary organization/userset
membership; the generated relations are terminal targets, not a way to
export a dynamic permission into another graph. No extra authorization
tables or alternate evaluator.

~~~rust
let invoice = registry.load::<CustomObject>(
    boundary, "invoices", "read", 128,
).await?;
invoice.change_role_permission(role_id, true).await?;
invoice.change_direct_permission(
    principal, Some(PermissionEffect::Deny),
).await?;
invoice.change_direct_permission(principal, None).await?;
invoice.change_relationship(
    invoice_id, RelationshipSubject::principal(principal), true,
).await?;
let grant = invoice.issue_grant(
    invoice_id, RelationshipSubject::principal(principal),
    GrantTerms::allow(),
).await?;
invoice.revoke_grant(grant).await?;
~~~

Role creation, assignment, inheritance and organization membership
continue to use the ordinary trusted role/relationship stores. The
dynamic fact methods are trusted administrative maintenance, not an
authorization check for the administrator. The host must authorize the
exact change, verify recipient membership and relationship semantics,
and prevent escalation before invoking them. Every change checks the
loaded release under the authoritative revision lock. Record-specific
issuance also locks the exact existing object row under the native ID,
tenant and immutable discriminator predicates, and rejects retired
targets. Revocation of a grant requires its exact permission ID. The
static grant revocation route cannot revoke dynamic grants. A stale
loaded policy cannot mutate the next release.

### Release reset contract

Dynamic permissions are release-local. Previous facts remain historical
and inert; no implicit grant, role-permission, relationship or direct
permission carry-forward, even for an unchanged manifest. In particular,
a removed object recreated in a later release cannot recover an old
permission. Ordinary publish rejects replacing a release containing
dynamic permission entries. Trusted administrators must explicitly use
publish_reset_permissions to replace it. That operation deactivates both
old Allows **and old Denies**. Plan for that policy change before calling
it: a new manifest's ABAC Allow can authorize even before new role facts
are assigned. Do not retry a rejected publication automatically using
the reset method. Explicit atomic fact migration/carry-forward, policy
impact preview, and historical fact retention/compaction remain pending.
RevisionStore::publish without manifests is a static-only release and
disables all dynamic execution.

The backing storage ABI is now manifest2 with the fixed discriminator.
Pre-release manifest1 rows are not silently reinterpreted; re-prepare
and publish them under a new version. Host must keep the actual object
discriminator immutable and native IDs unique across all objects in the
backing resource and boundary. Direct SQL and incorrectly configured
trusted host policies remain outside this package's enforcement.

## Runtime reads and limitations

load reads only the current authoritative release on the writer, compares
the exact backing contract, then parses and validates it again. The loaded
DynamicPolicy is bound to the exact boundary, logical object and ability.
Old loaded policies and previously returned scopes fail existing version
and revision fences after publication. Context evidence and actor lifecycle
remain enforced. No positive access decisions are cached. Point/count,
keyset and bounded batch all use the same validated IR.

This slice supports runtime logical ABAC, typed ownership, release/object/ability-specific
RBAC, ReBAC and GBAC, standalone and shared DB tenancy. No backing-table-wide
permission catalog is attached. Dynamic field read/write rules and protected single-record updates are
available through the same shared compiler and MutationPolicy (see
FIELD-AUTHORIZATION.md). Dynamic field-specific permission catalogs,
guarded dynamic fact administration, delegated dynamic grants,
atomic fact migration, custom unbounded ability IDs, JSON/EAV,
physical schema provisioning, independent schema-version migration and
impact analysis remain pending. The host chooses how to validate/approve
schema evolution and actual domain data migration. Parser grammar version
is recorded in the backing contract; future format changes require explicit
publication, not silent reinterpretation. Dedicated fuzz testing,
performance benchmarks, semantic source spans and independent security
review remain open.
