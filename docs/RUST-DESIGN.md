# Rust design
Use distinct identifiers, associated resource ability, resource ID, tenant
and principal types, private validated plan fields, exhaustive enums and
Result errors. No unsafe, runtime code or procedural macros.
The core now has one dependency (uuid, default features disabled), with no
Laravel, SQL or async runtime dependencies. The closed representation traits
support i64 and UUID identifiers, and i64/bool/UUID attributes. Host-specific
newtypes may convert explicitly at the trusted boundary; direct custom
representations, string/ULID storage and richer attributes remain planned.

TypedField<R,T> and TypedExpr<R> constrain field type, resource identity and
context operands. The trusted static field declaration is checked against the
resource descriptor at validation (including declared type for field-to-field
comparisons). The runtime AST also supports raw static definitions but every
rule goes through the same bounded validation. The private ValidatedPolicy
owns immutable definitions and the validated schema; it binds contexts without
revalidating or trusting unvalidated expressions.

Rust types cannot attest to database freshness, correct SQL schema mappings or
trusted membership. Native SQL binding, revision fences and integration tests
provide complementary guarantees. Authorization proofs remain planned.

AUTH-B09/B10 foundation: SecurityId is a closed non-boolean bigint/UUID
enum. BoundaryMode explicitly separates standalone and tenant ID kind.
BoundaryConfig and IdentityRegistry validate trusted startup
configuration. AuthorizationBoundary and EntityIdentity have private
fields and full-value equality/hash semantics. ModelId<M> brands the
scalar ID by EntityModel. DirectIdentityContext has distinct actor and
principal fields and currently allows only verified direct actors with
both eligibility flags. No unchecked actor-to-principal switch. These
types do not attest to host DB existence or membership and are not yet
consumed by the legacy compiler.
