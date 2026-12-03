# Rust design

Closed Identifier and SecurityId types (bigint/UUID), model-branded ModelId
and ResourceId, typed abilities and fields. Registry-validated EntityIdentity
has private fields and full boundary/type/ID equality/hash. BoundaryMode is
an enum; standalone is not a fake tenant. Immutable registry/config owned by
Authority via Arc. DirectIdentityContext is a trusted host-verified actor
context; no unchecked principal switch. Rust types cannot prove DB existence.

ValidatedPolicy owns rules; Plan exposes read-only predicates, not arbitrary
constructors or raw SQL. TypedField, TypedMorphField and TypedIdentityField
bind validated native comparisons. Required attributes/identity shapes are
collected before boolean normalization. The same Plan is used for row and
SQL checks. Restricted AuthorizedQuery avoids unrestricted builder/projection
and mutation escape hatches. Cache owns Arc<Plan>; local Mutex poisoning
recompiles. Async transaction callbacks use exact native AnyTransaction.
Core has no framework/database dependency; facade feature gates integration.

Future typestate mutation/transition proofs, richer subject attributes,
derive macros and dynamic policy parser require their own validation and
compile-fail gates. Avoid needless crates, wrappers and unsafe code.
