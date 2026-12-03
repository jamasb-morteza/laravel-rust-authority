# ADR 0015 — Organizational predicates and protected target assignment

Accepted initial execution slices. Do not prescribe an organizational
model or confuse organizational scopes with isolation boundaries. Reuse
the existing bounded relationship graph and shared predicate IR for
composable direct/inherited scope predicates and trusted native FK/morph
correlation. Require intersects applicable Allows, never grants by itself.
Validate mapped entity aliases and native kinds before executable policy
construction; external facts require existing authoritative revision fence.
No implicit role inheritance, numeric privilege rank or parallel compiler.

Use separate immutable source mutation and target resource policies under
one Authority instance/connection/release. Build an exact polymorphic
assignment patch internally from the target ID in the verified boundary.
Lock and recheck source and destination on the same writer transaction;
verify final source identity and live target access before commit.
Preserve existing SoD, postcondition and revision/audit. No request-owned
target type, boundary, SQL or reusable proof. Host verifies lifecycle,
context and exact business constraints, and must not expose assignment
columns in unrestricted general mutation. Record destination identity in
audit, not host values. Initial audit migration extended pre-release.

See ORGANIZATIONAL-AND-TARGET-SCOPES.md. Advanced context, organizational
registry, multi-target/bulk and other mutation types remain pending.
