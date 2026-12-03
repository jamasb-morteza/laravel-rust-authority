# ADR 0018 — Typed state-transition constraints

Accepted initial execution slice. Reuse typed fields, scalar kinds and
comparison semantics. Represent pair constraints separately from permission
rules: they are mandatory guards, never an alternate authorization engine.
Brand before/after operands by resource and value type, validate against
the schema and bound complexity. Require every referenced field on both
snapshots; missing/NULL fails closed, even under negation.

Use the existing MutationPolicy root writer transaction. After source and
target locks, read only the required fields, overlay native typed Patch
values and evaluate the proposed pair. Re-evaluate the actual stored pair
after UPDATE under the existing postcondition and lifecycle/revision fence.
Preserve target and SoD checks. Audit source identity and action only, not
domain snapshot values. No additional table, dependency, parallel mutation
path or client-supplied old state.

Host owns state definitions and policy selection, correct schema, trigger
semantics and consistency discipline. No universal workflow engine or
reusable detached proof. Nullable, cross-record, dynamic transition
definitions and other operation types remain pending. See STATE-TRANSITIONS.md.
