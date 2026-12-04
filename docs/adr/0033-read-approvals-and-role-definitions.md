# ADR 0033 — Read approval consumption and role-definition guards

Use the existing durable ticket table, with a second mutually exclusive
terminal consumption pointer to an operator audit row at the reviewed
boundary/revision. Do not increment revision just to consume a read
ticket; reports only escape after atomic audit and consumption commit.
Bind exact subject context, ordered IDs, action, dynamic object/ability
and typed candidate expression structure or manifest bytes. Reuse shared
conditional consumption, cancellation and terminal invariants. Require
an independent approver in configured durable workflows; unique trusted
workflow key identifies fixed target ability/configuration.

Extract the existing native RBAC role creation, deletion, inheritance
and exclusion executors, leaving one implementation for trusted
maintenance and guarded role-definition operations. Use a fixed action,
separate management/approval policies, exact command ticket and
same revision/audit transaction. Conservatively reject affected roles
effectively held by either participant. Host verification of indirect
benefit and actual identity/scope remains mandatory. No changes to
bootstrap trust boundaries. See FINAL-WORKFLOWS.md.
