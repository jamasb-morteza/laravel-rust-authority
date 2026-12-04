# ADR 0022 — Protected CRUD and bounded batches

Accepted initial static execution slice. Creation requires an existing
authorized anchor and independent stored-row and input field rules.
Native IDs are host allocated; tenant and optional fixed anchor FK are
bound by Authority. Stage only under the revision and anchor locks;
verify RETURNING identity and actual stored-state policy, fields and
anchor before commit. No generic host write callback.

Delete reuses the same lifecycle retirement/fact cleanup as trusted entity
removal, following exact policy-scoped native DELETE and retaining
history. No self-delete, reuse, implicit domain cascades or restore.
Bound update/delete batches to 64 unique IDs and one resource/boundary.
Reuse one guarded row executor; recheck every update postcondition at
batch end. Audit one revision and bounded exact affected identifiers
without host payloads. Add the array to the initial audit migration;
pre-release schema, no legacy or alternate table.

Issue a separate opaque consuming AuthorizedUpdate permit through a
higher-ranked service callback on the locked writer transaction.
Check actual ability, apply the existing full mutation policy, require
successful consumption and final stored-state check. Failed/unused
permits roll back. No arbitrary transaction accessor. See PROTECTED-CRUD.md
for the host contract, remaining operations and limits.
