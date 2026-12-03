# ADR 0014 — Dynamic logical schemas and record action duties

Accepted initial execution slice. Reuse typed Resource and existing
validated IR. Runtime logical names resolve only to declared native backing
columns and ability slots, with mandatory object discriminator Require
and existing tenant boundaries. Owned text literals share immutable
allocation across plans; native SQL binds values. All abilities validated
and bounded. Read adapter cannot attach a backing-table-wide catalog or
expose dynamic mutation. Host owns storage and immutable published schema
version. Persisted manifests, arbitrary dynamic physical storage and
object-specific policy facts remain pending; no parallel engine.

Use persisted symmetric action conflicts and exact typed actor/resource
history for record-level dynamic SoD. Host binds semantic action at trusted
MutationPolicy configuration. Exclusions require labelled protected
mutations, checked under the existing boundary/row transaction. Record
history only after successful postcondition, with first/last audit revision.
Add/remove exclusion serialized with writes; reject pairs inconsistent with
tracked history. Keep history across deletion and revocation. No arbitrary
reset, implicit real-person alias mapping or bypass of ordinary policy.

See DYNAMIC-SCHEMAS.md and DYNAMIC-DUTIES.md for exact interfaces and
limitations. Existing audit migration extended pre-release; no V2 schema.
