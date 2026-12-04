# ADR 0020 — Independent field authorization

Accepted initial execution slice. Reuse validated FieldRule in single-
and multi-field reads and protected mutation. Compose existing row scope
with independently authorized field presence/value selections using
native correlated subqueries in one writer statement. Return native
ID plus explicit Hidden or Visible nullable owned scalar. Bound fields,
page and statement complexity. No unfiltered model or raw builder.

Static optional independent permission catalogs reuse the existing
compiler/stores, with distinct row/field key and no delegation. Guarded
static mutation requires a rule for each writable column; apply all
patched-field guards to source/UPDATE and stored state. Preserve row
authorization, revision, context, target, transition, duty and audit.

Publish dynamic read_field/write_field declarations in the existing
manifest, validate every field/ability/mode, resolve only declared
logical names. Dynamic projection and mutation reuse the same native
field modules; the write guard includes the object discriminator on
stored state. Missing rules deny. Keep host policy publication and
trusted domain consistency assumptions. No new table, dependency or
alternate engine. Dynamic field catalogs, nullable writes, richer
masking, inference-safe queries, benchmarks and independent review
remain open.
