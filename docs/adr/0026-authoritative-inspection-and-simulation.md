# ADR 0026 — Authoritative bounded inspection and simulation

Accept a trusted, read-only inspector of 1..128 exact unique native
resource IDs. Reuse the current normalized plan and native lowerer for
effective decision, mandatory attribute/shape checks, Allow, Deny and
constraints; select all flags and current version/revision in one
writer statement. Preserve ordinary SQL TRUE-only semantics. Reuse the
native permission compiler for direct/role/relationship/grant path
evidence and distinguish absent provisioned catalog from explicit Deny.
Report observable Allow/Deny overlap, not global conflict proofs.

Apply tenant, active release, live context, terminal identity and
dynamic logical object boundaries even to privileged diagnostic reads.
Missing, stale, retired or out-of-scope rows return no report.
No raw values, untrusted expression, arbitrary SQL, proof or write.
Host must independently authorize and audit the diagnostic caller;
never render diagnostics as ordinary HTTP denials.

Static proposed rules and dynamic same-object/ability manifest rules
are evaluated using the current catalog and snapshot, not installed.
Return per-ID decision deltas and counts. Dynamic candidate selected
permission mapping must stay unchanged. No simulation of fact mutations
or reset/retention publication. See AUTHORIZATION-INSPECTOR.md for
contract, limitations and outstanding guarded operator workflow.
