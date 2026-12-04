# ADR 0028 — Optional derive and native developer interfaces

Accept an opt-in proc-macro crate generating only the established
Resource, EntityModel and AbilityMarker traits plus TypedField
constants. Require explicit physical table and identity/tenant
marking; no inferred tenant, eligibility, schema DDL or permission.
Reject unsupported types and duplicate/invalid metadata during
compilation; retain all ordinary schema and policy validation.
Core-only derive support, explicit crate_path override, no new
external dependency versions.

Provide native service resolution and typed model/resource ID extension
traits delegating to current lifecycle and row-scope APIs. No global
actor resolution, arbitrary builder or detached mutation grant.
Explicit provider opt-in for read-only native console registry/status/
audit/roles/health/active-dynamic-policy commands. Trusted operator
only, explicit boundary and bounded outputs; no state reset,
impersonation, arbitrary policy execution or cache flush. Use native
migration commands. Provide opt-in assertions over actual bounded
native query results; infrastructure errors propagate. Verify the
public API in the independently locked reference application and real
native console tests. See DEVELOPER-EXPERIENCE.md for limitations.
