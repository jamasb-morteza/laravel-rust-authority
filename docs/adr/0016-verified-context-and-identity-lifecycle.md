# ADR 0016 — Verified context and identity lifecycle

Accepted initial execution slice. A type registry is not an instance proof.
Require explicit actor enrollment, verified request issuance and active
generation/time fences on native execution. The structural core context is
only for pure evaluation; host-attested evidence is never a bearer credential.
Use database statement time and a bounded lifetime, same writer transaction
and boundary row lock for current host verification. Native cache key includes
full evidence. Authentication method is an exact category in the existing IR.

Use one native lifecycle table with typed IDs and boundary/type keys.
Rotate generations, suspend/resume acting, retain role facts during acting
suspension, and check live ancestor state for delegation. Terminal entity
retirement participates in existing cleanup and audit and permanently fences
retired resource IDs. Never reuse a retired identity. Host remains responsible
for actual domain state and authentication, non-login resource existence and
serialization of host membership changes. Initial migrations updated directly
before release. No V2 schema, alternate execution path or extra dependency.

See IDENTITY-LIFECYCLE.md. General contextual attributes, represented actors,
per-session revocation and provider-specific adapters remain pending.
