# ADR 0012 — Guarded fact changes and bounded direct delegation

Accepted for the initial implementation. Before first release, extend the
existing grant migration directly; no parallel schema or compatibility layer.

Guarded fact changes use an independently configured versioned administrative
policy, one typed action and a trusted same-transaction verifier. Share store
mutation implementations with maintenance; do not expose unrestricted
transaction callbacks to request input. Host proves target mapping, contextual
attenuation, actual identity and indirect escalation/approval constraints.
Built-in checks alone do not prove general administrative authority.

Delegation is opt-in per ability and parent grant. Only direct finite Allow
chains, exact native resource and permission, full boundary/type/ID identity,
strictly decreasing remaining depth (at most four edges), and no self/ancestor
recipient. Every issuer must have current effective access at issuance; every
delegated read validates its ancestor chain, including live direct and userset
Deny. Static Deny/Require must be principal-independent; reject unsupported
policy configurations rather than assuming equivalent issuer constraints.
The same native resource predicate applies to all participants.

Revocation and entity removal cascade atomically; policy publication
conservatively revokes descendants, while roots remain subject to current
policies. Deny suspension may recover when the Deny disappears; explicit
revocation cannot. Use writer revision fences and database statement time.
No cached positive decision, bearer token, usage budget, userset delegation
or generic delegated administration. Host lifecycle and identity proof,
broader policy semantics, stress tests and independent review remain open.

See DELEGATION.md and ADMINISTRATION.md for normative interface contracts.
