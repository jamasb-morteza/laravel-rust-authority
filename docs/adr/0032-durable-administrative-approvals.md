# ADR 0032 — Durable administrative approvals

Choose a bounded, single-use reviewed ticket attached to the exact typed
administrative command, not a bearer token or a new policy engine.
PostgreSQL stores random ticket ID, requester/approver identities and
generations, SHA-256 of length-framed command, workflow, version,
reviewed revision, expiration and terminal state. Root writer boundary
lock serializes issuance, cancellation and the existing revisioned
mutation. Any intervening revision invalidates the ticket. Consumption
at reviewed_revision+1 links to the existing audit transaction, including
approver attribution. Mutation rollback restores unused ticket state.
Require current initiator/approver scope and trusted real-person/target
verification at both stages. Terminal rows are append-only under ordinary
SQL transitions; owner/DDL and privileged insertion remain trusted.

Extend RoleAdministration, FactAdministration and DynamicFactAdministration
in their existing mutation paths. Explicit trusted require-approval config
prevents the ordinary unapproved entry point from bypassing the ticket.
Preserve existing trusted host-only approval configuration where it is
deliberately selected. PublicationAdministration always requires a ticket
and calls the shared native version/snapshot publisher. Static code artifact
digest is host verified, not package attestation; dynamic snapshot digest
covers exact prepared source and reset/retention intent. Diagnostic read
tickets are deferred because read-only auditing does not advance revision.
No release readiness or independent review claim. See APPROVALS.md.
