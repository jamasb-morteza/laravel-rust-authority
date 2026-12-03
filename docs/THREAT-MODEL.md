# Threat model
Untrusted HTTP data, tenant IDs, resource IDs, policies, cached state and queued
messages are adversarial. Trusted application constructs context from verified
membership. Cross-tenant access: mandatory predicate. SQL injection: identifier
validation and bound values. Missing attributes: fail closed. Future gates:
revocation races, stale cache, graph explosion, confused deputy, field inference,
policy injection, self-escalation, delegated token replay, TOCTOU, pool context leak.
