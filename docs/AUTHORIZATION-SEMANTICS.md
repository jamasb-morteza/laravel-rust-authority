# Semantics
Mandatory tenant equality AND at least one allow AND no matching deny.
No policies or no allow = deny; explicit deny wins. Unknown/missing referenced
fields, invalid schema and evaluation errors must never permit access.
Initial slice supports required bigint and boolean fields; any missing or null
referenced field is indeterminate in memory and filtered out in SQL, even under
negation or a different matching branch. Empty all/any rejected at authoring.
Trusted application context is an explicit integration boundary, not a credential.
Only authenticated tenant members are represented initially. No global bypass.

Versioned mode adds an authoritative tenant revision and policy version fence.
A stale scope discloses no rows, not a fresh allow decision. A policy version
mismatch or database failure returns an error (the native async policy fails
closed). Current-state membership is a host responsibility. The core row
evaluator is for trusted fixtures and static checks; persisted-resource
authorization uses the relational path. Required SQL columns must have the
declared PostgreSQL types. Keyset ID pagination requires unique IDs per tenant.
