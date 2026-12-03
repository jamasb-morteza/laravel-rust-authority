# Security
Experimental; do not use as sole production protection. Host is responsible for
trusted context and schema mapping. No raw policy SQL, no fail-open, no global
admin bypass. Row scopes are not mutation proofs. Audit before deploying.

The revision store is trusted host infrastructure, not an administrative
authorization API. Membership and admin rights must be verified by the host;
all security-relevant mutations must increment the appropriate revision
in the same transaction. No stale-policy guarantee for unversioned scopes.
Read authorization is not mutation authorization. Versioned scopes use writer
statement snapshots, not global real-time revocation or durable proofs.
Independent review, concurrency, distributed failure, dynamic schemas,
delegation, field authorization and RLS verification remain mandatory.
