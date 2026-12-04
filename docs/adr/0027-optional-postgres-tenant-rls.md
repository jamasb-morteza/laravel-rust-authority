# ADR 0027 — Optional PostgreSQL tenant barrier

Accept a bounded defense-in-depth RLS slice, not a second policy
engine. Opt-in postgres-rls, explicit per-resource trusted owner
installation on ordinary public-schema bigint/UUID tenant tables;
dedicated ordinary non-owner runtime login, no role memberships or
TRUNCATE/TRIGGER/guard-metadata write privileges. Force RLS and use a
restrictive tenant/lifecycle/version/revision/context policy with
USING/WITH CHECK plus one role-specific permissive policy. Reject
existing policies; audit exact layout and stored-expression fingerprints
to detect accidental drift. No auto repair or application migration.

Native root READ COMMITTED transactions install bound SET LOCAL context
including the full assigned transaction ID, exact boundary/table/resource,
native tenant and live actor evidence. No context and stale pool residue
fail closed. Revalidate after trusted callbacks; settings are mutable SQL
state, not a defense against SQL injection or compromised DB login.
authorized_ids uses the normal compiler in the same RLS transaction.
Raw tenant transaction is not permission to read fields or mutate rows.
Existing ambient-independent readers and protected writes do not
automatically join this scope. See POSTGRESQL-RLS.md for host contracts,
audit limits and future full integration.
