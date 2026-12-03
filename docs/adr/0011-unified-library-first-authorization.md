# ADR 0011 — Unified library-first authorization

Accepted and implemented in the initial unified slice. Supersedes tenant-only
API/schema and any parallel/backfill proposal. No released consumer or real
authorization data exists. Use one fresh initial schema, one Resource and
AuthorizationContext, one validated IR, one set of repositories. No scalar
principal compatibility types. Preserve behavioral tests.

Authority owns immutable host registry/config and explicit named native
connection; Resource describes table, ability, native ID and optional tenant
mapping only. Registered type metadata persists per boundary, but host domain
instances are not copied into a separate registry table. Facts reference full
boundary/type/typed ID with type/kind FKs; host verifies actual existence and
lifecycle. Canonical boundary key includes application/storage and tagged
standalone/tenant ID; no synthetic tenant. Initial implementation shared
database with native tenant column; other topologies unclaimed.

Role type restriction immutable; inheritance eligible set must be subset
of inherited role set. ReBAC distinguishes direct subject from userset by
relation nullability, not reserved model alias. Grants retain distinct IDs
and statement-time windows; target kind FK matches catalog. Revisions and
cache bind full context and named connection. Entity cleanup + domain delete
atomic, host prevents invalid concurrent issuance/recreation. Batch reads use
same restricted scope/fence. See current normative docs and ROADMAP for
outstanding gates. Breaking pre-release schema changes permitted, no host
database reset or publication.
