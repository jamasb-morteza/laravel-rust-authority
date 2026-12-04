# Compatibility

Pre-release workspace version 0.1.0; publication disabled. Rust 1.99 minimum
declared, development Rust/Cargo 1.100.1, Laravel CLI 0.4.0, native Laravel
Rust pinned =0.1.5 with database-postgres and defaults disabled. Core depends
on uuid 1.29 (lockfile 1.29.3, MIT OR Apache-2.0). Full transitive security,
license and MSRV CI review pending.

Native ServiceProvider, async policies, named connection, transaction,
migrations, builder, correlated EXISTS, UUID and Timestamp bindings audited
against installed 0.1.5 source and integration tests. PostgreSQL 15+ syntax
required; tested PostgreSQL 18.7. No MySQL/SQLite or tenancy provider-specific
compatibility claim.

Consumer installs the facade; default-features=false excludes Laravel.
Independent Cargo consumer compiles through the facade and runs core-only.
Before first release breaking API/schema changes are permitted. Current
initial migrations target fresh databases. The additive seventh, eighth and ninth migrations are tested against the
populated historical six-migration state with native migrate, including
idempotent rerun and preserved authorization/audit state.
Never automatically reset a host database. Local logical and physical
recovery/planned switchover tests are described in RECOVERY.md and
QUALIFICATION.md. Stable Rust x PostgreSQL 15–18 and declared minimum
Rust 1.99.0 x PostgreSQL 18 matrix jobs are configured, but local registry
403 and toolchain-download timeout prevent claiming untested versions.
Registry packaging remains gated.


Runtime text policy support is opt-in via Cargo dynamic-policy. Without
laravel it is a pure core parser/compiler; with laravel it includes the
persistent registry adapter. Initial migrations include the registry table
even when the feature is not enabled. Host DynamicResource::CONTRACT_VERSION
and exact backing contract must match the published release. No new
third-party dependency.


DynamicResource now requires OBJECT_DISCRIMINATOR in addition to
CONTRACT_VERSION. Published backing contract label manifest2 includes
this column; republish pre-release manifest1 definitions. Permission
and bound relationship keys support owned runtime names; Permission
is Clone rather than Copy, with_relation is no longer const, and key
accessors borrow from their catalog. Existing static constructor usage
is otherwise unchanged. dynamic. and dynamic- prefixes are reserved.


Hosted candidate 0f6f535, CI run 47338775162, passed all seven jobs
including selected fixture matrix stable x PostgreSQL 15.20/16.16/
17.12/18.7 and Rust 1.99.0 x PostgreSQL 18.7 (25/25 selected native
security/migration fixtures). This supersedes the earlier local-only
network blockers for those exact matrix cells. It does not imply full
RLS/restore/load testing of every major, other operating systems or
all feature/platform combinations. Subsequent packaging corrections
require their own candidate CI result.
