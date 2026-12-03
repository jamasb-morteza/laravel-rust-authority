# Compatibility
Development host: Rust/Cargo 1.100.1, Laravel CLI 0.4.0, installed framework 0.1.5
(MIT; requires Rust 1.99). Pin =0.1.5 until API compatibility is tested.
Disable framework default Inertia/template features; enable database-postgres.
Dependency license/security transitive audit and MSRV CI remain pending.

Phase B API change: Resource requires associated Id, Tenant and Principal
types. Context is generic; existing i64-only resources should use i64 for all
three. AuthorizedQuery::ids_after returns Vec<R::Id>. The additional UUID
dependency resolves to uuid 1.29.3 in the lockfile (MIT OR Apache-2.0, crate
MSRV 1.89, reviewed installed manifest; full transitive audit still pending).
Laravel 0.1.5 native UUID binding and Decode verified in installed source and
PostgreSQL 18.7 integration. Core-only builds do not require Laravel.
Migration 000002 requires a coordinated upgrade; see DATA-MODEL.md.


Phase E API: `PermissionCatalog<R>` maps typed abilities to immutable keys;
`VersionedPolicy::with_permissions` adds tenant-scoped permission predicates.
`RbacStore<R>` manages roles and assignments/direct permissions. Migration
000003 creates tenant-qualified RBAC tables and requires 000001/000002 first.
000004 adds role inheritance edges and the bounded closure table; it requires
000003 and backfills self rows for existing roles. The package currently
supports PostgreSQL and native correlated EXISTS.
Direct/role permission checks require the versioned SQL path; row-only Rust
evaluation reports Indeterminate for unresolved permission nodes.

Migration 000005 requires PostgreSQL 15+ syntax (NULLS NOT DISTINCT) and is
tested on PostgreSQL 18.7. RelationshipStore, ObjectRef and RelationshipSubject
are exported by the Laravel facade. Permission::with_relation opts in;
existing catalogs without a relation retain previous semantics. The
complete policy version must change when relation mappings change.

Migration 000006 adds resource-instance grants. GrantStore, GrantId and
GrantTerms are facade exports. Permission::with_grants opts in; existing
catalogs remain unchanged. Uses native Laravel Timestamp binds and a
fixed db::raw! statement_timestamp() expression, not caller SQL. Enable or
disable grants only with a coordinated policy version publication.

Review foundation: new core identity and boundary types are facade exports;
old Resource and Context remain unchanged. The public unversioned query
now rejects mapped permission plans; callers must use VersionedPolicy.
Mapped catalog entries must be provisioned before static or database-backed
access can succeed for that ability. No migration changes in this review.
