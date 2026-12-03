# Laravel capability matrix (0.1.5)
Sources: installed registry laravel-rust-0.1.5/docs and source crates; public
https://laravel.com/rust/docs/{authorization,packages,queries,cache}.
| Requirement | Laravel | Rust | Approach | Verification |
|---|---|---|---|---|
| Policies | auth::policy, async Result<Access> | typed abilities | host policy delegates | installed docs; compile pending |
| Packages | ServiceProvider, Registrar, with_providers | traits | native provider | installed source |
| Queries | db::Builder::filter, col, all, any, Condition negation | enums | native condition lowering | installed builder source |
| Cache | native cache and locks | immutable plans | revision-keyed, no final allow cache | docs; source/test pending |
| Persistence | database-postgres, transactions, migrations | typed results | PostgreSQL authoritative | source/test pending |
| Auth/context | native authentication and Context | explicit trusted context | host adapter | source/test pending |
| Events/queues/workflows | native services | bounded async work | outbox; not critical revocation path | detailed audit pending |

## Initial compiled and live evidence
Provider registration via Registrar::instance; package migrations registered by
db::migrations! and executed by native migrate command; async #[policy] delegates
to VersionedPolicy; writer connection, db::Condition and builder lowering;
db::transaction for revision and business changes. Tested with PostgreSQL 18.7.
Native cache/Redis, context resolver, model/field extensions, events, queue,
scheduler, workflow and richer native configuration remain to be implemented.

Phase B verification: native query Expr::eq/ne/lt/le/gt/ge, col-to-col
comparisons and grouped conditions; native UUID values and Decode in pluck;
native migration transaction preserves existing revision values. No raw
policy SQL. Only the static forward schema migration uses raw PostgreSQL DDL.


## Tenant-scoped RBAC
Use `PermissionCatalog<R>` to map typed abilities to immutable keys and
`RbacStore<R>` to provision the catalog, create/find/delete roles, assign or
revoke roles, attach/revoke role permissions, and grant/deny/revoke direct
permissions. All writes are transactionally revisioned. The host remains
responsible for administrator authorization and target membership checks.
Use `VersionedPolicy::with_permissions` to combine the catalog with static
ABAC rules. Its correlated EXISTS checks execute in the same PostgreSQL
resource query; direct Deny and static Deny override all Allow paths.

ReBAC uses the same native query-builder EXISTS lowering and VersionedPolicy.
Use Permission::with_relation, provision its catalog with RbacStore, and use
RelationshipStore for trusted tenant-scoped tuple grant/revoke. The
ObjectRef::resource constructor brands the target by its resource namespace.
The host remains responsible for authorization of relationship administration
and object/principal validation.

GBAC uses Permission::with_grants, GrantStore::issue/revoke and the same
VersionedPolicy. Issue after verified host admin/ownership/membership checks.
GrantTerms uses native laravel::time::Timestamp. The native builder adds
correlated EXISTS for Allow and Deny, with a fixed statement_timestamp()
expression. No request-derived SQL or cached time values.


## Planned optional tenancy adapter (AUTH-B10)

Standalone application integration must not require tenant setup, middleware
or tenant_id columns. Tenancy-enabled hosts provide a trusted adapter for
current tenant resolution, membership/ownership validation and configured
storage routing. Missing context is an error, never a standalone fallback.
Specific framework/plugin adapters and database-per-tenant routing require
source verification and real integration tests. No particular provider
compatibility is claimed yet. See ADR 0010.
