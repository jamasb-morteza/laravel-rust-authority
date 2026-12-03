# Architecture

Library-first, four crates:
- authority-core: pure Rust identities, resource schema, typed AST, validation,
  normalized predicates, decisions, explanation. No Laravel or database dependency.
- authority-relational: restricted relational read scope over validated IR.
- authority-laravel: configured Authority, native ServiceProvider, PostgreSQL
  migrations, authoritative revision/cache, RBAC/ReBAC/GBAC repositories,
  native SQL lowering and read-only query interface.
- laravel-authority: public facade, default Laravel feature and core-only build.

No separate service, duplicated domain model database, parallel engine or
compatibility API. Host configures registry, application/storage namespace
and named connection; actor authentication and membership are host-owned.
Core is independent of host tenancy; explicit standalone or tenant boundary
is passed in AuthorizationContext. Optional tenant mapping is part of the
resource contract. Application/storage keys live in Authority configuration,
not each resource.

One validated predicate enforces boundary, required attributes and identity
shapes, Allow disjunction, explicit Deny exclusion and mandatory constraints.
The native builder lowers the IR to bound expressions and correlated EXISTS.
Permissions, hierarchy, relationship and grant facts are checked in the same
resource statement. VersionedPolicy fences each statement with writer revision
and policy version and registered actor eligibility. Local cache stores
immutable plans keyed by full actor/principal identity and revision, never
final decisions or current time.

Writes use the configured writer and exact native transaction. Graph
mutations update/rebuild bounded closure atomically. Registry/role eligibility
is immutable in the current slice. No automatic provider-specific routing,
impersonation, mutation proof, RLS or distributed cache claims. See ROADMAP.
