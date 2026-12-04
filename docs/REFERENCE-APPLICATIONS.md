# Independent reference application (AUTH-K01..K05)

## Purpose and execution

The reference host in examples/reference-app is its own Cargo workspace,
with its own locked dependency graph. Its only Authority dependency is
the public laravel-authority facade; it also uses the exact supported
Laravel Rust version and Tokio as host dependencies. The reference
compiles and runs against the public interfaces, not internal crates
or test-only constructors. The five modules model independent
authorization application namespaces, but use one disposable native
Laravel application and one fixture database. This is a runnable backend
reference, not five complete HTTP/UI products.

```bash
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 scripts/test-references.sh
```

Requires Linux, Rust compatible with the manifest, Python 3, PostgreSQL
initdb/pg_ctl and a Redis-compatible server/client (Redis or Valkey).
The runner formats/lints the independent manifest, builds it with its
committed lockfile, starts authenticated disposable local services,
boots Laravel, runs the Authority provider's migrations and invokes
the application. There is a bounded runtime deadline. PostgreSQL uses
the runner's private Unix socket and fresh cluster, not a user-supplied
connection URL. No real data, service, Git worktree or external app is
modified. Only the disposable cluster receives synthetic domain data
and fixture role grants. The runner reuses the repository target
directory to avoid redundant disk consumption and removes its fixture
services on exit.

Expected success markers:

```text
AUTH-K01 BASIC PASS
AUTH-K02 SAAS PASS
AUTH-K03 FILE MANAGEMENT PASS
AUTH-K04 DYNAMIC CRM PASS
AUTH-K05 DISTRIBUTED PASS
```

GitHub CI runs this independent executable alongside the full native
PostgreSQL/Redis integration suite and existing core-only consumer
smoke. The reference app has no package-owned production migrations or
new runtime dependencies.

## Common host contract

main.rs contains the common trusted host wiring:

- Native Laravel Application boot, AuthorityServiceProvider, named
  PostgreSQL writer connection and optional named Redis cache store.
- Application-specific BoundaryConfig and IdentityRegistry. Type
  aliases and native identifier kinds are fixed by the host; no
  untrusted resource table names, policy ability names or tenant keys
  become executable SQL. The user model uses native bigint identifiers;
  SaaS demonstrates UUID tenants and tenant-local bigint resource IDs.
- The host domain membership table is keyed by exact boundary and
  typed actor key. The verifier queries actual active membership on
  the supplied transaction. No generic "always true" verifier in
  the reference modules. Enrollment and fixture identity selection
  happen only inside trusted setup code. The MFA enum is a synthetic
  fixture method label, not a real authentication exchange.
- Boundary provisioning and fact administration are explicit trusted
  operations. Do not expose them as unrestricted HTTP CRUD.
- Real hosts must derive the actor and tenant from an authenticated
  session and current membership, not accept an arbitrary principal
  or context from request JSON. Coordinate membership changes with
  revision/lifecycle invalidation, and deny before making external
  effects. The basic fixture demonstrates suspension first, then
  domain membership removal, so a partially failed removal remains
  fail-closed. It is not a general atomic membership adapter.
- Domain tables use native IDs and suitable uniqueness/foreign keys.
  IDs are not permission proofs; do not reuse retired domain IDs.
  Ordinary request routes should return generic authorization
  failures, not detailed trusted inspector reports.
- Never put owner/bootstrap credentials in a request-serving role.
  The fixture owner is intentionally privileged only within the
  isolated temporary database. The RLS demonstration uses a genuinely
  separate restricted login.

## K01 — Basic standalone editorial application

Source: examples/reference-app/src/basic.rs.

No tenant column, no fake tenant and no global permission mode.
Standalone boundary, actual membership and verified actors. An author
can read their own drafts and published articles; other private drafts
are denied. A transaction-branded AuthorizedPolicy with the ReadArticle
marker independently guards title disclosure. A typed MutationPolicy
allows only the author to edit an unpublished title, validates the
stored postcondition and field rules, and rechecks membership. Test
unknown actors, cross-author edit denial, authorized read/edit, and
session invalidation after suspension. No detached proof is stored.

## K02 — Multi-tenant SaaS

Source: examples/reference-app/src/saas.rs.

Two UUID tenant boundaries share one invoice table, with a composite
(tenant_id,id) key and identical actor/resource IDs. A manager inherits
an invoice-reader role in one tenant only. The other tenant has no
implicit permission; direct permission must be separately provisioned.
Independent read field rules redact internal_cost while revealing total.
Field-aware aggregation sums only authorized totals; filtering a hidden
cost reveals no matching rows. Direct Deny overrides inherited Allow,
and stale scopes become empty without affecting the other tenant.

The final portion installs optional PostgreSQL RLS on the fixture
invoice table and audits a separate ordinary read-only login. A
one-connection pool reads zero rows without context. The same mapped
Read ability is narrowed with a mandatory total constraint, then
executed through authorized_ids inside RLS. Unprovisioned auditor,
explicitly denied manager and out-of-scope invoices are denied;
authorized auditor receives only the expected IDs. This is tenant RLS
plus application row authorization, not complete field or mutation RLS.
See POSTGRESQL-RLS.md for its threat model and deployment limitations.

## K03 — RoxiFile-inspired file metadata and sharing

Source: examples/reference-app/src/files.rs.

Tenant-local files and folders with a composite foreign key. File
viewer relationship, explicit resource Allow grant, explicit Deny for
locked files, cross-tenant separation, grant revocation and stale
scope invalidation. An explicit finite grant can target a folder's
viewer userset; merely belonging to a folder does not implicitly grant
every file. Removing the userset relationship removes the effective
file access without rewriting the grant.

The owner can create only under the exact authorized folder anchor.
CreatePolicy injects the anchor ID and checks independent write
fields and stored state. A guest cannot create in the owner's folder,
and the owner cannot create in an unauthorized folder. DeletePolicy
requires the exact folder-editor relationship and unlocked state;
deletion retires the identity, so re-creation with that ID fails.
This is metadata authorization only. No Telegram, chunk transfer,
download URL signing, storage encryption, share links, storage I/O,
or modification of the real RoxiFile project. A host must check
authorization at every actual transfer entry point and coordinate
object-byte side effects through its own durable workflow.

## K04 — RoxiRM-inspired dynamic CRM

Source: examples/reference-app/src/crm.rs.

Trusted typed backing table with logical invoices and tickets,
published immutable manifests, separate logical ability mappings
and independently granted dynamic permission facts. Granting invoice
Read does not grant ticket Read even with the same physical ability
slot or table. A foreign tenant cannot use the loaded policy.
Field rules hide closed-invoice notes and block searching hidden
values. Dynamic typed mutation rejects writes to closed invoices,
another object or a value exceeding the allowed total; the valid
mutation commits and is read back through the logical field interface.

simulate_manifest compares candidate rule impact on the current
facts without publication. Then add a new contacts object using an
exact revision-fenced retention preview, keeping existing permission-
bearing manifests unchanged. Old scopes become stale, retained
invoice permissions work in the new release, and new objects default
deny. No arbitrary physical table access or implicit cross-release
permission copying. See DYNAMIC-PERMISSION-RETENTION.md and
AUTHORIZATION-INSPECTOR.md for limits. This is a backend reference,
not a full CRM schema builder, UI or production RoxiRM integration.

## K05 — Distributed application

Source: examples/reference-app/src/distributed.rs.

One published logical object and a native shared Redis manifest
cache. Verify the store is reachable, grant access and retain an
authorized scope. Launch the same executable as an independent OS
process with a trusted fixture-only maintenance command to commit
direct Deny on the same writer. The original process rejects the old
scope, a fresh scope and a freshly loaded cached policy. A warm
manifest is not an authoritative Allow.

Use a durable RevisionConsumer to read committed events in order.
A failing handler leaves its cursor unchanged; retry and acknowledge
each exact event, instantiate another consumer with the same key,
verify persisted checkpoint and idle state. Handlers must be
idempotent; this reference does not promise exactly-once external
effects. The worker command is not an HTTP endpoint. The fixture
does not simulate multi-host failover, network partition, a full
scheduler, or performance at scale. See DISTRIBUTED-CONSISTENCY.md
and DISTRIBUTED-BENCHMARK.md.

## Production adoption checklist

Use the examples to map existing domain resources, ability enums,
verified actor/session adapter, database schema, trusted rules and
explicit provisioning. Keep row, field, target and write authorization
at the corresponding domain service boundary. Use guarded administrative
APIs for request-facing changes; the reference bootstrap/maintenance
calls are not safe public routes. Plan storage side effects, tenant
routing, transaction lock order, schema/privilege migrations, testing
and observability in the host. Do not copy the disposable app's
fixture-only identity selection or privileged setup into production.

The scenarios validate a working public facade and representative
positive/negative authorization paths. Remaining AUTH-K work includes
real HTTP authentication/session adapters, full deployed applications
and actual host-specific integrations. No external project is changed
or claimed compatible without reviewing its actual code. The package
is pre-release; independent security review and the remaining AUTH-H,
AUTH-I and AUTH-L release gates are still required.
