# Optional PostgreSQL tenant RLS (AUTH-J01..J05)

## Feasibility and security boundary

The default Authority execution engine compiles one validated row/field
policy into native SQL. Ordinary queries deliberately execute on the
current named writer outside ambient transactions; protected mutation
and service proofs use their own explicit root transactions.
PostgreSQL RLS is additional defense in depth, not a replacement for
the application engine.

This initial opt-in slice enforces the native tenant, current verified
actor generation/expiry, active policy version and revision, and
resource retirement at the database row boundary. It does not install
every RBAC/ABAC/ReBAC/GBAC rule as a persistent PostgreSQL policy.
Within the correct tenant, a raw SQL query can still disclose rows and
fields denied by application policies. Use the application policy
compiler for every row/ability/field access. The authorized_ids method
demonstrates applying both layers in the same native transaction.

**Threat model:** accidental missing tenant predicates and stale or
missing transaction context, on explicitly protected tables under a
dedicated ordinary PostgreSQL login. PostgreSQL custom settings are
mutable by SQL running as that login. They are not authenticated
credentials or a defense against SQL injection, hostile host callbacks,
malicious database owners, superusers, or compromised application
database credentials. Do not expose arbitrary SQL/SET/role changes to
clients. No claim of protecting unconfigured tables, owner/migration
connections, security-definer code, unsafe views, foreign-key/unique
constraint inference, trigger/cascade side effects, or all SQL errors.
Only trusted host code can install or invoke this interface.

## Enable and provision

```toml
laravel-authority = { path = "../laravel-authority/crates/laravel-authority", features = ["postgres-rls"] }
```

No new dependencies, package migrations or role creation in the
application package. Feature off by default. Host owns the migration
and dedicated login/privilege configuration. Two named native Laravel
connections must route to the **same** authoritative PostgreSQL database:
the trusted owner/migration connection and a separate runtime connection
whose login is not a table owner or a member of another role, is not
superuser or BYPASSRLS, and has no elevated role attributes. Do not use
SET ROLE from an elevated login. Protect connection credentials; no
runtime access to owner/migration credentials. Grant only the required
DML on the protected table, no TRUNCATE or TRIGGER, and read-only SELECT
on public.authority_boundaries, public.authority_entity_types and
public.authority_identity_lifecycle. Mapped permission checks also need
read access to the corresponding fact tables; never grant arbitrary
fact writes to this dedicated runtime. Host must control functions,
schemas, triggers, views, constraints and other privileges separately.

Supported table: public-schema ordinary nonpartitioned,
non-inherited table with declared non-null native bigint or UUID tenant
and resource ID columns. Use correct unique native IDs (or tenant-local
composite key) and immutable tenant ownership as required by Authority.
Standalone tables, other schemas, partitions/inheritance, existing
third-party RLS policies, and automatic privilege discovery are not
supported. Typed Resource and IdentityRegistry validation are mandatory.
Every table is independently and explicitly configured; no automatic
ALTER of all domain tables.

```rust
let runtime = Authority::new(registry, "authority_runtime")?;
let rls = RlsTenantPolicy::<File>::new(
    runtime.clone(), "authority_runtime",
)?;

// Trusted migration/installation, not request-time code.
// Both connections must point to the same database.
rls.install("authority_owner", boundary).await?;
let status = rls.inspect(boundary).await?;
assert!(status.safe());
```

install takes an exclusive lock in a root owner transaction, verifies
the table shape and refuses any pre-existing RLS policy or enabled/forced
flag. It enables and forces row-level security, creates one restrictive
FOR ALL TO PUBLIC policy with identical USING and WITH CHECK guards,
and a permissive FOR ALL policy for the exact configured ordinary login.
Both policy expressions receive a fingerprint comment calculated from
PostgreSQL's stored expression trees. No replacement/drop of host
policies, privilege grants or automatic repair. The restrictive policy
cannot be broadened by adding a permissive policy; the runtime audit also
rejects extra policies. These fingerprints detect accidental DDL drift,
not malicious administrative edits. OIDs/expression representations
may change on restore or major upgrade; review and explicitly reprovision
as a trusted migration before serving traffic. No runtime auto-repair.

## Transaction context and use

```rust
let ids = rls.authorized_ids(
    &row_policy, &verified_context,
    None, 100, verify_current_actor,
).await?;
```

authorized_ids requires a VersionedPolicy of the same typed resource,
same Authority registry instance and named runtime connection. It binds
the ordinary validated row predicate and revision/context/resource
fences, executes a bounded native ID-only keyset page (1..1000) in
the same RLS transaction, and returns results only after final revision
and actor verification checks. No raw domain fields or separate
authorization proof is returned. Host verifies actual membership/
session using the trusted verifier. This is the initial integration
seam, not automatic wrapping of every existing Authority API.

Trusted services may use run(context, policy_version, verifier, work)
to execute explicitly authorized native transaction SQL under a tenant
barrier. **run itself is not a row, field or mutation authorization
permit.** Its raw callback is for trusted application code only and must
apply row/field/action checks and domain invariants separately. Do not
put unguarded request-facing DML in this callback or write security
facts from it. Existing guarded mutations, proof services, field
projection/search and ordinary VersionedPolicy::query do not
automatically join this RLS scope: ordinary queries intentionally bypass
ambient transactions. On an RLS runtime connection without context,
protected table reads yield no rows and writes are rejected by RLS.
Keep all domain SQL on the provided transaction, not a pooled builder
outside it.

The run implementation rejects nested transactions and requires the
native root READ COMMITTED transaction, pins a trusted search_path,
takes an access-share table lock and audits the actual login/table
before any callback. It reads the current revision/version, verifies
live actor evidence and the host verifier, rechecks them, and installs
bound transaction-local settings with set_config(..., true). The settings
include exact full authorization boundary, resource/table, native tenant,
policy version, revision, actor type/key/generation/expiry, and the
current full transaction ID. The RLS guard requires:

- Same current transaction ID (pg_current_xact_id_if_assigned), exact
  table/resource key and full application/storage/tenant boundary.
- Exact native tenant equality, current policy version/revision.
- A live actor generation with registered actor/principal eligibility
  and unexpired statement-time context.
- No terminal retirement of the row's typed resource identity.

Absent settings fail closed. Invalid settings may cause an SQL error,
also fail closed. USING filters SELECT/UPDATE/DELETE; WITH CHECK blocks
inserting a different tenant or moving a row across tenants. It does not
make arbitrary domain UPDATE authorization safe. After callback success
the root transaction checks revision and actor liveness again and
commits only on success. Subsequent statements after a committed
revision change see no rows under old context. A statement begun before
revocation may complete using its earlier snapshot; final check is not
a lock spanning commit and does not replace mutation authorization.
No external effects, competing security transactions, changes to
settings/roles/search_path, manual commit or other privileged SQL in
the callbacks. Host owns transaction duration and pool sizing.

SET LOCAL reverts on commit/rollback; the full transaction ID additionally
rejects session-level residue or a reused pool connection from an
earlier transaction. This assigns an xid even for a read transaction:
transaction-ID churn and extra per-row checks should be benchmarked
before adoption. No PgBouncer/multi-host/failover guarantee; a connection
must remain on one transaction-capable authoritative PostgreSQL writer.
Host owns correct routing, permissions and planned schema changes.

## Bypass/configuration audit

RlsStatus.safe is a structural fail-closed runtime check, including
current_user/session_user matching the expected login, active/enabled/
FORCE RLS and row_security=on, native table shape, ordinary login with
no role membership or elevated attributes, no owner/TRUNCATE/TRIGGER
privileges, read-only guard metadata (including column-level writes),
and exact two-policy layout, role assignment and expression
fingerprints. Missing/unsafe protection rejects run before its work
callback. inspect is an explicit trusted diagnostic, not permission
evidence. It runs on the actual named writer and should be called
outside host transactions. Host must independently audit other
table/function/view privileges, owner/migration access and unexpected
schema changes. It does not log every row filtered by RLS; ordinary
PostgreSQL logs and host monitoring should handle operational security
events. Do not publish RlsStatus to ordinary users.

## Validation and remaining gates

The real PostgreSQL fixture uses a separate ordinary login over the
disposable runner's private Unix socket and a one-connection pool.
The test covers the native tenant barrier, missing context, bigint and
UUID tenant/ID handling, commit/rollback pool reuse, deliberately stale session-level settings, cross-tenant
insert/update/delete, same-transaction compiled row check, stale
version/revision, expired/suspended actor, terminal resource retirement, nested transaction rejection,
owner audit and accidental policy expression drift.

Remaining: full field/ability-aware RLS integration, guarded writes
under RLS, multi-table and standalone schemas, optional partitions,
automatic privileged configuration/denial auditing, role/privilege
and cross-connection deployment checks beyond the documented slice,
RLS performance, pooling/replica failover and independent security
review. No production-readiness or hostile-SQL isolation claim.
