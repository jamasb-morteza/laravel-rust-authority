# Architecture
Facade -> Laravel adapter -> relational plan -> core. Core has no Laravel/database/runtime dependencies; it uses uuid.
Relational crate owns the context-bound predicate. Laravel adapter lowers into
native db::Condition; no administrator SQL. Authoritative PostgreSQL repositories manage role/relationship/grant facts
and revision transactions in the existing tenant-only implementation.
Never expose an unrestricted query as an authorized proof. Start a fresh query
from a trusted table mapping; do not attach policy to arbitrary unions or joins.

The initial native read wrapper exposes contains, count and bounded keyset ID
pagination. Underlying builder is private; writer connection is selected.
No field data or mutation API exposed. Trust still depends on the application's
membership resolution, policy freshness, schema mapping and connection configuration.


## Mandatory cross-model identity architecture (ADR 0009)

All authorization models must support registered polymorphic principals:
User, Contact, Employee, Team, Organization, ServiceAccount and future host
entities. Trusted namespace + stable entity type + typed ID defines identity.
Tenant qualification is required for tenant-local IDs, not standalone apps. A model
can be a role holder without being authenticated. Separate actor, effective
principal, resource and userset; no implicit rights between entity types.
RBAC role eligibility, ABAC ownership, ReBAC endpoints, GBAC recipients,
delegation provenance, cache keys, audits and RLS use the same identity
contract. Current code has a single principal namespace per resource;
multi-entity use is not safe yet. AUTH-B09 and AUTH-B10 are joint P0 prerequisites before
delegation. The final schema/API must be audited and tested, not inferred
from this design sketch.

## Optional tenancy architecture (ADR 0010)

Separate security identity, application isolation boundary, optional tenancy,
and narrower authorization scope. Standalone mode requires no host tenant
model or tenant column; internal package metadata uses an explicit boundary.
Tenant mode resolves verified tenant context through a trusted host adapter
and enforces resource ownership. No fallback from missing tenant to
standalone. The same IR, SQL, revision and cache model supports both modes.
Tenant/local scope inheritance is never implicit. Start with standalone
and shared-database tenancy; other routing/topology integrations require
verified capabilities and tests. The current tenant-only implementation
remains unchanged pending the B09/B10 migration.

## Core foundation and migration status

The new framework-independent identity/boundary contract lives in
authority-core/src/security_identity.rs. The registry validates aliases, ID
kinds and explicit eligibility; canonical keys include application/storage,
boundary, entity type and ID. It does not resolve actual credentials,
membership or connection routing. The old Resource/Context/Plan and stored
facts still require tenancy and one principal namespace. No conversion
from EntityIdentity to unqualified PrincipalId is provided. The next step
is to integrate verified context and resource boundary mappings into the
existing validated compiler, followed by coordinated migration.
