# Data model
Application owns users, tenant membership and business resources. Resources
declare ID/tenant/principal representations (BIGINT or UUID), with boolean,
BIGINT and UUID attributes. Resource identifiers must be unique and stable
within the tenant. Native database schema must match trusted descriptors.
Planned tables: tenant-scoped roles, assignments, permissions, tuples, grants,
policy schemas and outbox. Composite tenant-aware keys; increment revisions
transactionally. No duplicate domain tables required.

## Implemented PostgreSQL migrations
Migration 000001 creates authority_tenant_revisions (tenant_id BIGINT PRIMARY
KEY, policy_version BIGINT > 0, revision BIGINT >= 0).
Migration 000002 converts the existing key into TEXT COLLATE "C", prefixes
existing values with i64:, renames it to tenant_key and adds a format CHECK.
UUIDs use canonical lowercase uuid: keys. These disjoint formats avoid
collisions between representations; business columns remain native BIGINT/UUID.
Existing policy versions and revisions are preserved. The database CHECK
enforces format; only the trusted host API generates keys from valid i64/UUID.
Tenant rows must be explicitly provisioned by trusted host code.

Upgrade requires downtime for older processes: migration renames a column
used by the old adapter, and PostgreSQL may take an exclusive lock during
the conversion. No backward-compatible rolling deployment is claimed.
Forward migration and pre-existing revision preservation verified in the
local PostgreSQL 18.7 fixture. No package grant/role/relationship tables yet.
