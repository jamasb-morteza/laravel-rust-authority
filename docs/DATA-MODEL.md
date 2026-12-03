# Data model
Application owns users, tenant membership and business resources. Initial slice
maps trusted non-null bigint tenant and typed columns. Planned package tables:
tenant-scoped roles, assignments, permissions, tuples, grants, revisions,
policy schemas and outbox. Composite tenant keys; transactionally increment
revisions with changes. No duplicate domain tables required.

Implemented native PostgreSQL migration: authority_tenant_revisions
(tenant_id BIGINT PRIMARY KEY, policy_version BIGINT > 0, revision BIGINT >= 0).
Tenant rows are explicitly provisioned by trusted host code. Business tables
must have correctly mapped bigint/boolean columns and a unique stable bigint
resource ID per tenant. A SQL column type mismatch is not a supported schema.
Package grant/role/relationship tables remain planned.
