# Changelog

## Unreleased
- Initial experimental workspace.
- Validated static resource/ability AST, tenant boundary and default-deny evaluation.
- Native PostgreSQL authorized read wrapper, async policy and service provider.
- Native revision migration, bounded compiled-plan cache and transactional fencing.
- Core, compile-fail, native provider and isolated live PostgreSQL integration tests.

- Associated bigint/UUID identifier types, typed field DSL and immutable policy validation.
- Mandatory constraints, bounded membership, ordered and field-to-field comparison,
  normalization preserving required attributes, and internal decision reasons.
- Forward revision-key migration, native UUID checks/keyset pagination, and 243-case
  PostgreSQL equivalence fixture. Experimental breaking Resource trait change.

- Initial tenant-scoped RBAC, direct principal Allow/Deny, permission catalogs,
  role management and correlated PostgreSQL EXISTS integration.
- Composite tenant foreign keys and transactional revision invalidation for
  all role/permission mutations; UUID and bigint integration coverage.
- Added bounded DAG role hierarchy with multiple inheritance, cycle/depth
  validation, transitive closure, and transactional edge/role removal.

- Initial ReBAC: explicit direct/userset tuples, bounded DAG implication
  closure, revisioned administration and native correlated SQL authorization.

- Initial GBAC: resource-specific principal/userset Allow/Deny, independent
  grant IDs, scheduled activation, statement-time expiry and revisioned
  irreversible soft revocation in the shared authorization predicate.

- B09/B10 review: initial typed identity and optional-tenancy boundary
  contracts, legacy permission-query/catalog fail-closed fixes, explicit
  transaction/connection routing preparation and graph probe hardening.
  Existing tenant-only execution path remains until coordinated migration.
