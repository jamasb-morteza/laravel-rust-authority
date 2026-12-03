# Resource and identity contract

Resource declares Ability, native Id, TABLE, stable AUTHORITY_KEY, ID_FIELD,
FIELDS and optional TENANT_FIELD/TENANT_KIND. It does not declare app/storage,
a scalar principal type or a mandatory tenant type. Model descriptors
implement EntityModel with native Id and stable ALIAS. Alias ownership is
trusted configuration, never request-selected. Register the resource alias
and matching native ID kind with resource eligibility in IdentityRegistry.

Authority is constructed with an immutable registry and explicit Laravel
connection name. BoundaryConfig binds application/storage namespace and
Standalone or Tenant(IdKind). Standalone accepts None and no tenant column;
tenant mode requires a verified ID and a matching native tenant column.
No missing-tenant fallback or implicit shared/global resource bypass.
The adapter verifies the registry and connection when constructing queries.
The host owns the actual connection topology and must not remap a storage
alias to different data under the same authorization contract.

AuthorizationContext currently represents direct actor == effective principal.
The structural core context alone cannot execute native queries. Enroll eligible
actors explicitly and issue short-lived verified contexts through
Authority::identities().verify_context with host verification on the writer.
Generation, state and expiry are checked at execution. A non-login entity may
hold roles without becoming an actor. No unchecked impersonation or delegated
acting API exists. See IDENTITY-LIFECYCLE.md.
EntityIdentity includes boundary, alias and SecurityId (bigint or UUID);
ModelId<M> brands the host model ID in Rust.

## Ownership mapping

Host schema is not prescribed. Use one of the following typed mappings:
- TypedField<R,T>::eq_principal_of::<M> for a fixed model foreign key.
- TypedMorphField<R,T>::new(type_column,id_column).eq_principal() for a
  conventional discriminator plus one native ID kind.
- TypedIdentityField<R>::new(type_column,bigint_column,uuid_column)
  for heterogeneous native IDs; one ID column must be populated.
  eq_principal and eq_identity match discriminator and native ID.
  The latter rejects a fixed identity from a different boundary.

Declare columns and correct kinds in Resource::FIELDS. Use exact binary
discriminator equality (PostgreSQL TEXT COLLATE "C"); host schema must
enforce registered model type/ID representation and domain integrity.
The compiler requires the referenced fields and valid heterogeneous ID
shape even under negation or constant folding. No arbitrary caller SQL.

ValidatedPolicy uses one immutable IR for row evaluation and native SQL.
Authority::query is a low-level static/unversioned path only.
VersionedPolicy uses the same IR with authoritative permission facts and
revision fencing. A plan or scope is not a durable mutation authorization
proof. Revalidate actual ownership and membership in the host adapter.
