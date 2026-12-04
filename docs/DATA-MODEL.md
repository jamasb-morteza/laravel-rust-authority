# Data model

Six initial native Laravel migrations, PostgreSQL 15+ syntax (tested on
18.7). One schema, unversioned table names. No package-owned user/tenant
tables, duplicated domain entity records, backfill or legacy path.

| Table | Contract |
|---|---|
| authority_boundaries | Canonical application/storage/standalone-or-tenant key; policy_version, revision |
| authority_entity_types | Boundary + registered alias, native ID kind and eligibility flags |
| authority_roles | Boundary-qualified role key, immutable unrestricted/restricted eligibility mode |
| authority_role_entity_types | Allowed registered principal types for restricted roles |
| authority_permissions | Boundary/resource alias/permission key, registered resource ID kind FK |
| authority_role_permissions | Composite boundary-qualified role/permission references |
| authority_principal_roles | Boundary + principal type + typed canonical scalar key + role |
| authority_principal_permissions | Same complete identity + permission, one Allow or Deny |
| authority_role_inheritance | Direct DAG edges |
| authority_role_closure | Transitive closure, min/max depth 0..16 |
| authority_role_conflicts | Boundary + sorted mutually exclusive role pair |
| authority_role_administrators | Boundary + complete actor identity + exact role; mutually exclusive Manage/ManageWithApproval/Approve mode |
| authority_relationship_tuples | Typed direct subject (relation NULL) or userset (relation non-NULL), registered typed object |
| authority_relationship_closure | Bounded typed userset implication closure |
| authority_resource_grants | Independent grant ID, boundary, permission, native resource ID, typed subject/userset, effect, validity, revocation, optional parent/issuer and bounded delegation depth |

Canonical IDs retain i64/uuid prefixes. Relationships store native bigint/UUID
columns with generated canonical keys. Resource grants' native target kind
must match the permission's registered resource kind. Composite FKs prevent
cross-boundary references and unknown type/kind combinations. Entity types
are provisioned together with the boundary; no registry mutation API yet.
The host verifies actual model existence, ownership and membership. Type
registry does not copy business records or prove instance existence.

All package mutations serialize on the boundary revision row and commit
facts and revision together. Deletion of a domain entity uses
RevisionStore::remove_entity(identity, callback), which removes direct
assignments/permissions, tuples, rebuilds closure, revokes grants targeting
or held by that identity, then invokes the trusted domain deletion in the
same transaction. The host must prevent concurrent invalid issuance/reuse.
Revoked grants remain inert historical records, not an audit subsystem.

Roles use eligibility-set inclusion on inheritance: the inheriting role's
eligible type set must be a subset of the inherited role's. Unrestricted
roles cannot inherit a restricted role. No implicit team-member role rights.
Type restrictions are immutable; updates need a future explicit contract.
Graph integrity is maintained by stores; direct SQL writes are unsupported.


Role conflicts and administrator capabilities use composite boundary-qualified
FKs; role deletion cascades them. Entity removal deletes that exact actor's
capabilities along with assignments and other authorization facts. Assignment,
hierarchy and conflict mutations use the same serialized revision contract.
No package-owned approval workflow is introduced.


Delegation parent references are boundary/permission-qualified, with immutable
parent ID ordering and depth constraints (maximum four edges). Issuer uses
registered alias and canonical typed key. The same native resource scope,
expiry attenuation and full active chain are verified by the store and
read predicate. Revocation and entity cleanup cascade to descendants.
Policy publication revokes delegated children; root grants remain.


## Audit

authority_audit_events: primary key (boundary_key,revision), operation,
policy version, database timestamp, optional typed actor/approver/resource,
correlation UUID and internal transaction identity. Bounded affected_resources
JSONB array (up to 64 typed resource IDs) for bulk update/delete.
No FK to live facts.
authority_revision_consumers: primary key (boundary_key,consumer_key),
FK to boundary, cursor_revision >= -1, paired nullable lease UUID and
lease_until. Durable delivery metadata, not authorization facts; never
captured as a fact change or increments the security revision. Included
in the canonical audit migration, no parallel outbox copy.
authority_audit_changes: identity ID, composite event FK, fact table,
operation and allowlisted before/after JSONB. Trigger capture is restricted
to authoritative security facts and requires the current transaction's
envelope. No host model data or closure snapshots. See AUDIT-AND-EVENTS.md.


## Dynamic duties and logical schemas

authority_duty_conflicts: boundary/resource alias and sorted action pair.
authority_duty_history: full boundary/resource/actor identity and action
key, first and last successful revisions referencing audit envelopes.
Both are audited authoritative facts. History survives domain deletion;
no automatic reset. Runtime logical schema definitions currently reside
in the trusted host, mapped to declared native columns; no schema registry
or dynamic storage migration introduced.


Organizational scopes reuse existing relationship tuples/closure; no
organizational schema or tenant model imposed. Protected target assignment
uses host-defined type/native ID slots. Audit envelopes may include the
typed destination identity (target_type, target_key), independent of live
domain rows.


authority_identity_lifecycle stores native bigint/UUID instance ID, generated
canonical key, state and generation, qualified by registered entity type and
boundary. Actor enrollment is explicit; retirement is a permanent tombstone
for any registered identity. Actor state changes and terminal retirement are
audited with the same revision transaction. No credential or session secret
is persisted. Non-login facts do not require actor enrollment.


authority_dynamic_schemas stores exact boundary/resource/object/policy
version, publication revision, bounded source and deterministic backing
storage contract. Primary key includes release; foreign keys bind the
resource type and historical audit event. Insert-only publication trigger
requires the active audited transaction and version. Historical source is
not copied into audit changes. The active release is authority_boundaries'
policy_version; no second mutable active pointer.


Published logical permission entries reuse authority_permissions and
the existing role/direct permission facts, relationship tuples/closure
and resource grant tables. Keys include dynamic.v<release>.<object>.<ability>
within the existing boundary/backing resource namespace. Generated
terminal relation names use dynamic-<permission_id>. Historical facts
remain inert outside their release. Explicit unchanged-manifest retention
re-keys the existing permission row in place; ID and dependent facts
are unchanged, including terminal relation names and original grant
validity/revocation. Immutable old manifest source and audit before/after
keys preserve lineage. Reset keeps historical keys inert; compaction and
changed-manifest remapping remain pending. No new table.


Protected CRUD reuses the same fact cleanup, lifecycle tombstones and
audit envelope. Anchored creation records its exact target; batch
update/delete records typed affected IDs only. The six initial migration
files remain canonical; no legacy migration or parallel schema.
