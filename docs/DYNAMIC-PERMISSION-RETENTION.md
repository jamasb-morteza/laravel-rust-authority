# Dynamic permission retention and guarded administration (AUTH-F04/F10)

The optional dynamic-policy feature reuses the same PostgreSQL writer,
revision, permission facts, relationship graph, grant identity and audit
mechanism as static authorization. No additional table, dependency or
compatibility schema is required.

## Explicit retention

An ordinary publish cannot replace a permission-enabled dynamic release.
A trusted administrator may intentionally reset the complete snapshot
(publish_reset_permissions, deactivating both Allows and Denies) or retain
all current permission definitions with the new complete snapshot.

```rust
let registry = authority.dynamic_schemas();
let preview = registry.preview_retention(
    boundary,
    current_version,
    next_version,
    vec![invoices, tickets, new_object],
).await?;

// Trusted administrative UI/service: review counts and scope.
for permission in preview.permissions() {
    // Exact permission identity and total related fact counts.
    inspect(permission);
}
registry.publish_retained(preview).await?;
```

The preview owns the exact prepared manifest snapshot. It is not a
serializable approval or public credential and has no mutable mapping.
Preview uses a root READ COMMITTED transaction on the named writer,
takes a shared revision lock and validates the expected version,
resource/object definitions, matching catalog entries and configuration.
Each current permission-bearing object's source and backing contract
must match byte-for-byte, including whitespace. New logical objects
and objects without current permissions can be published; all current
permission definitions must be included. Changed/renamed/omitted
permission-bearing manifests are rejected rather than silently
dropping Denies or carrying facts into altered semantics. Host chooses
explicit reset if that is the intended operation. There is no
cross-object or cross-ability mapping, partial retain/reset, or
semantic equivalence inference yet.

Preview returns the exact boundary, current/next version, revision,
and read-only permission entries with counts of direct permission,
role permission, terminal relationship and grant rows. Grant totals
include revoked, expired and scheduled rows; this is a fact inventory,
not an effective access simulation or time-invariant decision. Time
passing does not increment a revision. The application must separately
authorize preview and publication, protect the report, and review
changes in the complete static and dynamic release. Do not treat
possessing the preview as sufficient administrative authority.

Publish consumes that exact preview and requires the same Authority
registry instance, named connection, active release and reviewed
revision. All supported writers serialize on the same boundary row.
The publication transaction checks the original revision (before its
single increment), revalidates the mapping, advances the version,
inserts the immutable new manifests and new permission entries, and
re-keys each retained permission to the new release namespace.
Everything commits or rolls back together. A concurrent fact mutation,
schema publication, identity change or other revision mutation requires
a new preview; stale previews must not be automatically accepted.

### Why re-key instead of copying

A retained permission keeps its numeric ID and backing resource.
Existing role links, direct Allows and Denies, terminal relation
dynamic-<permission_id>, graph closure, and object/recipient grants
remain exactly the same rows. No grant is reissued. Original ID,
effect, creation timestamp, starts_at, expires_at and revoked_at
remain unchanged, including scheduled or inactive grants. Live
authorization still checks half-open time validity and the actual
context/lifecycle/relationship state. Revocation of the retained grant
uses its original ID on the newly loaded policy. Role membership is
not copied or altered. Unchanged permission-bearing objects only;
a previously omitted or reset object never recovers its old namespace
even if the source is later identical.

The old manifest source remains in the immutable release history.
Retained permission definitions move their key in place rather than
retaining duplicate catalog rows; the transactional audit records the
exact old/new permission keys and stable ID. A reset instead leaves
old fact rows inert under their historical key. The current-version
fence rejects all previously loaded dynamic policies and query scopes
after publication. Native static APIs still reject reserved dynamic
catalogs and relation prefixes. Static delegated children are still
revoked by the existing publication helper; dynamic delegation is
not supported.

Historical manifest inspection and actual audit facts remain available
to trusted administrators. This does not reconstruct historical effective
access for arbitrary timestamps. Compaction/retention scheduling and
full policy impact simulation remain separate future work.
RevisionStore::publish without manifests is a trusted static-only release
and disables dynamic execution; use the dynamic registry to preserve it.

## Guarded dynamic fact administration

A loaded DynamicPolicy is a trusted maintenance interface, not itself
an administrative authorization. For request-facing operations use
DynamicFactAdministration<A,R> with a separately configured versioned
administrative row policy, one loaded dynamic target object/ability and
one exact FactAdminAction.

```rust
let invoice = registry.load::<InvoiceRecord>(
    boundary, "invoices", "read", 64,
).await?;
let admin = DynamicFactAdministration::new(
    organization_admin_policy,
    invoice,
    FactAdminAction::DirectAllow,
)?;
admin.change(
    &verified_context,
    organization_id,
    DynamicFactChange::DirectPermission {
        principal: recipient,
        effect: Some(PermissionEffect::Allow),
    },
    verify_current_admin_and_target,
).await?;
```

Commands support direct Allow/Deny/revoke, role permission grant/revoke,
terminal relationship grant/revoke and nondelegable object grant
Allow/Deny/revoke. The command carries no user-selected logical ability,
version, permission key or relation name. Trusted configuration fixes
these and the exact boundary. Inspect object_key(), logical_ability()
and version() on the administrative interface. Both policies must
share the same registry, named connection and release.

Inside the audited root revision transaction, check live actor evidence,
lock the exact administrative anchor under its full native policy,
lock record-specific dynamic targets with exact object discriminator,
tenant and resource lifecycle, verify the host's current administrative
scope/approval, and recheck the anchor before the shared fact executor.
The target is locked before the final authorization, avoiding stale
authorization during a target lock wait. Revoke uses the exact loaded
permission and grant ID. Fact changes cannot cross objects, abilities
or releases. Existing native role, subject, grant validity and graph
constraints apply. Direct self changes, current actor's effective
role changes, and revocation of a direct grant to the actor are
rejected. Record-specific changes record the actual resource target
as well as the administrative anchor in the audit envelope.

The verifier must check actual current identity/membership, administrative
target-to-logical-object/ability mapping, affected principals, contextual
attenuation, indirect self-escalation (aliases, role holders, usersets
and removing or replacing Denies), independent approval and domain
rules. Do not equate access to an arbitrary anchor with authority to
grant a boundary-wide permission. It is trusted host code, inside the
same transaction, with the same boundary-first locking discipline.
No fact writes or external effects in the verifier. These checks do
not prove general ABAC/ReBAC privilege subsumption or independent human
identity; host-owned workflows must enforce those restrictions.

No new policy engine or raw SQL surface is exposed. Protected and
trusted maintenance routes share the same transaction executor.
Dynamic CRUD and delegation, guarded schema publication, reviewed
permission remapping between changed manifests, richer impact
simulation, multi-process stress and independent security review
remain open.
