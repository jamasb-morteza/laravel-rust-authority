# Durable administrative approvals and protected publication

This package-owned approval lifecycle is opt-in on the existing role and
fact administration services, and mandatory on PublicationAdministration.
No alternative authorization compiler, new branch of policy semantics, or
bearer approval capability is introduced. Trusted maintenance/provisioning
APIs still exist; do not expose them as untrusted request handlers.

## Security contract

An approval ticket is a database-generated UUID, created by a currently
verified distinct approver for an exact requester and typed command.
The approver and requester must be in the same complete application/storage/
tenant boundary. Both contexts must still be verified and live at execution.
The original lifecycle generations, active policy version, reviewed
boundary revision, configured workflow key, exact native identities and
typed command SHA-256 must match. Ticket TTL is 1..900 seconds, using the
PostgreSQL clock and capped by both contexts' original validity windows.
There is no automatic impersonation, context minting, or authorization from
the UUID alone. The host must authenticate both identities and ensure they
represent different actual people, including alternate/controlled aliases.

Issuance takes the root READ COMMITTED writer transaction and locks the
boundary revision row; initiator and approver policies and the host verifier
are checked in that transaction. Administrative anchors are locked, and
guards are rechecked before issuance. It does not increment the revision
or dispatch authorization events. The approval is returned only after commit.

All intervening committed revision changes invalidate the ticket, even
unrelated changes within the same boundary. This intentionally favors
security over approval availability; re-review under the new revision.
On execution the existing guarded mutation advances the revision and
locks the boundary, revalidates the scope and both participants, and
atomically marks the ticket consumed at exactly reviewed_revision+1.
No consumed or cancelled ticket can be reused. A later mutation failure
rolls back the ticket consumption, authorization fact, revision and audit
together. Concurrent use can commit at most once. Expiration is checked
at the consumption statement, not a future commit-time guarantee.

Either original participant can cancel an unused ticket through
Authority::cancel_approval with a live context. Terminal records are
immutable through normal UPDATE/DELETE/TRUNCATE SQL. The trusted database
owner and raw privileged INSERT/DDL remain outside the protection boundary.
ApprovalRecord is a trusted exact-boundary reader; do not expose it directly.
The separate approval history stores only a length-framed command digest,
not candidate source, grant payload, credentials, or domain values. It
contains sensitive pseudonymous identities. The consumed revision links
to the existing authorization audit event (including the verified approver).
Cancellation and issuance do not alter the revision or outbox.
Historical retention/export and complete denied-request audit remain
operational concerns.

## Role administration

```rust
let admin = authority.role_administration(version)?.require_durable_approval();
let ticket = admin.approve_change(
    &requester, &approver, change, 300, verify_exact_role_review,
).await?;
let use_ticket = ApprovalUse { ticket, approver };
admin.change(&requester, change, async |tx, requester, change| {
    // Trusted application revalidates current identity, actual independent
    // person and target scope using this transaction.
    if !verify_current_role_change(tx, requester, &approver, change).await? {
        return Ok(RoleAdminDecision::Denied);
    }
    Ok(RoleAdminDecision::ApprovedWithTicket(use_ticket))
}).await?;
```

The existing exact-role Manage/ManageWithApproval and Approve capabilities,
effective held role, direct Deny restrictions and self/target approval
checks remain authoritative. The require_durable_approval configuration
rejects Verified and host-only ApprovedBy outcomes, including Manage.
Without that explicit configuration the existing host-owned approval
contract is retained. Configure once in a trusted service, never select
a bypassing configuration from request data.

## Static and dynamic fact administration

```rust
let approval = ApprovalPolicy::new("file_grant_approve", approval_row_policy)?;
let admin = FactAdministration::new(
    initiator_row_policy, catalog, FactAdminAction::GrantAllow,
)?.require_approval(approval)?;

let ticket = admin.approve_change(
    &requester, &approver, management_id, change, 300, verify_exact_fact,
).await?;
admin.change_approved(
    &requester, management_id, change,
    ApprovalUse { ticket, approver },
    verify_exact_fact,
).await?;
```

DynamicFactAdministration has the same require_approval, approve_change
and change_approved contract, tied to its fixed loaded object/ability.
The existing change method denies without a ticket when configured.
Separate initiator and approver row policies must use the same Authority
configuration and version; the host chooses distinct capabilities and
a stable unique workflow key. Both callbacks receive the native transaction,
requester, approver, exact management ID and typed command. Host must
verify real authentication/membership, actual target scope, operation
review/intent, contextual attenuation, and all indirect self-benefit
paths (including usersets and controlled identities). Do not use
unconditional true callbacks in production. No fact writes, external
effects or separate transactions in verification callbacks.

The exact command binds administrative anchor, resource namespace, action,
permission key (or dynamic object/ability), role or subject/relationship/
object identifiers, grant ID, and grant effect and validity windows.
Both actors are forbidden from direct self-benefiting identity changes,
edits to roles they hold (including inherited roles) or revoking their
own direct grant. Existing typed executor checks and dynamic target locks
remain in force. Independent approval is not an implicit Allow to issue
broader rights; contextual authority comparison remains host-owned.

## Protected policy publication

```rust
let admin = PublicationAdministration::new(
    initiator_row_policy, ApprovalPolicy::new("policy_publish", approval_row_policy)?,
)?;
let release = StaticRelease { version: next_version, artifact_sha256 };
let ticket = admin.approve_static(
    &requester, &approver, management_id, release, 300, verify_exact_artifact,
).await?;
admin.publish_static(
    &requester, management_id, release,
    ApprovalUse { ticket, approver }, verify_exact_artifact,
).await?;
```

Static rules are application code, not stored by this package. The SHA-256
is the host's immutable deployment artifact identity. The host must
independently verify the exact artifact and deployed code/version mapping.
A caller-supplied digest alone is not code attestation. Static publication
refuses an active dynamic snapshot, avoiding accidental removal.

DynamicSchemaRegistry::approve_release and publish_approved use the same
PublicationAdministration and ticket, with DynamicRelease containing
artifact_sha256 and DynamicSnapshot::Replace (explicit version, complete
prepared manifests, explicit reset_permissions) or DynamicSnapshot::Retain
(exact revision-fenced RetentionPreview). Digest covers byte-identical
manifest sources, resource/object/ID kind, backing storage contracts,
ordered snapshot, versions, reset/retain choice and retained revision.
The original shared native publication transaction validates the release,
retains or resets permissions as configured, advances version and revokes
delegated chains. No automatic fallback from retention to reset. All
publication and consumption roll back on failure. Old scopes are fenced.

Guarded role-definition operations and durable diagnostic read tickets
are now supported; see FINAL-WORKFLOWS.md. Diagnostic consumption links
an operator audit row without advancing revision. Protected capability provisioning is available (CAPABILITY-ADMINISTRATION.md).
Remaining: independent external security review, production host adapters, approval notifications/UI, retention
and distributed failover/restore fencing. There is no package-owned approval
request/assignment queue; a distinct authorized approver creates the
final reviewed ticket directly.
