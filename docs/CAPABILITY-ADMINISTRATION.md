# Protected administrative capability provisioning

An ordinary role assignment is not an administrative capability, and an
administrative capability is not authority to provision another one.
Use CapabilityAdministration for a request-facing exact-role
administrative mode grant/replacement or revocation.

```rust
let admin = CapabilityAdministration::new(
    provisioning_policy,
    ApprovalPolicy::new("capability_manage", independent_approval_policy)?,
    CapabilityAction::Grant(RoleAdminMode::ManageWithApproval),
)?;
let change = CapabilityChange {
    recipient, role,
    action: CapabilityAction::Grant(RoleAdminMode::ManageWithApproval),
};
let ticket = admin.approve_change(
    &requester, &approver, management_id, change, 300, verify_exact_change,
).await?;
admin.change_approved(
    &requester, management_id, change,
    ApprovalUse { ticket, approver }, verify_exact_change,
).await?;
```

A configured service accepts one fixed action (Grant with an exact
Manage, ManageWithApproval or Approve mode, or Revoke). Bind independent
row policies, the stable workflow key, management anchor, recipient
identity, exact role and mode/action to the existing single-use,
revision-bound ticket. The host chooses separate capabilities for
provisioning and approving; never choose the service from request input.

The requester, approver and recipient belong to the same complete
boundary. Requester and approver must be live, distinct and independent,
and neither may be the recipient or effectively hold the affected role.
Grant requires an enrolled active recipient already effectively holding
the exact eligible role, including inheritance, with no direct Deny
against any permission inherited by that role. The eligibility predicate
is shared with ordinary role administration. Grant replaces the one
existing mode rather than accumulating modes. Revocation does not require
the recipient to remain active or hold the role, so it works for suspended
actors and former role holders. Retired identities remain ineligible;
the existing identity retirement cleanup owns their facts.

The trusted verifier receives both participants, exact anchor and
command in the native transaction, and must independently establish
actual authentication, membership, real-person/alias independence,
contextual scope, attenuation and all indirect benefit. No fact writes
or external effects in the verifier. Issuance and execution revalidate
these guards; command consumption, target/approver attribution, capability
mutation, revision and outbox/audit commit together. Failed mutation
rolls back consumption. The existing trusted bootstrap stores reuse the
same native mutation executor and remain outside request-facing use.
No new migration/table or parallel authorization engine.

Provisioning does not itself assign a role, grant permission, mint
verification evidence, or give the recipient provisioning authority.
RoleAdministration still validates its own exact current mode, held
role and host verification; configure require_durable_approval where
all role assignments must use package-owned tickets. Raw trusted
maintenance access must never be exposed to untrusted handlers.

The PostgreSQL fixture tests non-holder/direct-Deny/held-role/self/
wrong-approver/foreign anchor rejection, altered mode/anchor,
verifier refusal, concurrent consumption, forced SQL rollback, exact
mode replacement, actual role administration after grant and denial
after revoke, suspended-recipient revocation, stale ticket and audit
attribution. No independent review is claimed.
