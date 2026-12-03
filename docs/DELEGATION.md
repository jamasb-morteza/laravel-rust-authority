# Bounded resource grant delegation

Initial AUTH-E08 execution slice; opt-in, finite, direct Allow grants only.

## Contract

An ability enables delegation with Permission::with_delegation(), which also
enables grants. Ordinary with_grants() permits root grants only, not delegated
access. Trusted maintenance issues a delegable root via GrantStore::issue_delegable.
The root requires a finite expiry, positive DelegationDepth (1..4), direct
Allow and a registered principal eligible as actor, delegator and recipient.
No implied delegation authority follows from ordinary RBAC/ABAC/ReBAC/GBAC.

~~~rust
let root = grants.issue_delegable(
    boundary, file_id, Ability::View, issuer,
    GrantTerms { expires_at: Some(expiry), ..GrantTerms::allow() },
    DelegationDepth::new(2).unwrap(),
).await?;
let child = policy.delegate_grant(
    &context,
    DelegationRequest {
        parent: root, target: file_id, recipient,
        expires_at: child_expiry,
        remaining: DelegationDepth::new(1).unwrap(),
    },
    verify_current_actor_resource_and_recipient,
).await?;
~~~

The versioned policy must be configured for the same resource/ability and
explicitly enable delegation. The exact parent must belong to the current
actor; context must be direct and verified. Each child is a direct Allow
with a strictly smaller remaining depth, starts immediately and expires
no later than the parent. Boundary, permission and native resource ID cannot
change. The recipient must be an eligible principal; a recipient that may
further delegate also needs actor/delegator eligibility. Self and ancestor
recipients are rejected. The depth limit is four edges, not a limit on the
number of siblings. The host may impose stricter expiry/depth/fanout limits.

## Transaction and effective authority

The same named PostgreSQL writer and revision lock protect issuance and all
fact mutations. A root READ COMMITTED transaction checks the policy version,
registered types, trusted host verification, current effective resource
authorization and locks the resource. The parent and entire chain are checked
again at insertion, and the child chain and issuer access are rechecked
before commit. The callback verifies actual actor/recipient existence,
status, membership, resource mapping, contextual scope and independent
identity; no fact writes or external effects in the callback.

Each delegated read validates its ancestor chain in the same SQL statement:
parent IDs, native resource/permission/boundary, issuer identity, strict
depth attenuation, time bounds, registered eligibility, active Allow facts,
and absence of current direct permission Deny or direct/inherited userset
resource-grant Deny for every ancestor. No independent cached positive
decision is used. A denied ancestor suspends dependent access; removing
that Deny can restore it while the chain remains otherwise valid.

Static Deny and Require predicates must be principal-independent for a
delegation-enabled ability. The same row, tenant and static restrictions
then apply to every ancestor and recipient. Principal-sensitive mandatory
or deny expressions fail closed at policy construction/binding. Static
Allow expressions may depend on the principal, since the explicit parent
grant itself provides an Allow path. Host must not treat a field-filtered
or separately narrowed row scope as proof of unrestricted delegation.
All host-specific restrictions must be reflected in the configured policy
or verified and maintained through the host lifecycle/revocation contract.

## Revocation and lifecycle

Revoking a grant irreversibly marks its complete descendant subtree revoked,
in the same transaction. Removing an entity also revokes all descendants
of its affected grants. Expiry is enforced at statement time and needs no
scheduler. Policy publication revokes all delegated children in the boundary
conservatively; roots remain subject to the new policy and may issue new
children only after revalidation. Independent grants remain independent.
Old scopes fail their revision fence after committed revocation. Already
disclosed information cannot be recalled.

Initial schema stores parent_grant_id, issuer_type/key, depth and
remaining_depth, with boundary/permission-qualified parent FK, ordered IDs,
typed issuer reference and bounded depth checks. Fixed internal correlated
SQL follows at most four ancestor edges on the delegated read path; no
request SQL. The host must not modify facts directly.

## Limits

No userset delegation, Deny delegation, bearer tokens, one-time/usage-limited
grants, conditional delegation, resource-tree scope expansion, cross-boundary
delegation, represented actors or general principal-dependent mandatory
restrictions. No automatic proof of host membership or actual person
independence. Host must clean up on lifecycle/status changes. Root issue
is privileged provisioning; protected fact administration issues only
ordinary non-delegable grants. No durable audit, load benchmark or
independent security review yet.


Verified actor lifecycle is also authoritative for all ancestors: an issuer's
acting suspension disables descendant grant access, and resumption can restore
a still-valid chain. Terminal retirement revokes affected grants and descendants.
Authentication-method-sensitive Deny/Require rules are rejected on delegable
abilities. See IDENTITY-LIFECYCLE.md.
