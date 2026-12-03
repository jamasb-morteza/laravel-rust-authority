# Verified authorization context and identity lifecycle

Initial AUTH-B02/B09 execution slice. No authentication server, tenant model,
user model, external service, new dependency or parallel authorization engine.
The host owns authentication, actual domain identity, membership and session
state. Authority supplies durable actor state and a statement-time fence.

## Enrollment and verified requests

A registered entity type is a descriptor, not proof that an instance exists.
A trusted provisioning workflow explicitly enrolls an eligible actor using
IdentityLifecycle::enroll_actor. The verifier must check actual identity,
membership and actor status on the supplied writer transaction. Enrollment
is never automatic on login; duplicate enrollment and retired IDs are rejected.
Non-login entities can still hold roles and other authorization facts without
actor enrollment.

~~~rust
let identities = authority.identities();
identities.enroll_actor(actor, verify_domain_identity).await?;
let context = identities.verify_context(
    actor,
    AuthenticationMethod::Mfa,
    300,
    verify_current_authenticated_actor,
).await?;
~~~

Only trusted host code chooses the actor, authentication method and lifetime,
after authenticating the actual session. Do not copy a method claim, actor ID,
generation or expiry from request input. The supplied verifier uses the same
writer transaction to recheck current credentials/session and domain membership
as applicable; it must not write authorization facts, perform external effects
or attempt another root transaction. Authentication performed outside this
transaction must be revalidated against current host state. The host must
serialize relevant identity and membership mutations under the same boundary
revision lock. Do not hold this transaction for remote calls.

Verification requires a root READ COMMITTED transaction, locks the boundary
row FOR SHARE, validates actor type eligibility and reads its active generation.
A failed/missing verification never issues a context. A successful verification
does not increment revision or write an audit event per request. Lifetime is
1..900 seconds, measured against PostgreSQL statement time, rounded down to
whole seconds. Choose a lifetime no longer than the remaining host session
validity. The context contains no password, bearer token or private credential.

Core's from_verified_direct_actor creates only a structural context suitable
for pure rule evaluation. Core's from_verified_session and ContextVerification
are trusted adapter assertions, not a cryptographic credential or proof of
authentication. Native execution rejects contexts without verification and
checks the asserted generation, time and identity against authoritative state.
Never construct such evidence from untrusted input or serialize it to a client.
Prefer the native verify_context route. Current actor and effective principal
are equal; represented actors require a separate explicit authorization design.

## Contextual rules

~~~rust
Rule::require(
    Ability::Update,
    TypedExpr::authenticated_with(AuthenticationMethod::Mfa),
)
~~~

Password, Mfa, Federated, Service and Other are exact host-attested categories,
not an ordered assurance hierarchy. There is no implicit MFA equivalence.
The compiler rejects binding a policy containing an authentication-method
expression without verification evidence, even under negation or folding.
Mandatory and Deny rules depending on authentication method cannot be used
with delegated permissions until ancestor-specific contextual evaluation
is defined. Pure in-memory evaluation does not prove wall-clock validity.

## State transitions

| State | Meaning |
|---|---|
| Active | Actor may obtain verified contexts, subject to host verification. |
| Suspended | No acting or session issuance; existing permission facts retained. |
| Retired | Terminal tombstone for a registered entity; no re-enrollment or reuse. |

invalidate_contexts increments the active actor's generation without changing
permission facts. Use when host credentials, session state or membership
changes require all existing contexts to stop authorizing. suspend_actor
increments the generation and disables acting; resume_actor verifies host
state and increments generation again. Only new contexts can authorize after
resumption. Existing assigned roles are retained during actor suspension.
Descendant grants depending on a suspended delegator are inactive; resuming
that delegator may restore a still-valid chain. Suspension concerns acting
capability, not arbitrary business resource/user-set visibility. Use full
retirement or explicit fact removal when those permissions must be revoked.

RevisionStore::remove_entity permanently retires the identity, removes its
role/direct permission/administrative/relationship facts, rebuilds relationship
closure, revokes affected grants and descendants, and runs the supplied host
deletion callback in the same writer transaction. Failure rolls back everything.
The tombstone covers native ID and type in the exact boundary, survives domain
deletion and prevents stale identities from being re-provisioned. Retired
resource IDs are filtered on native row reads and mutation policies, including
static ownership paths. A deleted ID must never be reused for a different
domain identity. Audit and duty history remain historical.

Lifecycle states and native IDs are stored in authority_identity_lifecycle,
qualified by boundary and registered type/ID kind. Initial schema includes
native bigint/UUID slots with generated canonical key and positive generation.
All lifecycle changes share the existing revision/audit transaction; audit
captures only allowlisted identity/state/generation facts. Native read scopes,
protected mutations, role/fact administration, approval and delegation use
live generation/state and statement-time validity checks. Old scopes and
new queries using old contexts cannot recover from generation rotation.
The cache key includes full context evidence and revision; cached plans are
not cached positive decisions. Critical invalidation never depends on event
delivery.

## Remaining work

Host domain existence and status still require an adapter; there is no
universal instance registry for all non-login resources. Trusted maintenance
may provision facts for registered non-actors without actor enrollment.
Authentication method is an initial contextual attribute, not general
environment/request/organization/membership ABAC or proof of credential
assurance. No represented actor, per-device/per-session independent revocation,
automatic authentication middleware, provider-specific membership adapter,
or bounded verification-time performance benchmark yet. Host must revoke or
rotate generations on session/membership changes and prevent direct writes
outside the documented consistency discipline. Reads use the writer and the
existing READ COMMITTED/snapshot contract; previously returned data cannot be
recalled. No independent security review or production-readiness claim.
