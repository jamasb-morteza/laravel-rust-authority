//! Public facade for the experimental Authority package.
#![forbid(unsafe_code)]
pub use authority_core::*;
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    AuditChange, AuditEvent, AuditStore, Authority, AuthorityServiceProvider,
    AuthorizationRevisionChanged, AuthorizedQuery, DelegationDepth, DelegationRequest, DutyAction,
    DutyStore, DynamicPolicy, FactAdminAction, FactAdministration, FactChange, FactChangeResult,
    FieldReadPolicy, GrantId, GrantStore, GrantTerms, IdentityLifecycle, MAX_RELATIONSHIP_DEPTH,
    MAX_ROLE_HIERARCHY_DEPTH, MutationPatch, MutationPolicy, RbacStore, ReadableAttribute,
    RelationshipStore, RelationshipSubject, RevisionStore, Role, RoleAdminDecision, RoleAdminMode,
    RoleAdministration, RoleChange, RoleId, TargetAssignmentPolicy, VersionedPolicy,
};
pub use authority_relational::ReadScope;
