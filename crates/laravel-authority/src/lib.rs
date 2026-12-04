//! Public facade for the experimental Authority package.
#![forbid(unsafe_code)]
pub use authority_core::*;
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    AbilityMarker, ApprovalPolicy, ApprovalRecord, ApprovalTicket, ApprovalUse, AuditChange,
    AuditEvent, AuditStore, Authority, AuthorityServiceProvider, AuthorizationRevisionChanged,
    Authorized, AuthorizedMutationPolicy, AuthorizedPolicy, AuthorizedQuery, AuthorizedUpdate,
    BoundaryStatus, CreatePolicy, DecisionReport, DelegationDepth, DelegationRequest, DeletePolicy,
    Delivery, DutyAction, DutyStore, FactAdminAction, FactAdministration, FactChange,
    FactChangeResult, FieldProjection, FieldReadPolicy, FieldRule, FieldSearch, FieldVisibility,
    GrantId, GrantStore, GrantTerms, IdentityLifecycle, ImpactKind, ImpactRow, InspectionRow,
    IntegerSummary, MAX_RELATIONSHIP_DEPTH, MAX_ROLE_HIERARCHY_DEPTH, ModelIdExt, MutationPatch,
    MutationPolicy, PermissionPaths, PolicyImpact, ProjectedRow, RbacStore, ReadableAttribute,
    RelationshipStore, RelationshipSubject, ResourceIdExt, RevisionConsumer, RevisionStore, Role,
    RoleAdminDecision, RoleAdminMode, RoleAdministration, RoleChange, RoleId, SearchFilter,
    SearchRequest, SearchSort, SortDirection, TargetAssignmentPolicy, VersionedPolicy,
};
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    AuthorityMetrics, DispatchRevisions, MetricEvent, MetricOperation, MetricsSnapshot,
    OperationMetrics, RevisionConsumerStatus, RevisionWorkerMetrics, RevisionWorkers,
};
#[cfg(feature = "laravel")]
pub use authority_laravel::{CapabilityAction, CapabilityAdministration, CapabilityChange};
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    GuardedOperator, OperatorAction, OperatorAuditEvent, OperatorImpact, OperatorReport,
    OperatorRequest,
};
#[cfg(feature = "laravel")]
pub use authority_laravel::{PublicationAdministration, StaticRelease};
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    RoleDefinitionAction, RoleDefinitionAdministration, RoleDefinitionChange, RoleDefinitionResult,
};
pub use authority_relational::ReadScope;

#[cfg(all(feature = "laravel", feature = "dynamic-policy"))]
pub use authority_laravel::{
    DynamicFactAdministration, DynamicFactChange, DynamicFieldMutation, DynamicPolicy,
    DynamicRelease, DynamicSchemaRegistry, DynamicSnapshot, PreparedDynamicManifest,
    RetainedPermission, RetentionPreview,
};

#[cfg(feature = "distributed-cache")]
pub use authority_laravel::ManifestCacheConfig;

#[cfg(feature = "postgres-rls")]
pub use authority_laravel::{RlsStatus, RlsTenantPolicy};

#[cfg(feature = "derive")]
pub use authority_derive::{AuthorityAbility, AuthorityEntity, AuthorityResource};
#[cfg(feature = "test-helpers")]
pub use authority_laravel::testing;

#[cfg(feature = "derive")]
pub mod derive_contract;
