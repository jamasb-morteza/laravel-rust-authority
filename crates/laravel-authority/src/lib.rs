//! Public facade for the experimental Authority package.
#![forbid(unsafe_code)]
pub use authority_core::*;
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    Authority, AuthorityServiceProvider, AuthorizedQuery, GrantId, GrantStore, GrantTerms,
    MAX_RELATIONSHIP_DEPTH, MAX_ROLE_HIERARCHY_DEPTH, ObjectRef, RbacStore, RelationshipStore,
    RelationshipSubject, RevisionStore, Role, RoleId, VersionedPolicy, query,
};
pub use authority_relational::ReadScope;
