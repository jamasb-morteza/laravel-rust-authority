//! Public facade for the experimental Authority package.
#![forbid(unsafe_code)]
pub use authority_core::*;
#[cfg(feature = "laravel")]
pub use authority_laravel::{
    Authority, AuthorityServiceProvider, AuthorizedQuery, MAX_ROLE_HIERARCHY_DEPTH, RbacStore,
    RevisionStore, Role, RoleId, VersionedPolicy, query,
};
pub use authority_relational::ReadScope;
