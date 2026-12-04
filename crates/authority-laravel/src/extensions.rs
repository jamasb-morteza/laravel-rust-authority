//! Typed ergonomic adapters. No alternative policy engine, ambient actor
//! lookup, or unrestricted builder extension.
use crate::{Authority, VersionedPolicy};
use authority_core::{
    AuthenticationMethod, AuthorizationBoundary, AuthorizationContext, EntityIdentity, EntityModel,
    ModelId, Resource, ResourceId,
};
use laravel::db;

/// Check one typed resource ID using an explicit live versioned policy.
pub trait ResourceIdExt<R: Resource> {
    fn is_allowed(
        &self,
        policy: &VersionedPolicy<R>,
        context: &AuthorizationContext,
    ) -> impl Future<Output = laravel::Result<bool>>;
}
impl<R: Resource> ResourceIdExt<R> for ResourceId<R> {
    async fn is_allowed(
        &self,
        policy: &VersionedPolicy<R>,
        context: &AuthorizationContext,
    ) -> laravel::Result<bool> {
        policy.query(context).await?.contains(*self).await
    }
}

/// Adapt a host-verified typed model ID to the existing native actor
/// lifecycle verifier. This is not a login method and does not infer a tenant.
pub trait ModelIdExt<M: EntityModel> {
    fn verify_with<F>(
        self,
        authority: &Authority,
        boundary: AuthorizationBoundary,
        method: AuthenticationMethod,
        ttl_seconds: u32,
        verifier: F,
    ) -> impl Future<Output = laravel::Result<AuthorizationContext>>
    where
        F: AsyncFnOnce(&mut db::AnyTransaction<'_>, EntityIdentity) -> laravel::Result<bool>;
}
impl<M: EntityModel> ModelIdExt<M> for ModelId<M> {
    async fn verify_with<F>(
        self,
        authority: &Authority,
        boundary: AuthorizationBoundary,
        method: AuthenticationMethod,
        ttl_seconds: u32,
        verifier: F,
    ) -> laravel::Result<AuthorizationContext>
    where
        F: AsyncFnOnce(&mut db::AnyTransaction<'_>, EntityIdentity) -> laravel::Result<bool>,
    {
        authority
            .verify_model_context(boundary, self, method, ttl_seconds, verifier)
            .await
    }
}
