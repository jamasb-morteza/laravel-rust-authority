//! Assertions over the actual authoritative query interface. No fake
//! Allow, mock context, hidden database reset or error-as-denial.
use crate::{AuthorizedQuery, VersionedPolicy};
use authority_core::{AuthorizationContext, Resource, ResourceId};
use laravel::db;

/// Assert exact ordered decisions for a bounded set (1..1000).
/// A database error propagates, even when every expectation is Denied.
/// The helper uses one batch statement and does not infer a denial from
/// a failed query. Only use in tests or disposable reference programs.
#[track_caller]
pub fn assert_batch<R: Resource>(
    scope: &AuthorizedQuery<R>,
    expected: &[(ResourceId<R>, bool)],
) -> impl Future<Output = laravel::Result<()>>
where
    R::Id: db::Decode,
{
    assert!(
        !expected.is_empty() && expected.len() <= 1000,
        "expected 1..1000 authorization checks"
    );
    async move {
        let ids = expected.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        let actual = scope.check_many(&ids).await?;
        assert_eq!(
            actual.len(),
            expected.len(),
            "authorization result length mismatch"
        );
        for (index, ((actual_id, allowed), (expected_id, expected_allowed))) in
            actual.into_iter().zip(expected).enumerate()
        {
            assert!(
                actual_id == expected_id.value(),
                "authorization ID mismatch at index {index}"
            );
            assert_eq!(
                allowed, *expected_allowed,
                "authorization decision mismatch at index {index}"
            );
        }
        Ok(())
    }
}

/// Acquire a fresh authoritative scope and assert its batch decisions.
pub async fn assert_policy<R: Resource>(
    policy: &VersionedPolicy<R>,
    context: &AuthorizationContext,
    expected: &[(ResourceId<R>, bool)],
) -> laravel::Result<()>
where
    R::Id: db::Decode,
{
    let scope = policy.query(context).await?;
    assert_batch(&scope, expected).await
}

/// Assert an exact bounded keyset page (not an unbounded total population).
pub async fn assert_page<R: Resource>(
    scope: &AuthorizedQuery<R>,
    after: Option<ResourceId<R>>,
    limit: u64,
    expected: &[R::Id],
) -> laravel::Result<()>
where
    R::Id: db::Decode,
{
    assert!(
        (1..=1000).contains(&limit) && expected.len() <= limit as usize,
        "invalid expected page"
    );
    let actual = scope.ids_after(after, limit).await?;
    assert!(actual == expected, "authorization page mismatch");
    Ok(())
}
