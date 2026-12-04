//! Transaction-branded, ability-specific authorization for trusted services.
//! Not a detached credential, unrestricted domain model or mutation permit.
use crate::{
    FieldRule, ReadableAttribute, VersionedPolicy, lower, mutation::execute_select,
    revision::current_revision, value_expr,
};
use authority_core::{AuthorizationContext, Identifier, Resource, ResourceId, TypedField};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, Builder, col},
};
use std::{collections::BTreeMap, marker::PhantomData};

/// Application-owned compile-time ability marker. Configuration checks
/// its value against the actual validated policy, not the marker's name.
pub trait AbilityMarker<R: Resource>: 'static {
    const ABILITY: R::Ability;
}

/// Opaque authorization scoped to one writer transaction and locked resource.
/// The proof is invariant in its borrow lifetime, non-cloneable and cannot
/// be serialized. Read operations revalidate policy, revision and expiry.
///
/// Wrong ability markers cannot satisfy a protected service:
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker, Authorized};
/// fn wrong<R:Resource, A:AbilityMarker<R>, B:AbilityMarker<R>>(
///     access:Authorized<'_, '_, R, A>,
/// ) {
///     fn sensitive<R:Resource, B:AbilityMarker<R>>(_:Authorized<'_, '_,R,B>) {}
///     sensitive::<R,B>(access);
/// }
/// ```
///
/// Wrong resources cannot satisfy the same service contract:
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker, Authorized};
/// fn wrong<R:Resource,S:Resource,M:AbilityMarker<R>+AbilityMarker<S>>(
///     access:Authorized<'_, '_,R,M>,
/// ) {
///     fn sensitive<S:Resource,M:AbilityMarker<S>>(_:Authorized<'_, '_,S,M>) {}
///     sensitive::<S,M>(access);
/// }
/// ```
///
/// There is no public constructor:
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker, Authorized};
/// fn forge<R:Resource,M:AbilityMarker<R>>() {
///     let _ = Authorized::<R,M>::new();
/// }
/// ```
///
/// No proof cloning:
///
/// ```compile_fail
/// use authority_core::Resource;
/// use authority_laravel::{AbilityMarker, Authorized};
/// fn copy<R:Resource,M:AbilityMarker<R>>(access:Authorized<'_, '_,R,M>) {
///     let _ = access.clone();
/// }
/// ```
pub struct Authorized<'scope, 'conn, R: Resource, M: AbilityMarker<R>> {
    tx: &'scope mut AnyTransaction<'conn>,
    config: &'scope AuthorizedPolicy<R, M>,
    connection: &'scope db::AnyConnection,
    context: &'scope AuthorizationContext,
    id: ResourceId<R>,
    revision: i64,
    query: Builder,
    invariant: PhantomData<fn(&'scope mut ()) -> &'scope mut ()>,
}

impl<R: Resource, M: AbilityMarker<R>> Authorized<'_, '_, R, M> {
    pub fn id(&self) -> ResourceId<R> {
        self.id
    }
    pub fn context(&self) -> &AuthorizationContext {
        self.context
    }
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn policy_version(&self) -> i64 {
        self.config.row.version()
    }

    /// Check the exact same row with the current statement timestamp. The
    /// identity and version metadata alone are never evidence of live access.
    pub async fn revalidate(&mut self) -> laravel::Result<()> {
        check_row::<R>(self.tx, &self.query).await
    }

    /// Only a separately configured field policy can disclose the column.
    /// SQL NULL is returned as None; missing/denied field or row is an error.
    pub async fn read<T: ReadableAttribute>(
        &mut self,
        field: TypedField<R, T>,
    ) -> laravel::Result<Option<T::Output>> {
        let rule = self
            .config
            .fields
            .get(field.name())
            .filter(|rule| rule.kind == T::KIND)
            .ok_or_else(|| abort_with(403, "Field not authorized"))?;
        let condition = rule.condition(&self.config.row, self.context, self.connection)?;
        let sql = self
            .query
            .clone()
            .filter(condition)
            .select([field.name()])
            .to_sql()?;
        let rows = execute_select(self.tx, &sql).await?;
        if rows.len() != 1 {
            return Err(abort_with(404, "Resource or field not found"));
        }
        rows[0]
            .try_get::<Option<T::Output>>(field.name())
            .map_err(|_| abort_with(403, "Invalid authorized field value"))
    }
}

/// Trusted service configuration: one exact ability and versioned row
/// policy, plus zero or more independent field rules. Not request input.
///
/// A proof cannot escape its transaction through the generic return value:
///
/// ```compile_fail
/// use authority_core::{AuthorizationContext, Resource, ResourceId};
/// use authority_laravel::{AbilityMarker, AuthorizedPolicy};
/// async fn escape<R:Resource,M:AbilityMarker<R>>(
///     policy:&AuthorizedPolicy<R,M>, ctx:&AuthorizationContext, id:ResourceId<R>
/// ) {
///     let proof=policy.run(ctx,id,async |_,_|Ok(true),async |access|Ok(access)).await;
/// }
/// ```
pub struct AuthorizedPolicy<R: Resource, M: AbilityMarker<R>> {
    row: VersionedPolicy<R>,
    fields: BTreeMap<&'static str, FieldRule<R>>,
    marker: PhantomData<fn() -> M>,
}

impl<R: Resource, M: AbilityMarker<R>> AuthorizedPolicy<R, M> {
    pub fn new(row: VersionedPolicy<R>, fields: Vec<FieldRule<R>>) -> laravel::Result<Self> {
        if row.ability() != M::ABILITY || fields.len() > 64 {
            return Err(abort_with(422, "Invalid authorized ability or fields"));
        }
        let mut mapped = BTreeMap::new();
        for field in fields {
            field.validate(&row)?;
            if mapped.insert(field.column, field).is_some() {
                return Err(abort_with(422, "Duplicate authorized field"));
            }
        }
        Ok(Self {
            row,
            fields: mapped,
            marker: PhantomData,
        })
    }

    /// Execute a trusted, read-only service under the exact row/ability.
    /// Locks boundary revision (shared) then row; rechecks after waiting
    /// and after the callback. No mutation, raw transaction, or authorization
    /// state changes are exposed through the proof. Host verifier must
    /// validate live membership and obey the same lock order. Callbacks
    /// must not write, invoke competing authorization transactions, return
    /// a detached access decision or perform irreversible side effects.
    ///
    /// The fixed result type is outside the higher-ranked callback lifetime.
    pub async fn run<T, F, V>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        verify: V,
        service: F,
    ) -> laravel::Result<T>
    where
        F: for<'scope, 'conn> AsyncFnOnce(Authorized<'scope, 'conn, R, M>) -> laravel::Result<T>,
        V: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        let authority = self.row.authority();
        let boundary = context.boundary();
        let plan = self.row.bind(context)?;
        let connection = authority.connection(boundary)?;
        let key = boundary.key();
        let version = self.row.version();
        Box::pin(connection.transaction(async |tx| {
            current_revision(tx, boundary, version).await?;
            // A shared revision row lock serializes with all supported
            // authorization writers without incrementing the revision.
            let revision = db::query!(
                tx,
                "SELECT revision FROM authority_boundaries
                WHERE boundary_key={key} AND policy_version={version} FOR SHARE"
            )
            .scalar::<i64>()
            .await?
            .ok_or_else(|| abort_with(503, "Authorization policy unavailable"))?;
            if !verify(tx, context).await? {
                return Err(abort_with(403, "Actor not currently authorized"));
            }
            let query = connection
                .table(R::TABLE)
                .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
                .filter(
                    lower(&connection, plan.predicate())
                        & self.row.fence(&connection, context, revision),
                )
                .select([R::ID_FIELD]);
            // Re-evaluate the exact native scope after any resource lock wait.
            if execute_select(tx, &query.clone().shared_lock().to_sql()?)
                .await?
                .len()
                != 1
            {
                return Err(abort_with(404, "Resource not found"));
            }
            check_row::<R>(tx, &query).await?;
            let result = Box::pin(service(Authorized {
                tx,
                config: self,
                connection: &connection,
                context,
                id,
                revision,
                query: query.clone(),
                invariant: PhantomData,
            }))
            .await?;
            check_row::<R>(tx, &query).await?;
            Ok(result)
        }))
        .await
    }
}

async fn check_row<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    query: &Builder,
) -> laravel::Result<()> {
    if execute_select(tx, &query.clone().select([R::ID_FIELD]).to_sql()?)
        .await?
        .len()
        != 1
    {
        return Err(abort_with(404, "Resource not found"));
    }
    Ok(())
}
