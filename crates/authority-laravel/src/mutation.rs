//! Restricted transactional updates. No detached authorization proof or raw
//! caller-controlled builder. Only trusted application configuration defines
//! mutation ability, writable fields and the mandatory postcondition.
use crate::{VersionedPolicy, lower, value_expr};
use authority_core::{
    Attribute, AuthorizationContext, Identifier, Kind, Resource, ResourceId, Rule, TypedExpr,
    TypedField, ValidatedPolicy, Value,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col, sqlx::AssertSqlSafe},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
};

/// Native typed patch, branded to its resource. No NULL, SQL expressions,
/// arbitrary input column names, or changes to primary/tenant identity.
///
/// ```compile_fail
/// use authority_core::*;
/// use authority_laravel::MutationPatch;
/// # fn example<R: Resource>() {
/// let locked = TypedField::<R, bool>::new("locked");
/// let _ = MutationPatch::<R>::new().set(locked, 7_i64);
/// # }
/// ```
/// ```compile_fail
/// use authority_core::*;
/// use authority_laravel::MutationPatch;
/// # fn example<A: Resource, B: Resource>() {
/// let field = TypedField::<A, i64>::new("amount");
/// let _ = MutationPatch::<B>::new().set(field, 7_i64);
/// # }
/// ```
pub struct MutationPatch<R: Resource> {
    values: BTreeMap<&'static str, db::Value<'static>>,
    marker: PhantomData<fn() -> R>,
}

fn valid_column<R: Resource>(name: &str, kind: Kind) -> bool {
    name != R::ID_FIELD
        && Some(name) != R::TENANT_FIELD
        && R::FIELDS
            .iter()
            .any(|field| field.name == name && field.kind == kind)
        && !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b == b'_' || (i > 0 && b.is_ascii_digit()))
}

impl<R: Resource> Default for MutationPatch<R> {
    fn default() -> Self {
        Self::new()
    }
}
impl<R: Resource> MutationPatch<R> {
    pub fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            marker: PhantomData,
        }
    }

    /// The field is a resource-branded declaration; schema validation also
    /// rejects invented or wrongly typed declarations.
    pub fn set<T: Attribute>(self, field: TypedField<R, T>, value: T) -> laravel::Result<Self> {
        let value = match value.to_value() {
            Value::Integer(v) => db::Value::BigInteger(Some(v)),
            Value::Boolean(v) => db::Value::Boolean(Some(v)),
            Value::Uuid(v) => db::Value::Uuid(Some(v)),
            Value::Text(v) => db::Value::Text(Some(v.into())),
        };
        self.insert(field.name(), T::KIND, value)
    }

    /// Owned runtime text is bound as a value, never interpolated into SQL.
    pub fn set_text(
        self,
        field: TypedField<R, &'static str>,
        value: impl Into<String>,
    ) -> laravel::Result<Self> {
        self.insert(
            field.name(),
            Kind::Text,
            db::Value::Text(Some(std::borrow::Cow::Owned(value.into()))),
        )
    }

    fn insert(
        mut self,
        name: &'static str,
        kind: Kind,
        value: db::Value<'static>,
    ) -> laravel::Result<Self> {
        if !valid_column::<R>(name, kind)
            || self.values.len() >= 64
            || self.values.contains_key(name)
        {
            return Err(abort_with(
                422,
                "Invalid, duplicate or immutable mutation field",
            ));
        }
        self.values.insert(name, value);
        Ok(self)
    }
}

/// A separately configured mutation ability with an immutable writable-field allowlist and
/// a mandatory post-state constraint. Pre-state permissions may include RBAC,
/// ReBAC and grants; post-state is validated using the same static policy IR.
/// All security-relevant writes must follow the same boundary lock discipline.
pub struct MutationPolicy<R: Resource> {
    before: VersionedPolicy<R>,
    after: ValidatedPolicy<R>,
    writable: BTreeSet<&'static str>,
    duty: Option<crate::DutyAction>,
}

impl<R: Resource> MutationPolicy<R> {
    pub fn new(
        before: VersionedPolicy<R>,
        writable: &[&'static str],
        after: TypedExpr<R>,
    ) -> laravel::Result<Self> {
        let fields: BTreeSet<_> = writable.iter().copied().collect();
        if fields.is_empty()
            || fields.len() != writable.len()
            || fields.len() > 64
            || !fields.iter().all(|name| {
                R::FIELDS
                    .iter()
                    .any(|field| field.name == *name && valid_column::<R>(name, field.kind))
            })
        {
            return Err(abort_with(422, "Invalid mutation field allowlist"));
        }
        let after = ValidatedPolicy::new(vec![Rule::allow(before.ability(), after)])
            .map_err(|_| abort_with(422, "Invalid mutation postcondition"))?;
        Ok(Self {
            before,
            after,
            writable: fields,
            duty: None,
        })
    }

    /// Bind an immutable host-configured workflow action. The requester
    /// cannot choose or change this label through the patch.
    pub fn with_duty(mut self, action: crate::DutyAction) -> Self {
        self.duty = Some(action);
        self
    }

    /// Verify current host actor/membership inside the same root transaction,
    /// lock the target, re-evaluate the authoritative precondition in the UPDATE
    /// statement, then check the postcondition before commit. No authorization
    /// token escapes the transaction. Missing targets and failed pre-state
    /// row authorization are both 404; invalid actor/field/post-state is 403.
    ///
    /// The verification callback is trusted host code, must be read-only and
    /// use this transaction; it must lock or otherwise serialize membership
    /// changes under the same boundary revision contract. It cannot perform
    /// external effects. Host owns unique resource IDs within each boundary,
    /// correct native schema types and trusted, security-preserving triggers.
    pub async fn update<F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        patch: MutationPatch<R>,
        verify_actor: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        if patch.values.is_empty() || !patch.values.keys().all(|name| self.writable.contains(name))
        {
            return Err(abort_with(403, "Mutation fields are not authorized"));
        }
        let authority = self.before.authority();
        let boundary = context.boundary();
        let connection = authority.connection(boundary)?;
        let before = self.before.bind(context)?;
        let after = self
            .after
            .bind_authorization(context, self.before.ability())
            .map_err(|_| abort_with(403, "Invalid mutation context"))?;
        let key = boundary.key();
        let version = self.before.version();
        authority.revisions().mutate_recorded(boundary, crate::audit::AuditMeta::guarded("resource_updated", context.actor(), Some((R::AUTHORITY_KEY,id.value().revision_key()))), async |tx| {
            // A nested/savepoint or older snapshot cannot establish this contract.
            let isolation=tx.query("SHOW transaction_isolation").scalar::<String>().await?;
            if tx.level()!=1 || isolation.as_deref()!=Some("read committed") {
                return Err(abort_with(409,"Mutation requires a root READ COMMITTED transaction"));
            }
            let revision=db::query!(tx,"SELECT revision FROM authority_boundaries WHERE boundary_key={key} AND policy_version={version}").scalar::<i64>().await?
                .ok_or_else(||abort_with(503,"Authorization state unavailable"))?;
            if !verify_actor(tx,context).await? { return Err(abort_with(403,"Actor is not currently authorized")); }
            let fence=self.before.fence(&connection,context,revision);
            let authorized=connection.table(R::TABLE)
                .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
                .filter(lower(&connection,before.predicate()) & fence.clone())
                .select([R::ID_FIELD]);
            // Builder's validated compiler produces quoted identifiers and native
            // placeholders; execute it on the transaction, not its pool.
            let lock_sql=authorized.clone().lock_for_update().to_sql()?;
            if execute_select(tx,&lock_sql).await?.len()!=1 {
                return Err(abort_with(404,"Resource not found"));
            }
            crate::duties::check(tx,boundary,context.actor(),id,self.duty.as_ref()).await?;
            // Re-evaluate every permission including grant statement-time expiry
            // after any lock wait, in the same statement that changes the row.
            // In shared-database tenancy, a domain ID need only be unique
            // inside its tenant. Match both native key columns in the UPDATE.
            let (target_key, pre_sql) = match R::TENANT_FIELD {
                Some(tenant) => (
                    format!("(\"{}\", \"{}\")", R::ID_FIELD, tenant),
                    authorized.select([R::ID_FIELD, tenant]).to_sql()?,
                ),
                None => (format!("\"{}\"", R::ID_FIELD), authorized.to_sql()?),
            };
            if execute_patch::<R>(tx, &target_key, &pre_sql, patch).await? != 1 {
                return Err(abort_with(404,"Resource not found"));
            }
            let post_sql=connection.table(R::TABLE)
                .filter(col(R::ID_FIELD).eq(value_expr(id.value().as_value())))
                .filter(lower(&connection,after.predicate()) & fence)
                .select([R::ID_FIELD]).to_sql()?;
            if execute_select(tx,&post_sql).await?.len()!=1 {
                return Err(abort_with(403,"Mutation postcondition rejected"));
            }
            if let Some(action)=&self.duty { crate::duties::record(tx,boundary,context.actor(),id,action,revision).await?; }
            Ok(())
        }).await
    }
}

pub(crate) async fn execute_select(
    tx: &mut AnyTransaction<'_>,
    sql: &db::Sql,
) -> laravel::Result<Vec<db::AnyRow>> {
    let mut query = tx.query(AssertSqlSafe(sql.text().to_owned()));
    for value in sql.bindings() {
        query = query.bind(value.clone());
    }
    query.select().await
}

// Native builder does not expose a transaction-bound UPDATE compiler in
// Laravel 0.1.5. The only interpolated fragments are trusted validated
// Resource identifiers, generated placeholders, and native compiled SQL.
// No value or externally supplied SQL fragment is interpolated.
async fn execute_patch<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    target_key: &str,
    pre_sql: &db::Sql,
    patch: MutationPatch<R>,
) -> laravel::Result<u64> {
    let assignments = patch
        .values
        .keys()
        .enumerate()
        .map(|(i, name)| format!("\"{name}\" = ${}", pre_sql.bindings().len() + i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "UPDATE \"{}\" SET {} WHERE {} IN ({})",
        R::TABLE,
        assignments,
        target_key,
        pre_sql.text()
    );
    let mut query = tx.query(AssertSqlSafe(sql));
    for value in pre_sql.bindings() {
        query = query.bind(value.clone());
    }
    for value in patch.values.into_values() {
        query = query.bind(value);
    }
    query.update().await
}
