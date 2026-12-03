//! Verified actor enrollment, generation invalidation and terminal retirement.
//! Authentication and actual domain membership are owned by the host.
use crate::{
    Authority,
    audit::AuditMeta,
    relationships::id_parts,
    revision::{Eligibility, require_identity},
};
use authority_core::{
    AuthenticationMethod, AuthorizationBoundary, AuthorizationContext, ContextVerification,
    EntityIdentity, Identifier, Kind, Resource,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col},
};

/// Trusted identity lifecycle administration and request verification.
/// Do not expose enrollment, suspension, resumption or epoch rotation as
/// unrestricted HTTP operations.
pub struct IdentityLifecycle {
    authority: Authority,
}
impl IdentityLifecycle {
    pub(crate) fn new(authority: Authority) -> Self {
        Self { authority }
    }

    /// Explicit first enrollment. Host verifies existence, current membership
    /// and actor eligibility; callback runs on the same writer transaction.
    /// No implicit creation during authentication; retired IDs cannot return.
    pub async fn enroll_actor<F>(&self, actor: EntityIdentity, verify: F) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, EntityIdentity) -> laravel::Result<bool>,
    {
        let boundary = actor.boundary();
        let key = boundary.key();
        let entity_type = actor.entity_type();
        let entity_key = actor.id().key();
        let (bigint, uuid) = id_parts(actor.id().as_value())?;
        self.authority
            .revisions()
            .mutate_recorded(
                boundary,
                AuditMeta {
                    action: "actor_enrolled",
                    actor: None,
                    resource: Some((entity_type, entity_key)),
                },
                async |tx| {
                    require_identity(tx, boundary, actor, Eligibility::Actor).await?;
                    if !verify(tx, actor).await? {
                        return Err(abort_with(403, "Host identity verification failed"));
                    }
                    db::query!(
                        tx,
                        "INSERT INTO authority_identity_lifecycle
                    (boundary_key,entity_type,entity_id_bigint,entity_id_uuid,generation,state)
                    VALUES ({key},{entity_type},{bigint},{uuid},1,1)"
                    )
                    .insert()
                    .await?;
                    Ok(())
                },
            )
            .await
    }

    /// Issue request-local evidence after the host verifies real credentials
    /// and current membership. A short-lived context does not replace host
    /// session revocation; rotate the generation when that is required.
    /// No bearer tokens or credentials are passed to or stored by Authority.
    pub async fn verify_context<F>(
        &self,
        actor: EntityIdentity,
        method: AuthenticationMethod,
        ttl_seconds: u32,
        verify: F,
    ) -> laravel::Result<AuthorizationContext>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, EntityIdentity) -> laravel::Result<bool>,
    {
        if !(1..=900).contains(&ttl_seconds) {
            return Err(abort_with(422, "Invalid context lifetime"));
        }
        self.authority
            .registry()
            .from_verified_direct_actor(actor)
            .map_err(|_| abort_with(403, "Invalid actor identity"))?;
        let boundary = actor.boundary();
        let key = boundary.key();
        let entity_type = actor.entity_type();
        let entity_key = actor.id().key();
        let conn = self.authority.connection(boundary)?;
        conn.transaction(async |tx| {
            let isolation=tx.query("SHOW transaction_isolation").scalar::<String>().await?;
            if tx.level()!=1 || isolation.as_deref()!=Some("read committed") {
                return Err(abort_with(409,"Verification requires root READ COMMITTED transaction"));
            }
            // Serialize against lifecycle and host membership writes, without
            // incrementing revision or creating an audit event per request.
            let boundary_lock=db::query!(tx,"SELECT revision FROM authority_boundaries
                WHERE boundary_key={key} FOR SHARE").scalar::<i64>().await?;
            if boundary_lock.is_none() {return Err(abort_with(403,"Identity boundary unavailable"));}
            require_identity(tx,boundary,actor,Eligibility::Actor).await?;
            let generation=db::query!(tx,"SELECT generation FROM authority_identity_lifecycle
                WHERE boundary_key={key} AND entity_type={entity_type} AND entity_key={entity_key} AND state=1")
                .scalar::<i64>().await?.ok_or_else(||abort_with(403,"Actor is not active"))?;
            if !verify(tx,actor).await? {return Err(abort_with(403,"Host identity verification failed"));}
            let ttl=i64::from(ttl_seconds);
            let expires=db::query!(tx,"SELECT floor(extract(epoch from statement_timestamp()))::bigint+{ttl}")
                .scalar::<i64>().await?.ok_or_else(||abort_with(503,"Context clock unavailable"))?;
            let verification=ContextVerification::new(generation,expires,method)
                .map_err(|_|abort_with(503,"Invalid context evidence"))?;
            self.authority.registry().from_verified_session(actor,verification)
                .map_err(|_|abort_with(403,"Invalid verified context"))
        }).await
    }

    /// Invalidate every existing context without changing permission facts.
    pub async fn invalidate_contexts(&self, actor: EntityIdentity) -> laravel::Result<()> {
        self.change_actor(actor, 1, 1, "actor_contexts_invalidated", async |_, _| {
            Ok(true)
        })
        .await
    }

    /// Suspend acting/login capability. Existing assignments are retained,
    /// but contexts and delegated descendants of this actor are inactive.
    pub async fn suspend_actor(&self, actor: EntityIdentity) -> laravel::Result<()> {
        self.change_actor(actor, 1, 2, "actor_suspended", async |_, _| Ok(true))
            .await
    }

    /// Resume the same domain identity after trusted host verification.
    /// Old contexts remain invalid. Not a way to reuse a retired ID.
    pub async fn resume_actor<F>(&self, actor: EntityIdentity, verify: F) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, EntityIdentity) -> laravel::Result<bool>,
    {
        self.change_actor(actor, 2, 1, "actor_resumed", verify)
            .await
    }

    async fn change_actor<F>(
        &self,
        actor: EntityIdentity,
        from: i16,
        to: i16,
        action: &'static str,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>, EntityIdentity) -> laravel::Result<bool>,
    {
        let boundary = actor.boundary();
        let key = boundary.key();
        let entity_type = actor.entity_type();
        let entity_key = actor.id().key();
        self.authority.revisions().mutate_recorded(boundary,
            AuditMeta{action,actor:None,resource:Some((entity_type,entity_key.clone()))},async |tx| {
                require_identity(tx,boundary,actor,Eligibility::Actor).await?;
                if !verify(tx,actor).await? {return Err(abort_with(403,"Host identity verification failed"));}
                let changed=db::query!(tx,"UPDATE authority_identity_lifecycle SET state={to},generation=generation+1
                    WHERE boundary_key={key} AND entity_type={entity_type} AND entity_key={entity_key} AND state={from}")
                    .update().await?;
                if changed!=1 {return Err(abort_with(409,"Invalid actor lifecycle transition"));}
                Ok(())
        }).await
    }
}

/// Permanent tombstone for any registered entity, including non-login
/// resources/usersets. Called in the same transaction as complete cleanup.
pub(crate) async fn retire(
    tx: &mut AnyTransaction<'_>,
    identity: EntityIdentity,
) -> laravel::Result<()> {
    let key = identity.boundary().key();
    let entity_type = identity.entity_type();
    let (bigint, uuid) = id_parts(identity.id().as_value())?;
    db::query!(
        tx,
        "INSERT INTO authority_identity_lifecycle
        (boundary_key,entity_type,entity_id_bigint,entity_id_uuid,generation,state)
        VALUES ({key},{entity_type},{bigint},{uuid},1,3)
        ON CONFLICT(boundary_key,entity_type,entity_key) DO UPDATE SET
          generation=authority_identity_lifecycle.generation+1,state=3"
    )
    .insert()
    .await?;
    Ok(())
}

pub(crate) fn context_fence(
    conn: &db::AnyConnection,
    context: &AuthorizationContext,
) -> db::Condition {
    let Some(verification) = context.verification() else {
        return db::expr(false).into();
    };
    let actor = context.actor();
    let expires = verification.valid_until_unix();
    let generation = verification.generation();
    let key = context.boundary().key();
    let kind = match actor.id().kind() {
        authority_core::IdKind::BigInt => 1_i16,
        authority_core::IdKind::Uuid => 2_i16,
    };
    db::exists(
        conn.table("authority_identity_lifecycle")
            .filter(col("boundary_key").eq(key.as_str()))
            .filter(col("entity_type").eq(actor.entity_type()))
            .filter(col("entity_key").eq(actor.id().key()))
            .filter(col("state").eq(1_i16))
            .filter(col("generation").eq(generation))
            .filter(db::expr(db::raw!("extract(epoch from statement_timestamp())")).lt(expires)),
    ) & db::exists(
        conn.table("authority_entity_types")
            .filter(col("boundary_key").eq(key))
            .filter(col("entity_type").eq(actor.entity_type()))
            .filter(col("id_kind").eq(kind))
            .filter(col("actor").eq(true))
            .filter(col("principal").eq(true)),
    )
}

/// Guard retired domain IDs even on ordinary static ABAC and RBAC reads.
/// Unenrolled non-login domain resources remain host-managed.
pub(crate) fn resource_fence<R: Resource>(
    conn: &db::AnyConnection,
    boundary: AuthorizationBoundary,
) -> db::Condition {
    let column = format!("{}.{}", R::TABLE, R::ID_FIELD);
    let id_match = match R::Id::KIND {
        Kind::Integer => col("authority_identity_lifecycle.entity_id_bigint").eq(col(&column)),
        Kind::Uuid => col("authority_identity_lifecycle.entity_id_uuid").eq(col(&column)),
        _ => return db::expr(false).into(),
    };
    !db::exists(
        conn.table("authority_identity_lifecycle")
            .filter(col("boundary_key").eq(boundary.key()))
            .filter(col("entity_type").eq(R::AUTHORITY_KEY))
            .filter(col("state").eq(3_i16))
            .filter(id_match),
    )
}

/// Same-statement liveness for guarded operations without a row policy.
pub(crate) async fn require_live_context(
    tx: &mut AnyTransaction<'_>,
    context: &AuthorizationContext,
) -> laravel::Result<()> {
    let Some(verification) = context.verification() else {
        return Err(abort_with(403, "Verified context required"));
    };
    let actor = context.actor();
    let key = context.boundary().key();
    let entity_type = actor.entity_type();
    let entity_key = actor.id().key();
    let generation = verification.generation();
    let expires = verification.valid_until_unix();
    require_identity(tx, context.boundary(), actor, Eligibility::Actor).await?;
    let live=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_identity_lifecycle
        WHERE boundary_key={key} AND entity_type={entity_type} AND entity_key={entity_key}
          AND state=1 AND generation={generation} AND extract(epoch from statement_timestamp())<{expires})")
        .scalar::<bool>().await?;
    if live != Some(true) {
        return Err(abort_with(403, "Actor context is no longer valid"));
    }
    Ok(())
}
