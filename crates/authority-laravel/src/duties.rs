//! Record-level dynamic separation of duties for protected mutations.
use crate::{Authority, audit::AuditMeta};
use authority_core::{AuthorizationBoundary, EntityIdentity, Identifier, Resource, ResourceId};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};
use std::marker::PhantomData;

/// Stable host-owned action label. Never derive from an untrusted request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DutyAction(String);
impl DutyAction {
    pub fn new(name: &str) -> laravel::Result<Self> {
        if name.is_empty()
            || name.len() > 63
            || !name.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_lowercase() || (i > 0 && (b.is_ascii_digit() || b == b'_'))
            })
        {
            return Err(abort_with(422, "Invalid duty action"));
        }
        Ok(Self(name.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Trusted configuration and inspection interface. All changes share the
/// same revision lock as protected resource mutations.
pub struct DutyStore<R: Resource> {
    authority: Authority,
    marker: PhantomData<fn() -> R>,
}
impl<R: Resource> DutyStore<R> {
    pub(crate) fn new(authority: Authority) -> Self {
        Self {
            authority,
            marker: PhantomData,
        }
    }

    /// Exclude two actions by the same actor on the same record, in either
    /// order. Reject a rule inconsistent with already tracked history.
    pub async fn exclude(
        &self,
        boundary: AuthorizationBoundary,
        first: &DutyAction,
        second: &DutyAction,
    ) -> laravel::Result<()> {
        if first == second {
            return Err(abort_with(422, "Duty actions must differ"));
        }
        let (first, second) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        let first = first.as_str();
        let second = second.as_str();
        let key = boundary.key();
        let resource = R::AUTHORITY_KEY;
        self.authority.revisions().mutate_recorded(boundary,AuditMeta::maintenance("duty_excluded"),async |tx| {
            let conflict=db::query!(tx,"SELECT EXISTS (
                SELECT 1 FROM authority_duty_history a
                JOIN authority_duty_history b ON a.boundary_key=b.boundary_key AND a.resource_type=b.resource_type
                    AND a.resource_key=b.resource_key AND a.actor_type=b.actor_type AND a.actor_key=b.actor_key
                WHERE a.boundary_key={key} AND a.resource_type={resource}
                    AND a.action={first} AND b.action={second})").scalar::<bool>().await?;
            if conflict!=Some(false) {return Err(abort_with(409,"Existing duty history conflicts"));}
            db::query!(tx,"INSERT INTO authority_duty_conflicts(boundary_key,resource_type,first_action,second_action)
                VALUES ({key},{resource},{first},{second}) ON CONFLICT DO NOTHING").insert().await?;
            Ok(())
        }).await
    }

    /// Remove an exclusion through trusted maintenance. Historical facts
    /// are retained; re-adding a conflicting pair still checks that history.
    pub async fn remove_exclusion(
        &self,
        boundary: AuthorizationBoundary,
        first: &DutyAction,
        second: &DutyAction,
    ) -> laravel::Result<()> {
        if first == second {
            return Err(abort_with(422, "Duty actions must differ"));
        }
        let (first, second) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        let first = first.as_str();
        let second = second.as_str();
        let key = boundary.key();
        let resource = R::AUTHORITY_KEY;
        self.authority.revisions().mutate_recorded(boundary,AuditMeta::maintenance("duty_exclusion_removed"),async |tx| {
            db::query!(tx,"DELETE FROM authority_duty_conflicts WHERE boundary_key={key} AND resource_type={resource}
                AND first_action={first} AND second_action={second}").statement().await?;
            Ok(())
        }).await
    }

    /// Inspect historical execution; not a current authorization decision.
    pub async fn performed(
        &self,
        boundary: AuthorizationBoundary,
        id: ResourceId<R>,
        actor: EntityIdentity,
        action: &DutyAction,
    ) -> laravel::Result<bool> {
        if actor.boundary() != boundary {
            return Err(abort_with(403, "Invalid duty actor boundary"));
        }
        let conn = self.authority.connection(boundary)?.outside_transaction();
        let key = boundary.key();
        let resource = R::AUTHORITY_KEY;
        let resource_key = id.value().revision_key();
        let actor_type = actor.entity_type();
        let actor_key = actor.id().key();
        let action = action.as_str();
        db::query!(
            conn,
            "SELECT EXISTS (SELECT 1 FROM authority_duty_history
            WHERE boundary_key={key} AND resource_type={resource} AND resource_key={resource_key}
            AND actor_type={actor_type} AND actor_key={actor_key} AND action={action})"
        )
        .use_write_connection()
        .scalar::<bool>()
        .await?
        .ok_or_else(|| abort_with(503, "Duty history unavailable"))
    }
}

pub(crate) async fn check<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    actor: EntityIdentity,
    id: ResourceId<R>,
    action: Option<&DutyAction>,
) -> laravel::Result<()> {
    let key = boundary.key();
    let resource = R::AUTHORITY_KEY;
    let Some(action) = action else {
        let governed = db::query!(
            tx,
            "SELECT EXISTS (SELECT 1 FROM authority_duty_conflicts
            WHERE boundary_key={key} AND resource_type={resource})"
        )
        .scalar::<bool>()
        .await?;
        if governed != Some(false) {
            return Err(abort_with(403, "Protected duty action required"));
        }
        return Ok(());
    };
    let action = action.as_str();
    let resource_key = id.value().revision_key();
    let actor_type = actor.entity_type();
    let actor_key = actor.id().key();
    let conflict = db::query!(
        tx,
        "SELECT EXISTS (
        SELECT 1 FROM authority_duty_conflicts c JOIN authority_duty_history h
          ON c.boundary_key=h.boundary_key AND c.resource_type=h.resource_type
        WHERE c.boundary_key={key} AND c.resource_type={resource} AND h.resource_key={resource_key}
          AND h.actor_type={actor_type} AND h.actor_key={actor_key}
          AND ((c.first_action={action} AND h.action=c.second_action)
            OR (c.second_action={action} AND h.action=c.first_action)))"
    )
    .scalar::<bool>()
    .await?;
    if conflict != Some(false) {
        return Err(abort_with(403, "Separation of duties denied"));
    }
    Ok(())
}

pub(crate) async fn record<R: Resource>(
    tx: &mut AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    actor: EntityIdentity,
    id: ResourceId<R>,
    action: &DutyAction,
    revision: i64,
) -> laravel::Result<()> {
    let key = boundary.key();
    let resource = R::AUTHORITY_KEY;
    let resource_key = id.value().revision_key();
    let actor_type = actor.entity_type();
    let actor_key = actor.id().key();
    let action = action.as_str();
    db::query!(tx,"INSERT INTO authority_duty_history(boundary_key,resource_type,resource_key,actor_type,actor_key,action,first_revision,last_revision)
        VALUES ({key},{resource},{resource_key},{actor_type},{actor_key},{action},{revision},{revision})
        ON CONFLICT (boundary_key,resource_type,resource_key,actor_type,actor_key,action)
        DO UPDATE SET last_revision=EXCLUDED.last_revision").insert().await?;
    Ok(())
}
