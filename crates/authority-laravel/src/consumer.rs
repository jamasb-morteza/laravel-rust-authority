//! Durable at-least-once delivery of committed revision envelopes.
use crate::{Authority, AuthorizationRevisionChanged};
use authority_core::{AuthorizationBoundary, Uuid};
use laravel::{abort_with, db};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Idle,
    Busy,
    Delivered(i64),
}

#[derive(db::FromRow)]
struct Claim {
    boundary_key: String,
    revision: i64,
    policy_version: i64,
    action: String,
    lease_token: Uuid,
}
#[derive(db::FromRow)]
struct Checkpoint {
    cursor_revision: i64,
    revision: i64,
    busy: bool,
}

// The pinned framework keeps its transaction context private. A harmless
// after-commit probe runs immediately only when there is no active transaction.
// A deferred probe never touches the outbox or delivers an event.
pub(crate) async fn require_transaction_free() -> laravel::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let ran = Arc::new(AtomicBool::new(false));
    let probe = ran.clone();
    db::after_commit(move || async move {
        probe.store(true, Ordering::Release);
        Ok(())
    })
    .await?;
    if !ran.load(Ordering::Acquire) {
        return Err(abort_with(
            409,
            "Revision delivery requires a transaction-free scope",
        ));
    }
    Ok(())
}

pub(crate) fn valid_consumer_key(key: &str) -> bool {
    key.len() <= 63
        && key.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && key
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Exact-boundary operational status read from the PostgreSQL writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionConsumerStatus {
    pub checkpoint: i64,
    pub pending_revisions: u64,
    pub leased: bool,
}

/// Trusted worker configuration for one boundary and one consumer group.
/// A callback runs outside the claim transaction. An expired lease may
/// result in duplicate delivery; handlers MUST be idempotent by exact
/// boundary/revision. No delivery result is an authorization decision.
pub struct RevisionConsumer {
    authority: Authority,
    boundary: AuthorizationBoundary,
    name: String,
    lease_seconds: i64,
}
impl RevisionConsumer {
    pub fn new(
        authority: Authority,
        boundary: AuthorizationBoundary,
        name: &str,
        lease_seconds: u32,
    ) -> laravel::Result<Self> {
        if !authority.registry().config().accepts(boundary)
            || !valid_consumer_key(name)
            || !(1..=300).contains(&lease_seconds)
        {
            return Err(abort_with(422, "Invalid revision consumer configuration"));
        }
        Ok(Self {
            authority,
            boundary,
            name: name.into(),
            lease_seconds: lease_seconds.into(),
        })
    }

    /// Explicit idempotent registration from revision zero. Never resets
    /// a checkpoint or rewinds a running consumer.
    pub async fn register(&self) -> laravel::Result<()> {
        let conn = self
            .authority
            .connection(self.boundary)?
            .outside_transaction();
        let key = self.boundary.key();
        let name = self.name.as_str();
        db::query!(
            conn,
            "INSERT INTO authority_revision_consumers(boundary_key,consumer_key)
            VALUES ({key},{name}) ON CONFLICT(boundary_key,consumer_key) DO NOTHING"
        )
        .statement()
        .await?;
        Ok(())
    }

    async fn state(&self) -> laravel::Result<Checkpoint> {
        let conn = self
            .authority
            .connection(self.boundary)?
            .outside_transaction();
        let key = self.boundary.key();
        let name = self.name.as_str();
        db::query!(
            conn,
            "SELECT c.cursor_revision,b.revision,
            COALESCE(c.lease_until>clock_timestamp(),false) AS busy
            FROM authority_revision_consumers c JOIN authority_boundaries b USING(boundary_key)
            WHERE c.boundary_key={key} AND c.consumer_key={name}"
        )
        .use_write_connection()
        .select_one_as::<Checkpoint>()
        .await?
        .ok_or_else(|| abort_with(404, "Revision consumer not registered"))
    }

    pub async fn checkpoint(&self) -> laravel::Result<i64> {
        Ok(self.state().await?.cursor_revision)
    }

    /// Read backlog and lease state without claiming or acknowledging a revision.
    pub async fn status(&self) -> laravel::Result<RevisionConsumerStatus> {
        let state = self.state().await?;
        if state.cursor_revision > state.revision {
            return Err(abort_with(
                503,
                "Revision consumer checkpoint ahead of writer",
            ));
        }
        Ok(RevisionConsumerStatus {
            checkpoint: state.cursor_revision,
            pending_revisions: state.revision.abs_diff(state.cursor_revision),
            leased: state.busy,
        })
    }

    /// Claim one exact next committed revision, invoke the trusted handler,
    /// then acknowledge using the same unexpired owner token and cursor.
    /// No transaction is held across external work. Call outside ALL host
    /// database transactions; no detached authorization or exactly-once
    /// side-effect guarantee. Lost acknowledgements may cause retries.
    pub async fn deliver_next<F>(&self, handle: F) -> laravel::Result<Delivery>
    where
        F: AsyncFnOnce(AuthorizationRevisionChanged) -> laravel::Result<()>,
    {
        let conn = self
            .authority
            .connection(self.boundary)?
            .outside_transaction();
        let key = self.boundary.key();
        let name = self.name.as_str();
        let ttl = self.lease_seconds;
        // Atomic compare-and-set: concurrent workers cannot claim a live
        // lease. The event joins only the immediately following revision.
        let claim = db::query!(
            conn,
            "UPDATE authority_revision_consumers c SET
            lease_token=gen_random_uuid(),lease_until=clock_timestamp()+{ttl}*interval '1 second'
            FROM authority_audit_events e
            WHERE c.boundary_key={key} AND c.consumer_key={name}
              AND (c.lease_until IS NULL OR c.lease_until<=clock_timestamp())
              AND e.boundary_key=c.boundary_key AND e.revision=c.cursor_revision+1
            RETURNING e.boundary_key,e.revision,e.policy_version,e.action,c.lease_token"
        )
        .update_returning_as::<Claim>()
        .await?;
        let Some(claim) = claim else {
            let state = self.state().await?;
            if state.busy {
                return Ok(Delivery::Busy);
            }
            if state.cursor_revision == state.revision {
                return Ok(Delivery::Idle);
            }
            // A concurrent claim/release/commit may have raced this check.
            // Never skip a gap; if the next event is present, retry later.
            let after = state.cursor_revision;
            let next = db::query!(
                conn,
                "SELECT EXISTS(SELECT 1 FROM authority_audit_events
                WHERE boundary_key={key} AND revision={after}+1)"
            )
            .use_write_connection()
            .scalar::<bool>()
            .await?;
            if next == Some(true) {
                return Ok(Delivery::Busy);
            }
            return Err(abort_with(503, "Revision outbox gap"));
        };
        let revision = claim.revision;
        let token = claim.lease_token;
        let result = handle(AuthorizationRevisionChanged {
            boundary_key: claim.boundary_key,
            revision,
            policy_version: claim.policy_version,
            action: claim.action,
        })
        .await;
        if let Err(error) = result {
            // Release only our token. If release fails, expiry recovers it.
            let _ = db::query!(
                conn,
                "UPDATE authority_revision_consumers SET lease_token=NULL,lease_until=NULL
                WHERE boundary_key={key} AND consumer_key={name} AND lease_token={token}
                  AND cursor_revision={revision}-1"
            )
            .update()
            .await;
            return Err(error);
        }
        let ack = db::query!(
            conn,
            "UPDATE authority_revision_consumers
            SET cursor_revision={revision},lease_token=NULL,lease_until=NULL
            WHERE boundary_key={key} AND consumer_key={name} AND lease_token={token}
              AND cursor_revision={revision}-1 AND lease_until>clock_timestamp()"
        )
        .update()
        .await?;
        if ack != 1 {
            return Err(abort_with(409, "Revision consumer lease lost"));
        }
        Ok(Delivery::Delivered(revision))
    }

    /// Native Laravel event dispatch. Caller must be in the application
    /// scope and outside all database transactions to avoid deferred events.
    pub async fn dispatch_next(&self) -> laravel::Result<Delivery> {
        require_transaction_free().await?;
        self.deliver_next(async |event| laravel::event::dispatch(event).await)
            .await
    }
}
