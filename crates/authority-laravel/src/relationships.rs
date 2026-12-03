//! Tenant-scoped relationship tuples and bounded userset implication closure.
use crate::RevisionStore;
use authority_core::{Identifier, PrincipalId, Resource, TenantId, Uuid, Value};
use laravel::{
    abort_with,
    db::{self, AnyTransaction},
};
use std::marker::PhantomData;

pub const MAX_RELATIONSHIP_DEPTH: i16 = 16;
const RELATIONSHIP_DEPTH_PROBE: i16 = MAX_RELATIONSHIP_DEPTH + 1;

/// Trusted reference: host must verify existence, namespace and tenant ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectRef<T: Identifier = i64> {
    tenant: TenantId<T>,
    object_type: &'static str,
    id: Value,
}
impl<T: Identifier> ObjectRef<T> {
    pub fn new<I: Identifier>(tenant: TenantId<T>, object_type: &'static str, id: I) -> Self {
        Self {
            tenant,
            object_type,
            id: id.as_value(),
        }
    }
    pub fn resource<R: Resource<Tenant = T>>(
        tenant: TenantId<T>,
        id: authority_core::ResourceId<R>,
    ) -> Self {
        Self::new(tenant, R::AUTHORITY_KEY, id.value())
    }
    pub const fn tenant(self) -> TenantId<T> {
        self.tenant
    }
    pub const fn object_type(self) -> &'static str {
        self.object_type
    }
    pub const fn id(self) -> Value {
        self.id
    }
}
/// Direct principal or tenant-bound userset, such as team#member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationshipSubject<T: Identifier, P: Identifier> {
    Principal(PrincipalId<P>),
    Userset {
        object: ObjectRef<T>,
        relation: &'static str,
    },
}
impl<T: Identifier, P: Identifier> RelationshipSubject<T, P> {
    pub const fn principal(principal: PrincipalId<P>) -> Self {
        Self::Principal(principal)
    }
    pub const fn userset(object: ObjectRef<T>, relation: &'static str) -> Self {
        Self::Userset { object, relation }
    }
}

pub(crate) fn valid_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(crate) fn valid_relation(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

pub(crate) fn id_parts(value: Value) -> laravel::Result<(Option<i64>, Option<Uuid>)> {
    match value {
        Value::Integer(value) => Ok((Some(value), None)),
        Value::Uuid(value) => Ok((None, Some(value))),
        Value::Boolean(_) => Err(abort_with(
            422,
            "Relationship object IDs must be integer or UUID",
        )),
    }
}

struct Endpoint<'a> {
    kind: &'a str,
    bigint: Option<i64>,
    uuid: Option<Uuid>,
    relation: &'a str,
}
async fn add_closure_edge(
    tx: &mut AnyTransaction<'_>,
    tenant_key: &str,
    source: Endpoint<'_>,
    target: Endpoint<'_>,
) -> laravel::Result<()> {
    let (source_type, source_id_bigint, source_id_uuid, source_relation) =
        (source.kind, source.bigint, source.uuid, source.relation);
    let (target_type, target_id_bigint, target_id_uuid, target_relation) =
        (target.kind, target.bigint, target.uuid, target.relation);
    // Depth-zero rows let roots, leaves and intermediate nodes share one
    // cross-product algorithm without special cases.
    db::query!(
        tx,
        "INSERT INTO authority_relationship_closure (
            tenant_key,
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation,
            min_depth, max_depth
         )
         VALUES
            ({tenant_key},
             {source_type}, {source_id_bigint}, {source_id_uuid}, {source_relation},
             {source_type}, {source_id_bigint}, {source_id_uuid}, {source_relation},
             0, 0),
            ({tenant_key},
             {target_type}, {target_id_bigint}, {target_id_uuid}, {target_relation},
             {target_type}, {target_id_bigint}, {target_id_uuid}, {target_relation},
             0, 0)
         ON CONFLICT ON CONSTRAINT authority_relationship_closure_unique DO NOTHING"
    )
    .insert()
    .await?;

    let would_cycle = db::query!(
        tx,
        "SELECT EXISTS (
            SELECT 1 FROM authority_relationship_closure
            WHERE tenant_key = {tenant_key}
              AND source_type = {target_type}
              AND source_id_bigint IS NOT DISTINCT FROM {target_id_bigint}
              AND source_id_uuid IS NOT DISTINCT FROM {target_id_uuid}
              AND source_relation = {target_relation}
              AND target_type = {source_type}
              AND target_id_bigint IS NOT DISTINCT FROM {source_id_bigint}
              AND target_id_uuid IS NOT DISTINCT FROM {source_id_uuid}
              AND target_relation = {source_relation}
         )"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if would_cycle {
        return Err(abort_with(409, "Relationship tuple would create a cycle"));
    }

    let exceeds_depth = db::query!(
        tx,
        "SELECT COALESCE(MAX(
            ancestors.max_depth::INTEGER + 1 + descendants.max_depth::INTEGER
         ), 0) > {MAX_RELATIONSHIP_DEPTH}
         FROM authority_relationship_closure ancestors
         CROSS JOIN authority_relationship_closure descendants
         WHERE ancestors.tenant_key = {tenant_key}
           AND ancestors.target_type = {source_type}
           AND ancestors.target_id_bigint IS NOT DISTINCT FROM {source_id_bigint}
           AND ancestors.target_id_uuid IS NOT DISTINCT FROM {source_id_uuid}
           AND ancestors.target_relation = {source_relation}
           AND descendants.tenant_key = {tenant_key}
           AND descendants.source_type = {target_type}
           AND descendants.source_id_bigint IS NOT DISTINCT FROM {target_id_bigint}
           AND descendants.source_id_uuid IS NOT DISTINCT FROM {target_id_uuid}
           AND descendants.source_relation = {target_relation}"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if exceeds_depth {
        return Err(abort_with(
            422,
            "Relationship graph exceeds maximum depth of 16",
        ));
    }

    db::query!(
        tx,
        "INSERT INTO authority_relationship_closure (
            tenant_key,
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation,
            min_depth, max_depth
         )
         SELECT {tenant_key},
                ancestors.source_type, ancestors.source_id_bigint,
                ancestors.source_id_uuid, ancestors.source_relation,
                descendants.target_type, descendants.target_id_bigint,
                descendants.target_id_uuid, descendants.target_relation,
                (ancestors.min_depth + 1 + descendants.min_depth)::SMALLINT,
                (ancestors.max_depth + 1 + descendants.max_depth)::SMALLINT
         FROM authority_relationship_closure ancestors
         CROSS JOIN authority_relationship_closure descendants
         WHERE ancestors.tenant_key = {tenant_key}
           AND ancestors.target_type = {source_type}
           AND ancestors.target_id_bigint IS NOT DISTINCT FROM {source_id_bigint}
           AND ancestors.target_id_uuid IS NOT DISTINCT FROM {source_id_uuid}
           AND ancestors.target_relation = {source_relation}
           AND descendants.tenant_key = {tenant_key}
           AND descendants.source_type = {target_type}
           AND descendants.source_id_bigint IS NOT DISTINCT FROM {target_id_bigint}
           AND descendants.source_id_uuid IS NOT DISTINCT FROM {target_id_uuid}
           AND descendants.source_relation = {target_relation}
         ON CONFLICT ON CONSTRAINT authority_relationship_closure_unique
         DO UPDATE SET
            min_depth = LEAST(authority_relationship_closure.min_depth, EXCLUDED.min_depth),
            max_depth = GREATEST(authority_relationship_closure.max_depth, EXCLUDED.max_depth)"
    )
    .insert()
    .await?;

    Ok(())
}

/// Rebuild the tenant's object-userset implication closure after edge removal.
/// Cycle detection is unbounded but finite (UNION deduplicates node pairs);
/// path-length calculation is separately capped at depth 17.
async fn rebuild_relationship_closure(
    tx: &mut AnyTransaction<'_>,
    tenant_key: &str,
) -> laravel::Result<()> {
    db::query!(
        tx,
        "DELETE FROM authority_relationship_closure WHERE tenant_key = {tenant_key}"
    )
    .statement()
    .await?;

    db::query!(
        tx,
        "INSERT INTO authority_relationship_closure (
            tenant_key,
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation,
            min_depth, max_depth
         )
         SELECT tenant_key,
                subject_type, subject_id_bigint, subject_id_uuid, subject_relation,
                subject_type, subject_id_bigint, subject_id_uuid, subject_relation,
                0, 0
         FROM authority_relationship_tuples
         WHERE tenant_key = {tenant_key} AND subject_relation IS NOT NULL
         UNION
         SELECT tenant_key,
                object_type, object_id_bigint, object_id_uuid, relation_key,
                object_type, object_id_bigint, object_id_uuid, relation_key,
                0, 0
         FROM authority_relationship_tuples
         WHERE tenant_key = {tenant_key} AND subject_relation IS NOT NULL
         ON CONFLICT ON CONSTRAINT authority_relationship_closure_unique DO NOTHING"
    )
    .insert()
    .await?;

    let has_cycle = db::query!(
        tx,
        "WITH RECURSIVE edges AS (
            SELECT subject_type AS source_type,
                   subject_id_bigint AS source_id_bigint,
                   subject_id_uuid AS source_id_uuid,
                   subject_relation AS source_relation,
                   object_type AS target_type,
                   object_id_bigint AS target_id_bigint,
                   object_id_uuid AS target_id_uuid,
                   relation_key AS target_relation
            FROM authority_relationship_tuples
            WHERE tenant_key = {tenant_key} AND subject_relation IS NOT NULL
         ),
         reachable (
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation
         ) AS (
            SELECT source_type, source_id_bigint, source_id_uuid, source_relation,
                   target_type, target_id_bigint, target_id_uuid, target_relation
            FROM edges
            UNION
            SELECT reachable.source_type, reachable.source_id_bigint,
                   reachable.source_id_uuid, reachable.source_relation,
                   edges.target_type, edges.target_id_bigint,
                   edges.target_id_uuid, edges.target_relation
            FROM reachable
            JOIN edges
              ON reachable.target_type = edges.source_type
             AND reachable.target_id_bigint IS NOT DISTINCT FROM edges.source_id_bigint
             AND reachable.target_id_uuid IS NOT DISTINCT FROM edges.source_id_uuid
             AND reachable.target_relation = edges.source_relation
         )
         SELECT EXISTS (
            SELECT 1 FROM reachable
            WHERE source_type = target_type
              AND source_id_bigint IS NOT DISTINCT FROM target_id_bigint
              AND source_id_uuid IS NOT DISTINCT FROM target_id_uuid
              AND source_relation = target_relation
         )"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if has_cycle {
        return Err(abort_with(409, "Relationship graph contains a cycle"));
    }

    let exceeds_depth = db::query!(
        tx,
        "WITH RECURSIVE edges AS (
            SELECT subject_type AS source_type,
                   subject_id_bigint AS source_id_bigint,
                   subject_id_uuid AS source_id_uuid,
                   subject_relation AS source_relation,
                   object_type AS target_type,
                   object_id_bigint AS target_id_bigint,
                   object_id_uuid AS target_id_uuid,
                   relation_key AS target_relation
            FROM authority_relationship_tuples
            WHERE tenant_key = {tenant_key} AND subject_relation IS NOT NULL
         ),
         paths (
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation, depth
         ) AS (
            SELECT source_type, source_id_bigint, source_id_uuid, source_relation,
                   target_type, target_id_bigint, target_id_uuid, target_relation,
                   1::SMALLINT
            FROM edges
            UNION
            SELECT paths.source_type, paths.source_id_bigint,
                   paths.source_id_uuid, paths.source_relation,
                   edges.target_type, edges.target_id_bigint,
                   edges.target_id_uuid, edges.target_relation,
                   (paths.depth + 1)::SMALLINT
            FROM paths
            JOIN edges
              ON paths.target_type = edges.source_type
             AND paths.target_id_bigint IS NOT DISTINCT FROM edges.source_id_bigint
             AND paths.target_id_uuid IS NOT DISTINCT FROM edges.source_id_uuid
             AND paths.target_relation = edges.source_relation
            WHERE paths.depth < {RELATIONSHIP_DEPTH_PROBE}
         )
         SELECT EXISTS (SELECT 1 FROM paths WHERE depth > {MAX_RELATIONSHIP_DEPTH})"
    )
    .scalar::<bool>()
    .await?
    .ok_or_else(|| abort_with(503, "Graph validation state unavailable"))?;
    if exceeds_depth {
        return Err(abort_with(
            422,
            "Relationship graph exceeds maximum depth of 16",
        ));
    }

    db::query!(
        tx,
        "WITH RECURSIVE edges AS (
            SELECT subject_type AS source_type,
                   subject_id_bigint AS source_id_bigint,
                   subject_id_uuid AS source_id_uuid,
                   subject_relation AS source_relation,
                   object_type AS target_type,
                   object_id_bigint AS target_id_bigint,
                   object_id_uuid AS target_id_uuid,
                   relation_key AS target_relation
            FROM authority_relationship_tuples
            WHERE tenant_key = {tenant_key} AND subject_relation IS NOT NULL
         ),
         paths (
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation, depth
         ) AS (
            SELECT source_type, source_id_bigint, source_id_uuid, source_relation,
                   target_type, target_id_bigint, target_id_uuid, target_relation,
                   1::SMALLINT
            FROM edges
            UNION
            SELECT paths.source_type, paths.source_id_bigint,
                   paths.source_id_uuid, paths.source_relation,
                   edges.target_type, edges.target_id_bigint,
                   edges.target_id_uuid, edges.target_relation,
                   (paths.depth + 1)::SMALLINT
            FROM paths
            JOIN edges
              ON paths.target_type = edges.source_type
             AND paths.target_id_bigint IS NOT DISTINCT FROM edges.source_id_bigint
             AND paths.target_id_uuid IS NOT DISTINCT FROM edges.source_id_uuid
             AND paths.target_relation = edges.source_relation
            WHERE paths.depth < {MAX_RELATIONSHIP_DEPTH}
         )
         INSERT INTO authority_relationship_closure (
            tenant_key,
            source_type, source_id_bigint, source_id_uuid, source_relation,
            target_type, target_id_bigint, target_id_uuid, target_relation,
            min_depth, max_depth
         )
         SELECT {tenant_key}, source_type, source_id_bigint, source_id_uuid,
                source_relation, target_type, target_id_bigint, target_id_uuid,
                target_relation, MIN(depth)::SMALLINT, MAX(depth)::SMALLINT
         FROM paths
         GROUP BY source_type, source_id_bigint, source_id_uuid, source_relation,
                  target_type, target_id_bigint, target_id_uuid, target_relation
         ON CONFLICT ON CONSTRAINT authority_relationship_closure_unique
         DO UPDATE SET
            min_depth = LEAST(authority_relationship_closure.min_depth, EXCLUDED.min_depth),
            max_depth = GREATEST(authority_relationship_closure.max_depth, EXCLUDED.max_depth)"
    )
    .insert()
    .await?;

    Ok(())
}

/// Privileged infrastructure. The host must authorize writes, verify current
/// principal membership, object ownership/existence and permitted relation
/// edges. Never trust raw client-supplied object references or relation names.
/// IDs must be stable and never reused without transactional tuple cleanup.
pub struct RelationshipStore<R: Resource>(PhantomData<fn() -> R>);

impl<R: Resource> RelationshipStore<R> {
    pub fn new() -> Self {
        Self(PhantomData)
    }

    /// Grant a relationship tuple. A userset subject creates a bounded
    /// implication edge; direct principal tuples are leaves. The tenant
    /// revision, tuple and closure are committed atomically.
    pub async fn grant(
        &self,
        tenant: TenantId<R::Tenant>,
        subject: RelationshipSubject<R::Tenant, R::Principal>,
        relation: &str,
        object: ObjectRef<R::Tenant>,
    ) -> laravel::Result<()> {
        if object.tenant != tenant {
            return Err(abort_with(
                403,
                "Relationship object belongs to another tenant",
            ));
        }
        if !valid_relation(relation)
            || !valid_key(object.object_type)
            || object.object_type == "principal"
        {
            return Err(abort_with(
                422,
                "Invalid relationship relation or object type",
            ));
        }
        let (subject_type, subject_id, subject_relation) = match subject {
            RelationshipSubject::Principal(principal) => {
                ("principal", principal.0.as_value(), None)
            }
            RelationshipSubject::Userset { object, relation } => {
                if object.tenant != tenant {
                    return Err(abort_with(
                        403,
                        "Relationship userset belongs to another tenant",
                    ));
                }
                if !valid_key(object.object_type)
                    || object.object_type == "principal"
                    || !valid_relation(relation)
                {
                    return Err(abort_with(422, "Invalid relationship userset subject"));
                }
                (object.object_type, object.id, Some(relation))
            }
        };
        let (subject_id_bigint, subject_id_uuid) = id_parts(subject_id)?;
        let (object_id_bigint, object_id_uuid) = id_parts(object.id)?;
        let tenant_key = tenant.0.revision_key();
        let subject_type = subject_type.to_owned();
        let subject_relation = subject_relation.map(str::to_owned);
        let relation = relation.to_owned();
        let object_type = object.object_type.to_owned();

        RevisionStore::mutate(tenant, async |tx| {
            db::query!(
                tx,
                "INSERT INTO authority_relationship_tuples (
                    tenant_key, subject_type, subject_id_bigint, subject_id_uuid,
                    subject_relation, relation_key, object_type, object_id_bigint, object_id_uuid
                 )
                 VALUES (
                    {tenant_key}, {subject_type}, {subject_id_bigint}, {subject_id_uuid},
                    {subject_relation}, {relation}, {object_type},
                    {object_id_bigint}, {object_id_uuid}
                 )
                 ON CONFLICT ON CONSTRAINT authority_relationship_tuple_unique DO NOTHING"
            )
            .insert()
            .await?;

            if let Some(source_relation) = subject_relation.as_deref() {
                add_closure_edge(
                    tx,
                    &tenant_key,
                    Endpoint {
                        kind: &subject_type,
                        bigint: subject_id_bigint,
                        uuid: subject_id_uuid,
                        relation: source_relation,
                    },
                    Endpoint {
                        kind: &object_type,
                        bigint: object_id_bigint,
                        uuid: object_id_uuid,
                        relation: &relation,
                    },
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// Revoke one exact tuple. Removing a userset edge rebuilds the tenant
    /// closure so alternate paths remain effective and stale paths disappear.
    pub async fn revoke(
        &self,
        tenant: TenantId<R::Tenant>,
        subject: RelationshipSubject<R::Tenant, R::Principal>,
        relation: &str,
        object: ObjectRef<R::Tenant>,
    ) -> laravel::Result<()> {
        if object.tenant != tenant {
            return Err(abort_with(
                403,
                "Relationship object belongs to another tenant",
            ));
        }
        if !valid_relation(relation)
            || !valid_key(object.object_type)
            || object.object_type == "principal"
        {
            return Err(abort_with(
                422,
                "Invalid relationship relation or object type",
            ));
        }
        let (subject_type, subject_id, subject_relation) = match subject {
            RelationshipSubject::Principal(principal) => {
                ("principal", principal.0.as_value(), None)
            }
            RelationshipSubject::Userset { object, relation } => {
                if object.tenant != tenant {
                    return Err(abort_with(
                        403,
                        "Relationship userset belongs to another tenant",
                    ));
                }
                if !valid_key(object.object_type)
                    || object.object_type == "principal"
                    || !valid_relation(relation)
                {
                    return Err(abort_with(422, "Invalid relationship userset subject"));
                }
                (object.object_type, object.id, Some(relation))
            }
        };
        let (subject_id_bigint, subject_id_uuid) = id_parts(subject_id)?;
        let (object_id_bigint, object_id_uuid) = id_parts(object.id)?;
        let tenant_key = tenant.0.revision_key();
        let subject_type = subject_type.to_owned();
        let subject_relation = subject_relation.map(str::to_owned);
        let relation = relation.to_owned();
        let object_type = object.object_type.to_owned();

        RevisionStore::mutate(tenant, async |tx| {
            db::query!(
                tx,
                "DELETE FROM authority_relationship_tuples
                 WHERE tenant_key = {tenant_key}
                   AND subject_type = {subject_type}
                   AND subject_id_bigint IS NOT DISTINCT FROM {subject_id_bigint}
                   AND subject_id_uuid IS NOT DISTINCT FROM {subject_id_uuid}
                   AND subject_relation IS NOT DISTINCT FROM {subject_relation}
                   AND relation_key = {relation}
                   AND object_type = {object_type}
                   AND object_id_bigint IS NOT DISTINCT FROM {object_id_bigint}
                   AND object_id_uuid IS NOT DISTINCT FROM {object_id_uuid}"
            )
            .statement()
            .await?;

            if subject_relation.is_some() {
                rebuild_relationship_closure(tx, &tenant_key).await?;
            }
            Ok(())
        })
        .await
    }
}

impl<R: Resource> Default for RelationshipStore<R> {
    fn default() -> Self {
        Self::new()
    }
}
