use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(r#"CREATE TABLE authority_boundaries (
        boundary_key TEXT COLLATE "C" PRIMARY KEY,
        policy_version BIGINT NOT NULL CHECK (policy_version > 0),
        revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
        CHECK (boundary_key ~ '^app:[a-z][a-z0-9_]{0,62}:storage:[a-z][a-z0-9_]{0,62}:(standalone|tenant:i64:(0|-?[1-9][0-9]{0,18})|tenant:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')
    )"#).statement().await?;
    tx.query(r#"CREATE TABLE authority_entity_types (
        boundary_key TEXT COLLATE "C" NOT NULL REFERENCES authority_boundaries(boundary_key) ON DELETE CASCADE,
        entity_type TEXT COLLATE "C" NOT NULL CHECK (entity_type ~ '^[a-z][a-z0-9_]{0,62}$'),
        id_kind SMALLINT NOT NULL CHECK (id_kind IN (1,2)),
        principal BOOLEAN NOT NULL,
        actor BOOLEAN NOT NULL,
        resource BOOLEAN NOT NULL,
        relationship_node BOOLEAN NOT NULL,
        delegator BOOLEAN NOT NULL,
        delegation_recipient BOOLEAN NOT NULL,
        PRIMARY KEY (boundary_key,entity_type),
        UNIQUE (boundary_key,entity_type,id_kind),
        CHECK (NOT actor OR principal)
    )"#).statement().await?;
    tx.query(r#"CREATE TABLE authority_identity_lifecycle (
        boundary_key TEXT COLLATE "C" NOT NULL,
        entity_type TEXT COLLATE "C" NOT NULL,
        entity_id_bigint BIGINT,
        entity_id_uuid UUID,
        entity_key TEXT COLLATE "C" GENERATED ALWAYS AS (
            CASE WHEN entity_id_bigint IS NOT NULL THEN 'i64:'||entity_id_bigint::text
                 ELSE 'uuid:'||entity_id_uuid::text END) STORED NOT NULL,
        id_kind SMALLINT GENERATED ALWAYS AS (CASE WHEN entity_id_bigint IS NOT NULL THEN 1 ELSE 2 END) STORED,
        generation BIGINT NOT NULL CHECK(generation>0),
        state SMALLINT NOT NULL CHECK(state IN (1,2,3)),
        PRIMARY KEY(boundary_key,entity_type,entity_key),
        FOREIGN KEY(boundary_key,entity_type,id_kind)
            REFERENCES authority_entity_types(boundary_key,entity_type,id_kind),
        CHECK ((entity_id_bigint IS NULL) <> (entity_id_uuid IS NULL))
    )"#).statement().await?;
    tx.query("CREATE INDEX authority_retired_bigint_idx ON authority_identity_lifecycle
        (boundary_key,entity_type,entity_id_bigint) WHERE state=3 AND entity_id_bigint IS NOT NULL").statement().await?;
    tx.query("CREATE INDEX authority_retired_uuid_idx ON authority_identity_lifecycle
        (boundary_key,entity_type,entity_id_uuid) WHERE state=3 AND entity_id_uuid IS NOT NULL").statement().await?;
    Ok(())
}
