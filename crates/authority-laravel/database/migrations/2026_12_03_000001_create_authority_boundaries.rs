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
    Ok(())
}
