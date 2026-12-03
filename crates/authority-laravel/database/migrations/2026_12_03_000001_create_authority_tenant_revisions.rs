use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // Static PostgreSQL DDL, never policy-supplied SQL.
    tx.query(
        "CREATE TABLE authority_tenant_revisions (
        tenant_id BIGINT PRIMARY KEY,
        policy_version BIGINT NOT NULL CHECK (policy_version > 0),
        revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0)
    )",
    )
    .statement()
    .await?;
    Ok(())
}
