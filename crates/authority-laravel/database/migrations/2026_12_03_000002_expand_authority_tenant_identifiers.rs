use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // Preserve existing bigint revision values and introduce collision-free,
    // type-tagged keys. Binary collation makes exact text equality deterministic.
    tx.query("ALTER TABLE authority_tenant_revisions ALTER COLUMN tenant_id TYPE TEXT COLLATE \"C\" USING ('i64:' || tenant_id::text)").statement().await?;
    tx.query("ALTER TABLE authority_tenant_revisions RENAME COLUMN tenant_id TO tenant_key")
        .statement()
        .await?;
    tx.query("ALTER TABLE authority_tenant_revisions ADD CONSTRAINT authority_tenant_key_format CHECK (tenant_key ~ '^(i64:(0|-?[1-9][0-9]{0,18})|uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')").statement().await?;
    Ok(())
}
