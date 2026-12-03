use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE TABLE authority_role_inheritance (
            tenant_key TEXT COLLATE \"C\" NOT NULL,
            role_id BIGINT NOT NULL,
            inherited_role_id BIGINT NOT NULL,
            PRIMARY KEY (tenant_key, role_id, inherited_role_id),
            CONSTRAINT authority_role_inheritance_no_self
                CHECK (role_id <> inherited_role_id),
            FOREIGN KEY (tenant_key, role_id)
                REFERENCES authority_roles(tenant_key, id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_key, inherited_role_id)
                REFERENCES authority_roles(tenant_key, id) ON DELETE CASCADE
        )",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE INDEX authority_role_inheritance_inherited_idx
            ON authority_role_inheritance (tenant_key, inherited_role_id, role_id)",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE TABLE authority_role_closure (
            tenant_key TEXT COLLATE \"C\" NOT NULL,
            ancestor_role_id BIGINT NOT NULL,
            descendant_role_id BIGINT NOT NULL,
            min_depth SMALLINT NOT NULL CHECK (min_depth BETWEEN 0 AND 16),
            max_depth SMALLINT NOT NULL CHECK (max_depth BETWEEN min_depth AND 16),
            PRIMARY KEY (tenant_key, ancestor_role_id, descendant_role_id),
            FOREIGN KEY (tenant_key, ancestor_role_id)
                REFERENCES authority_roles(tenant_key, id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_key, descendant_role_id)
                REFERENCES authority_roles(tenant_key, id) ON DELETE CASCADE
        )",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE INDEX authority_role_closure_descendant_idx
            ON authority_role_closure (tenant_key, descendant_role_id, ancestor_role_id)",
    )
    .statement()
    .await?;

    tx.query(
        "INSERT INTO authority_role_closure
            (tenant_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
         SELECT tenant_key, id, id, 0, 0 FROM authority_roles",
    )
    .statement()
    .await?;

    Ok(())
}
