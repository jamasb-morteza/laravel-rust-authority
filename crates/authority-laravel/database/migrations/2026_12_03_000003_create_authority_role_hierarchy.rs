use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE TABLE authority_role_inheritance (
            boundary_key TEXT COLLATE \"C\" NOT NULL,
            role_id BIGINT NOT NULL,
            inherited_role_id BIGINT NOT NULL,
            PRIMARY KEY (boundary_key, role_id, inherited_role_id),
            CONSTRAINT authority_role_inheritance_no_self
                CHECK (role_id <> inherited_role_id),
            FOREIGN KEY (boundary_key, role_id)
                REFERENCES authority_roles(boundary_key, id) ON DELETE CASCADE,
            FOREIGN KEY (boundary_key, inherited_role_id)
                REFERENCES authority_roles(boundary_key, id) ON DELETE CASCADE
        )",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE INDEX authority_role_inheritance_inherited_idx
            ON authority_role_inheritance (boundary_key, inherited_role_id, role_id)",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE TABLE authority_role_closure (
            boundary_key TEXT COLLATE \"C\" NOT NULL,
            ancestor_role_id BIGINT NOT NULL,
            descendant_role_id BIGINT NOT NULL,
            min_depth SMALLINT NOT NULL CHECK (min_depth BETWEEN 0 AND 16),
            max_depth SMALLINT NOT NULL CHECK (max_depth BETWEEN min_depth AND 16),
            PRIMARY KEY (boundary_key, ancestor_role_id, descendant_role_id),
            FOREIGN KEY (boundary_key, ancestor_role_id)
                REFERENCES authority_roles(boundary_key, id) ON DELETE CASCADE,
            FOREIGN KEY (boundary_key, descendant_role_id)
                REFERENCES authority_roles(boundary_key, id) ON DELETE CASCADE
        )",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE INDEX authority_role_closure_descendant_idx
            ON authority_role_closure (boundary_key, descendant_role_id, ancestor_role_id)",
    )
    .statement()
    .await?;

    tx.query(
        "INSERT INTO authority_role_closure
            (boundary_key, ancestor_role_id, descendant_role_id, min_depth, max_depth)
         SELECT boundary_key, id, id, 0, 0 FROM authority_roles",
    )
    .statement()
    .await?;

    tx.query(
        "CREATE TABLE authority_role_conflicts (
            boundary_key TEXT COLLATE \"C\" NOT NULL,
            first_role_id BIGINT NOT NULL,
            second_role_id BIGINT NOT NULL,
            PRIMARY KEY (boundary_key, first_role_id, second_role_id),
            CHECK (first_role_id < second_role_id),
            FOREIGN KEY (boundary_key,first_role_id) REFERENCES authority_roles(boundary_key,id) ON DELETE CASCADE,
            FOREIGN KEY (boundary_key,second_role_id) REFERENCES authority_roles(boundary_key,id) ON DELETE CASCADE
        )"
    ).statement().await?;

    tx.query(
        "CREATE INDEX authority_role_conflicts_second_idx
         ON authority_role_conflicts (boundary_key,second_role_id,first_role_id)"
    ).statement().await?;

    tx.query(
        "CREATE TABLE authority_role_administrators (
            boundary_key TEXT COLLATE \"C\" NOT NULL,
            principal_type TEXT COLLATE \"C\" NOT NULL,
            principal_key TEXT COLLATE \"C\" NOT NULL
              CHECK (principal_key ~ '^(i64:(0|-?[1-9][0-9]{0,18})|uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$'),
            principal_id_kind SMALLINT GENERATED ALWAYS AS (CASE WHEN left(principal_key,4) = 'i64:' THEN 1 ELSE 2 END) STORED,
            role_id BIGINT NOT NULL,
            mode SMALLINT NOT NULL CHECK (mode IN (1,2,3)),
            PRIMARY KEY (boundary_key,principal_type,principal_key,role_id),
            FOREIGN KEY (boundary_key,principal_type,principal_id_kind)
              REFERENCES authority_entity_types(boundary_key,entity_type,id_kind),
            FOREIGN KEY (boundary_key,role_id) REFERENCES authority_roles(boundary_key,id) ON DELETE CASCADE
        )"
    ).statement().await?;
    tx.query(
        "CREATE INDEX authority_role_administrators_role_idx
         ON authority_role_administrators (boundary_key,role_id)"
    ).statement().await?;

    Ok(())
}
