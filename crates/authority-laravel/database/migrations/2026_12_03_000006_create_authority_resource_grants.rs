use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE TABLE authority_resource_grants (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            tenant_key TEXT COLLATE \"C\" NOT NULL,
            permission_id BIGINT NOT NULL,
            object_id_bigint BIGINT,
            object_id_uuid UUID,
            subject_type TEXT COLLATE \"C\" NOT NULL
                CHECK (subject_type ~ '^([a-z]|_)[a-z0-9_]{0,62}$'),
            subject_key TEXT COLLATE \"C\" NOT NULL
                CHECK (subject_key ~ '^(i64:(0|-?[1-9][0-9]{0,18})|uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$'),
            subject_relation TEXT COLLATE \"C\"
                CHECK (subject_relation IS NULL OR subject_relation ~ '^[a-z][a-z0-9_-]{0,62}$'),
            effect SMALLINT NOT NULL CHECK (effect IN (1,2)),
            starts_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
            revoked_at TIMESTAMPTZ,
            CHECK ((object_id_bigint IS NULL) <> (object_id_uuid IS NULL)),
            CHECK ((subject_type = 'principal') = (subject_relation IS NULL)),
            CHECK (isfinite(starts_at) AND (expires_at IS NULL OR
                (isfinite(expires_at) AND expires_at > starts_at))),
            FOREIGN KEY (tenant_key, permission_id)
                REFERENCES authority_permissions(tenant_key, id) ON DELETE CASCADE
        )",
    ).statement().await?;
    tx.query("CREATE INDEX authority_grants_bigint_idx
        ON authority_resource_grants (tenant_key, permission_id, object_id_bigint, effect)
        WHERE revoked_at IS NULL AND object_id_bigint IS NOT NULL").statement().await?;
    tx.query("CREATE INDEX authority_grants_uuid_idx
        ON authority_resource_grants (tenant_key, permission_id, object_id_uuid, effect)
        WHERE revoked_at IS NULL AND object_id_uuid IS NOT NULL").statement().await?;
    Ok(())
}
