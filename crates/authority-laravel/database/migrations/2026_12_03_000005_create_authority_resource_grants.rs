use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE TABLE authority_resource_grants (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            boundary_key TEXT COLLATE \"C\" NOT NULL,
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
            parent_grant_id BIGINT,
            issuer_type TEXT COLLATE \"C\",
            issuer_key TEXT COLLATE \"C\",
            remaining_depth SMALLINT NOT NULL DEFAULT 0 CHECK (remaining_depth BETWEEN 0 AND 4),
            depth SMALLINT NOT NULL DEFAULT 0 CHECK (depth BETWEEN 0 AND 4),
            UNIQUE (boundary_key,id),
            UNIQUE (boundary_key,permission_id,id),
            FOREIGN KEY (boundary_key,permission_id,parent_grant_id)
                REFERENCES authority_resource_grants(boundary_key,permission_id,id) ON DELETE CASCADE,
            issuer_id_kind SMALLINT GENERATED ALWAYS AS
                (CASE WHEN issuer_key IS NULL THEN NULL WHEN left(issuer_key,4)='i64:' THEN 1 ELSE 2 END) STORED,
            FOREIGN KEY (boundary_key,issuer_type,issuer_id_kind)
                REFERENCES authority_entity_types(boundary_key,entity_type,id_kind),
            CHECK (issuer_key IS NULL OR issuer_key ~ '^(i64:(0|-?[1-9][0-9]{0,18})|uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$'),
            CHECK (depth + remaining_depth <= 4),
            CHECK ((parent_grant_id IS NULL AND depth=0 AND issuer_type IS NULL AND issuer_key IS NULL)
                OR (parent_grant_id IS NOT NULL AND depth>0 AND issuer_type IS NOT NULL AND issuer_key IS NOT NULL)),
            CHECK (parent_grant_id IS NULL OR parent_grant_id < id),
            CHECK ((parent_grant_id IS NULL AND remaining_depth=0) OR
                (effect=1 AND subject_relation IS NULL AND expires_at IS NOT NULL)),
            CHECK ((object_id_bigint IS NULL) <> (object_id_uuid IS NULL)),
            subject_id_kind SMALLINT GENERATED ALWAYS AS (CASE WHEN left(subject_key,4) = 'i64:' THEN 1 ELSE 2 END) STORED,
            FOREIGN KEY (boundary_key,subject_type,subject_id_kind) REFERENCES authority_entity_types(boundary_key,entity_type,id_kind),
            CHECK (isfinite(starts_at) AND (expires_at IS NULL OR
                (isfinite(expires_at) AND expires_at > starts_at))),
            object_id_kind SMALLINT GENERATED ALWAYS AS (CASE WHEN object_id_bigint IS NOT NULL THEN 1 ELSE 2 END) STORED,
            FOREIGN KEY (boundary_key, permission_id, object_id_kind)
                REFERENCES authority_permissions(boundary_key, id, resource_id_kind) ON DELETE CASCADE
        )",
    ).statement().await?;
    tx.query("CREATE INDEX authority_grants_bigint_idx
        ON authority_resource_grants (boundary_key, permission_id, object_id_bigint, effect)
        WHERE revoked_at IS NULL AND object_id_bigint IS NOT NULL").statement().await?;
    tx.query("CREATE INDEX authority_grants_uuid_idx
        ON authority_resource_grants (boundary_key, permission_id, object_id_uuid, effect)
        WHERE revoked_at IS NULL AND object_id_uuid IS NOT NULL").statement().await?;
    tx.query("CREATE INDEX authority_grants_parent_idx
        ON authority_resource_grants (boundary_key,parent_grant_id)
        WHERE parent_grant_id IS NOT NULL").statement().await?;
    Ok(())
}
