use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // Read-only operator activity must not publish a revision or enqueue
    // invalidation. Retain historical pseudonymous identities independently.
    tx.query(r#"CREATE TABLE authority_operator_audit (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        boundary_key TEXT COLLATE "C" NOT NULL,
        revision BIGINT NOT NULL CHECK(revision>=0),
        policy_version BIGINT NOT NULL CHECK(policy_version>0),
        workflow_key TEXT COLLATE "C" NOT NULL CHECK(workflow_key ~ '^[a-z][a-z0-9_]{0,62}$'),
        action TEXT NOT NULL CHECK(action IN ('inspect','simulate','impact')),
        outcome TEXT NOT NULL CHECK(outcome IN ('allowed','denied')),
        actor_type TEXT COLLATE "C" NOT NULL,
        actor_key TEXT COLLATE "C" NOT NULL,
        subject_type TEXT COLLATE "C",
        subject_key TEXT COLLATE "C",
        approver_type TEXT COLLATE "C",
        approver_key TEXT COLLATE "C",
        resource_type TEXT COLLATE "C" NOT NULL,
        object_key TEXT COLLATE "C",
        logical_ability TEXT COLLATE "C",
        requested_count INTEGER NOT NULL CHECK(requested_count BETWEEN 1 AND 128),
        resource_keys TEXT,
        correlation_id UUID,
        occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
        FOREIGN KEY(boundary_key,revision) REFERENCES authority_audit_events(boundary_key,revision),
        CHECK ((subject_type IS NULL)=(subject_key IS NULL)),
        CHECK ((approver_type IS NULL)=(approver_key IS NULL)),
        CHECK ((object_key IS NULL)=(logical_ability IS NULL)),
        CHECK (resource_keys IS NULL OR octet_length(resource_keys)<=8192),
        CHECK ((outcome='allowed')=(subject_key IS NOT NULL AND resource_keys IS NOT NULL)),
        CHECK (outcome='allowed' OR (subject_key IS NULL AND approver_key IS NULL AND resource_keys IS NULL)),
        CHECK (outcome='denied' OR action='inspect' OR approver_key IS NOT NULL)
    )"#).statement().await?;
    tx.query("CREATE INDEX authority_operator_audit_boundary_idx ON authority_operator_audit(boundary_key,id)").statement().await?;
    tx.query(r#"CREATE FUNCTION authority_operator_audit_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path FROM CURRENT AS $operator$
        BEGIN
            RAISE EXCEPTION 'Operator audit is append-only';
        END
        $operator$"#).statement().await?;
    tx.query("CREATE TRIGGER authority_operator_audit_no_rewrite BEFORE UPDATE OR DELETE
        ON authority_operator_audit FOR EACH ROW EXECUTE FUNCTION authority_operator_audit_immutable()").statement().await?;
    tx.query("CREATE TRIGGER authority_operator_audit_no_truncate BEFORE TRUNCATE
        ON authority_operator_audit FOR EACH STATEMENT EXECUTE FUNCTION authority_operator_audit_immutable()").statement().await?;
    Ok(())
}
