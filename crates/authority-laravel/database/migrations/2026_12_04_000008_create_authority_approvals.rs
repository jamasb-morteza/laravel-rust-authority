use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(r#"CREATE TABLE authority_approvals (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        boundary_key TEXT COLLATE "C" NOT NULL,
        reviewed_revision BIGINT NOT NULL CHECK(reviewed_revision>=0),
        policy_version BIGINT NOT NULL CHECK(policy_version>0),
        workflow_key TEXT COLLATE "C" NOT NULL CHECK(workflow_key ~ '^[a-z][a-z0-9_]{0,62}$'),
        command_digest BYTEA NOT NULL CHECK(octet_length(command_digest)=32),
        requester_type TEXT COLLATE "C" NOT NULL,
        requester_key TEXT COLLATE "C" NOT NULL,
        requester_generation BIGINT NOT NULL CHECK(requester_generation>0),
        approver_type TEXT COLLATE "C" NOT NULL,
        approver_key TEXT COLLATE "C" NOT NULL,
        approver_generation BIGINT NOT NULL CHECK(approver_generation>0),
        approved_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        expires_at TIMESTAMPTZ NOT NULL,
        consumed_revision BIGINT,
        cancelled_at TIMESTAMPTZ,
        cancelled_by_type TEXT COLLATE "C",
        cancelled_by_key TEXT COLLATE "C",
        FOREIGN KEY(boundary_key,reviewed_revision) REFERENCES authority_audit_events(boundary_key,revision),
        FOREIGN KEY(boundary_key,consumed_revision) REFERENCES authority_audit_events(boundary_key,revision),
        CHECK ((requester_type,requester_key)<>(approver_type,approver_key)),
        CHECK (expires_at>approved_at AND expires_at<=approved_at+interval '15 minutes'),
        CHECK (consumed_revision IS NULL OR consumed_revision=reviewed_revision+1),
        CHECK (consumed_revision IS NULL OR cancelled_at IS NULL),
        CHECK ((cancelled_at IS NULL)=(cancelled_by_type IS NULL) AND (cancelled_at IS NULL)=(cancelled_by_key IS NULL))
    )"#).statement().await?;
    tx.query("CREATE INDEX authority_approvals_boundary_idx ON authority_approvals(boundary_key,approved_at,id)").statement().await?;
    tx.query(r#"CREATE FUNCTION authority_approval_terminal() RETURNS trigger
        LANGUAGE plpgsql SET search_path FROM CURRENT AS $approval$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN RAISE EXCEPTION 'Approval history is immutable'; END IF;
            IF OLD.consumed_revision IS NOT NULL OR OLD.cancelled_at IS NOT NULL OR
                (NEW.consumed_revision IS NULL AND NEW.cancelled_at IS NULL) OR
                (to_jsonb(OLD)-ARRAY['consumed_revision','cancelled_at','cancelled_by_type','cancelled_by_key']) <>
                (to_jsonb(NEW)-ARRAY['consumed_revision','cancelled_at','cancelled_by_type','cancelled_by_key'])
            THEN RAISE EXCEPTION 'Invalid approval transition'; END IF;
            RETURN NEW;
        END
        $approval$"#).statement().await?;
    tx.query("CREATE TRIGGER authority_approval_terminal BEFORE UPDATE OR DELETE ON authority_approvals
        FOR EACH ROW EXECUTE FUNCTION authority_approval_terminal()").statement().await?;
    tx.query("CREATE TRIGGER authority_approval_no_truncate BEFORE TRUNCATE ON authority_approvals
        FOR EACH STATEMENT EXECUTE FUNCTION authority_approval_terminal()").statement().await?;
    Ok(())
}
