use laravel::db::AnyTransaction;
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query("ALTER TABLE authority_operator_audit ADD UNIQUE(boundary_key,revision,id)").statement().await?;
    tx.query("ALTER TABLE authority_approvals ADD COLUMN consumed_operator_id BIGINT UNIQUE,
        ADD FOREIGN KEY(boundary_key,reviewed_revision,consumed_operator_id) REFERENCES authority_operator_audit(boundary_key,revision,id),
        ADD CHECK (consumed_operator_id IS NULL OR (consumed_revision IS NULL AND cancelled_at IS NULL))").statement().await?;
    tx.query(r#"CREATE OR REPLACE FUNCTION authority_approval_terminal() RETURNS trigger
        LANGUAGE plpgsql SET search_path FROM CURRENT AS $approval$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN RAISE EXCEPTION 'Approval history is immutable'; END IF;
            IF OLD.consumed_revision IS NOT NULL OR OLD.consumed_operator_id IS NOT NULL OR OLD.cancelled_at IS NOT NULL OR
                (NEW.consumed_revision IS NULL AND NEW.consumed_operator_id IS NULL AND NEW.cancelled_at IS NULL) OR
                (to_jsonb(OLD)-ARRAY['consumed_revision','consumed_operator_id','cancelled_at','cancelled_by_type','cancelled_by_key']) <>
                (to_jsonb(NEW)-ARRAY['consumed_revision','consumed_operator_id','cancelled_at','cancelled_by_type','cancelled_by_key'])
            THEN RAISE EXCEPTION 'Invalid approval transition'; END IF;
            RETURN NEW;
        END
        $approval$"#).statement().await?;
    Ok(())
}
