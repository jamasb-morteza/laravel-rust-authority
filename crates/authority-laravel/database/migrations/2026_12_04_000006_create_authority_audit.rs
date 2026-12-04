use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // No FK to live identities: historical records survive entity removal.
    tx.query(r#"CREATE TABLE authority_audit_events (
        boundary_key TEXT COLLATE "C" NOT NULL,
        revision BIGINT NOT NULL CHECK (revision >= 0),
        policy_version BIGINT NOT NULL CHECK (policy_version > 0),
        action TEXT NOT NULL CHECK (action ~ '^[a-z][a-z0-9_]{0,62}$'),
        actor_type TEXT COLLATE "C",
        actor_key TEXT COLLATE "C",
        approver_type TEXT COLLATE "C",
        approver_key TEXT COLLATE "C",
        resource_type TEXT COLLATE "C",
        resource_key TEXT COLLATE "C",
        target_type TEXT COLLATE "C",
        target_key TEXT COLLATE "C",
        correlation_id UUID,
        affected_resources JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(affected_resources)='array' AND jsonb_array_length(affected_resources)<=64),
        occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
        transaction_key TEXT NOT NULL DEFAULT pg_current_xact_id()::text,
        PRIMARY KEY (boundary_key,revision),
        CHECK ((actor_type IS NULL) = (actor_key IS NULL)),
        CHECK ((approver_type IS NULL) = (approver_key IS NULL)),
        CHECK ((resource_type IS NULL) = (resource_key IS NULL)),
        CHECK ((target_type IS NULL) = (target_key IS NULL))
    )"#).statement().await?;
    // Durable per-consumer checkpoints; never authorization facts. A finite
    // owner-token lease permits recovery after process loss.
    tx.query(r#"CREATE TABLE authority_revision_consumers (
        boundary_key TEXT COLLATE "C" NOT NULL REFERENCES authority_boundaries(boundary_key),
        consumer_key TEXT COLLATE "C" NOT NULL CHECK(consumer_key ~ '^[a-z][a-z0-9_]{0,62}$'),
        cursor_revision BIGINT NOT NULL DEFAULT -1 CHECK(cursor_revision>=-1),
        lease_token UUID,
        lease_until TIMESTAMPTZ,
        PRIMARY KEY(boundary_key,consumer_key),
        CHECK((lease_token IS NULL)=(lease_until IS NULL))
    )"#).statement().await?;
    tx.query(r#"CREATE TABLE authority_audit_changes (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        boundary_key TEXT COLLATE "C" NOT NULL,
        revision BIGINT NOT NULL,
        fact_table TEXT NOT NULL,
        operation TEXT NOT NULL CHECK (operation IN ('INSERT','UPDATE','DELETE')),
        before_fact JSONB,
        after_fact JSONB,
        FOREIGN KEY (boundary_key,revision)
            REFERENCES authority_audit_events(boundary_key,revision),
        CHECK ((operation='INSERT') = (before_fact IS NULL)),
        CHECK ((operation='DELETE') = (after_fact IS NULL))
    )"#).statement().await?;
    tx.query("CREATE INDEX authority_audit_changes_event_idx ON authority_audit_changes (boundary_key,revision,id)").statement().await?;
    // Only security facts, never host model rows, credentials, arbitrary
    // context attributes, or derived graph closure. Resolve the event in
    // the same transaction, rather than a session-scoped mutable actor flag.
    tx.query(r#"CREATE FUNCTION authority_capture_fact() RETURNS trigger
    LANGUAGE plpgsql SET search_path FROM CURRENT AS $audit$
    DECLARE
        old_fact jsonb;
        new_fact jsonb;
        event_boundary text;
        event_revision bigint;
    BEGIN
        IF TG_OP <> 'INSERT' THEN old_fact := to_jsonb(OLD); END IF;
        IF TG_OP <> 'DELETE' THEN new_fact := to_jsonb(NEW); END IF;
        event_boundary := COALESCE(new_fact->>'boundary_key',old_fact->>'boundary_key');
        IF TG_OP='UPDATE' AND old_fact->>'boundary_key' <> new_fact->>'boundary_key' THEN
            RAISE EXCEPTION 'Authority fact boundary cannot change';
        END IF;
        SELECT b.revision INTO event_revision FROM authority_boundaries b
          JOIN authority_audit_events e ON e.boundary_key=b.boundary_key AND e.revision=b.revision
          WHERE b.boundary_key=event_boundary AND e.transaction_key=pg_current_xact_id()::text;
        IF NOT FOUND THEN RAISE EXCEPTION 'Authority fact write requires an audit transaction'; END IF;
        -- Explicit per-table column allowlist. Future secret columns cannot
        -- enter audit snapshots just because the live schema gains a field.
        IF old_fact IS NOT NULL THEN
            SELECT jsonb_object_agg(k,v) INTO old_fact FROM jsonb_each(old_fact) f(k,v)
            WHERE k=ANY(TG_ARGV);
        END IF;
        IF new_fact IS NOT NULL THEN
            SELECT jsonb_object_agg(k,v) INTO new_fact FROM jsonb_each(new_fact) f(k,v)
            WHERE k=ANY(TG_ARGV);
        END IF;
        IF old_fact IS DISTINCT FROM new_fact THEN
            INSERT INTO authority_audit_changes(boundary_key,revision,fact_table,operation,before_fact,after_fact)
            VALUES(event_boundary,event_revision,TG_TABLE_NAME,TG_OP,old_fact,new_fact);
        END IF;
        RETURN NULL;
    END
    $audit$"#).statement().await?;
    tx.query(r#"CREATE TABLE authority_duty_conflicts (
        boundary_key TEXT COLLATE "C" NOT NULL REFERENCES authority_boundaries(boundary_key),
        resource_type TEXT COLLATE "C" NOT NULL,
        first_action TEXT COLLATE "C" NOT NULL CHECK (first_action ~ '^[a-z][a-z0-9_]{0,62}$'),
        second_action TEXT COLLATE "C" NOT NULL CHECK (second_action ~ '^[a-z][a-z0-9_]{0,62}$'),
        PRIMARY KEY(boundary_key,resource_type,first_action,second_action),
        CHECK(first_action < second_action),
        FOREIGN KEY(boundary_key,resource_type) REFERENCES authority_entity_types(boundary_key,entity_type)
    )"#).statement().await?;
    // Historical duty facts intentionally survive domain identity deletion.
    tx.query(r#"CREATE TABLE authority_duty_history (
        boundary_key TEXT COLLATE "C" NOT NULL REFERENCES authority_boundaries(boundary_key),
        resource_type TEXT COLLATE "C" NOT NULL,
        resource_key TEXT COLLATE "C" NOT NULL,
        actor_type TEXT COLLATE "C" NOT NULL,
        actor_key TEXT COLLATE "C" NOT NULL,
        action TEXT COLLATE "C" NOT NULL CHECK (action ~ '^[a-z][a-z0-9_]{0,62}$'),
        first_revision BIGINT NOT NULL CHECK(first_revision>0),
        last_revision BIGINT NOT NULL CHECK(last_revision>=first_revision),
        FOREIGN KEY(boundary_key,first_revision) REFERENCES authority_audit_events(boundary_key,revision),
        FOREIGN KEY(boundary_key,last_revision) REFERENCES authority_audit_events(boundary_key,revision),
        PRIMARY KEY(boundary_key,resource_type,resource_key,actor_type,actor_key,action)
    )"#).statement().await?;
    tx.query("CREATE INDEX authority_duty_history_action_idx
        ON authority_duty_history(boundary_key,resource_type,action,actor_type,actor_key,resource_key)").statement().await?;
    tx.query(r#"CREATE TABLE authority_dynamic_schemas (
        boundary_key TEXT COLLATE "C" NOT NULL,
        resource_type TEXT COLLATE "C" NOT NULL,
        object_key TEXT COLLATE "C" NOT NULL CHECK(object_key ~ '^[a-z][a-z0-9_]{0,62}$'),
        policy_version BIGINT NOT NULL CHECK(policy_version>0),
        published_revision BIGINT NOT NULL CHECK(published_revision>0),
        source TEXT NOT NULL CHECK(octet_length(source) BETWEEN 1 AND 65536),
        storage_contract TEXT NOT NULL CHECK(octet_length(storage_contract) BETWEEN 1 AND 32768),
        PRIMARY KEY(boundary_key,resource_type,object_key,policy_version),
        FOREIGN KEY(boundary_key,resource_type) REFERENCES authority_entity_types(boundary_key,entity_type),
        FOREIGN KEY(boundary_key,published_revision) REFERENCES authority_audit_events(boundary_key,revision)
    )"#).statement().await?;
    // Only the active publication transaction can insert a manifest.
    // Historical releases are immutable (even ordinary maintenance cannot
    // rewrite them). Host database owners/DDL remain trusted.
    tx.query(r#"CREATE FUNCTION authority_guard_dynamic_schema() RETURNS trigger
    LANGUAGE plpgsql SET search_path FROM CURRENT AS $manifest$
    BEGIN
        IF TG_OP <> 'INSERT' THEN RAISE EXCEPTION 'Immutable dynamic schema release'; END IF;
        IF NOT EXISTS (
            SELECT 1 FROM authority_boundaries b
            JOIN authority_audit_events e ON e.boundary_key=b.boundary_key AND e.revision=b.revision
            WHERE b.boundary_key=NEW.boundary_key AND b.revision=NEW.published_revision
            AND b.policy_version=NEW.policy_version AND e.action='dynamic_schemas_published'
            AND e.transaction_key=pg_current_xact_id()::text
        ) THEN RAISE EXCEPTION 'Manifest requires active publication transaction'; END IF;
        RETURN NEW;
    END
    $manifest$"#).statement().await?;
    tx.query("CREATE TRIGGER authority_guard_dynamic_schema BEFORE INSERT OR UPDATE OR DELETE
        ON authority_dynamic_schemas FOR EACH ROW EXECUTE FUNCTION authority_guard_dynamic_schema()").statement().await?;
    // The trigger list is static and excludes derived closure and audit tables.
    tx.query(r#"DO $audit$
    DECLARE item record;
    DECLARE args text;
    BEGIN
      FOR item IN SELECT key,value FROM jsonb_each('{
        "authority_duty_conflicts":["resource_type","first_action","second_action"],
        "authority_duty_history":["resource_type","resource_key","actor_type","actor_key","action","first_revision","last_revision"],
        "authority_identity_lifecycle":["entity_type","entity_key","generation","state"],
        "authority_dynamic_schemas":["resource_type","object_key","policy_version","published_revision"],
        "authority_entity_types":["entity_type","id_kind","principal","actor","resource","relationship_node","delegator","delegation_recipient"],
        "authority_roles":["id","role_key","unrestricted"],
        "authority_role_entity_types":["role_id","entity_type"],
        "authority_permissions":["id","resource_key","resource_id_kind","permission_key"],
        "authority_role_permissions":["role_id","permission_id"],
        "authority_principal_roles":["principal_type","principal_key","role_id"],
        "authority_principal_permissions":["principal_type","principal_key","permission_id","effect"],
        "authority_role_inheritance":["role_id","inherited_role_id"],
        "authority_role_conflicts":["first_role_id","second_role_id"],
        "authority_role_administrators":["principal_type","principal_key","role_id","mode"],
        "authority_relationship_tuples":["id","subject_type","subject_key","subject_relation","relation_key","object_type","object_key"],
        "authority_resource_grants":["id","permission_id","object_id_bigint","object_id_uuid","subject_type","subject_key","subject_relation","effect","starts_at","expires_at","revoked_at","parent_grant_id","issuer_type","issuer_key","depth","remaining_depth"]
      }'::jsonb) LOOP
        SELECT string_agg(quote_literal(col),',') INTO args FROM jsonb_array_elements_text(item.value) AS col;
        EXECUTE format('CREATE TRIGGER authority_capture_fact AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION authority_capture_fact(%s)',item.key,args);
      END LOOP;
    END
    $audit$"#).statement().await?;
    Ok(())
}
