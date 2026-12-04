//! Optional defense in depth for tenant-scoped domain tables.
//! Trusted application SQL only: custom settings are NOT credentials.
use crate::{
    Authority, VersionedPolicy, lifecycle::require_live_context, lower, mutation::execute_select,
    revision::current_revision, value_expr,
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, BoundaryMode, IdKind, Identifier, Kind, Resource,
    ResourceId, SecurityId, ValidatedPolicy,
};
use laravel::{
    abort_with,
    db::{self, AnyTransaction, col, sqlx::AssertSqlSafe},
};
use std::marker::PhantomData;

#[derive(Debug, Clone, db::FromRow)]
pub struct RlsStatus {
    pub runtime_role: String,
    pub expected_role: bool,
    pub table_shape: bool,
    pub enabled: bool,
    pub forced: bool,
    pub active: bool,
    pub restricted_role: bool,
    pub no_truncate: bool,
    pub no_trigger: bool,
    pub metadata_read_only: bool,
    pub policy_layout: bool,
}
impl RlsStatus {
    /// Structural audit, not verification of arbitrary administrator DDL.
    pub fn safe(&self) -> bool {
        self.expected_role
            && self.table_shape
            && self.enabled
            && self.forced
            && self.active
            && self.restricted_role
            && self.no_truncate
            && self.no_trigger
            && self.metadata_read_only
            && self.policy_layout
    }
}

/// One trusted, explicitly installed tenant barrier on a public-schema
/// ordinary table. Does not implement application row/field permissions.
pub struct RlsTenantPolicy<R: Resource> {
    authority: Authority,
    role: String,
    tenant: &'static str,
    tenant_kind: IdKind,
    resource: PhantomData<R>,
}
impl<R: Resource> RlsTenantPolicy<R> {
    pub fn new(authority: Authority, role: &str) -> laravel::Result<Self> {
        authority.validate_resource::<R>()?;
        ValidatedPolicy::<R>::new(vec![])
            .map_err(|_| abort_with(422, "Invalid RLS resource schema"))?;
        let valid = |s: &str| {
            !s.is_empty()
                && s.len() <= 63
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !valid(role) || role.starts_with("pg_") || role == "public" {
            return Err(abort_with(422, "Invalid RLS runtime role"));
        }
        let (tenant, tenant_kind) = match (
            R::TENANT_FIELD,
            R::TENANT_KIND,
            authority.registry().config().mode(),
        ) {
            (Some(t), Some(Kind::Integer), BoundaryMode::Tenant(IdKind::BigInt)) => {
                (t, IdKind::BigInt)
            }
            (Some(t), Some(Kind::Uuid), BoundaryMode::Tenant(IdKind::Uuid)) => (t, IdKind::Uuid),
            _ => {
                return Err(abort_with(
                    422,
                    "RLS requires matching native tenant column",
                ));
            }
        };
        Ok(Self {
            authority,
            role: role.into(),
            tenant,
            tenant_kind,
            resource: PhantomData,
        })
    }
    fn table(&self) -> String {
        format!("public.\"{}\"", R::TABLE)
    }

    /// Explicit owner-connection migration. No implicit grants, role
    /// creation or replacement of pre-existing RLS policies.
    pub async fn install(
        &self,
        owner_connection: &str,
        boundary: AuthorizationBoundary,
    ) -> laravel::Result<()> {
        self.authority.connection(boundary)?;
        if owner_connection == self.authority.connection.as_ref() {
            return Err(abort_with(422, "Separate RLS owner connection required"));
        }
        let owner = db::connection(owner_connection)?;
        if owner.driver_name() != "PostgreSQL" {
            return Err(abort_with(422, "PostgreSQL required"));
        }
        let table = self.table();
        let guard = self.guard(boundary)?;
        Box::pin(owner.transaction(async |tx|{
            if tx.level()!=1{return Err(abort_with(409,"RLS installation requires root transaction"));}
            tx.query(AssertSqlSafe(format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))).statement().await?;
            let status=self.status(tx).await?;
            let existing=db::query!(tx,"SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=pg_catalog.to_regclass({table})").scalar::<i64>().await?;
            if !status.table_shape || status.enabled || status.forced || existing!=Some(0){
                return Err(abort_with(409,"RLS requires an ordinary unconfigured table"));
            }
            for sql in [
                format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"),
                format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY"),
                format!("CREATE POLICY authority_tenant_gate ON {table} AS RESTRICTIVE FOR ALL TO PUBLIC USING ({guard}) WITH CHECK ({guard})"),
                format!("CREATE POLICY authority_runtime_access ON {table} AS PERMISSIVE FOR ALL TO \"{}\" USING (true) WITH CHECK (true)",self.role),
            ]{
                tx.query(AssertSqlSafe(sql)).statement().await?;
            }
            // Fingerprint PostgreSQL's stored expressions to detect ordinary
            // DDL drift. This is not a signature against the table owner.
            for name in ["authority_tenant_gate","authority_runtime_access"]{
                let digest=db::query!(tx,"SELECT pg_catalog.md5(polqual::text||':'||polwithcheck::text)
                    FROM pg_catalog.pg_policy WHERE polrelid=pg_catalog.to_regclass({table}) AND polname={name}")
                    .scalar::<String>().await?.ok_or_else(||abort_with(503,"RLS policy unavailable"))?;
                if digest.len()!=32 || !digest.bytes().all(|b|b.is_ascii_hexdigit()){
                    return Err(abort_with(503,"Invalid RLS policy fingerprint"));
                }
                tx.query(AssertSqlSafe(format!("COMMENT ON POLICY {name} ON {table} IS 'authority_rls_v1:{digest}'"))).statement().await?;
            }
            Ok(())
        })).await
    }

    fn guard(&self, boundary: AuthorizationBoundary) -> laravel::Result<String> {
        let tenant = boundary
            .tenant()
            .ok_or_else(|| abort_with(422, "Tenant required"))?;
        let key = boundary.key();
        let tenant_key = tenant.key();
        let (prefix, _) = tenant_key
            .split_once(':')
            .ok_or_else(|| abort_with(422, "Invalid tenant key"))?;
        let prefix = format!(
            "{}{prefix}:",
            key.strip_suffix(&tenant_key)
                .ok_or_else(|| abort_with(422, "Invalid boundary key"))?
        );
        // Boundary aliases and schema identifiers have already been validated.
        // Native tenant equality avoids parsing caller-controlled SQL settings.
        let table = R::TABLE;
        let column = self.tenant;
        let id = R::ID_FIELD;
        let resource = R::AUTHORITY_KEY;
        let tenant_type = match self.tenant_kind {
            IdKind::BigInt => "pg_catalog.int8",
            IdKind::Uuid => "pg_catalog.uuid",
        };
        let native = match R::Id::KIND {
            Kind::Integer => "i64",
            Kind::Uuid => "uuid",
            _ => return Err(abort_with(422, "Invalid resource key")),
        };
        Ok(format!(
            r#"
            pg_catalog.current_setting('laravel_authority.xid',true)=pg_catalog.pg_current_xact_id_if_assigned()::text
            AND pg_catalog.current_setting('laravel_authority.scope',true)='{table}:{resource}'
            AND "{table}"."{column}"=nullif(pg_catalog.current_setting('laravel_authority.tenant',true),'')::{tenant_type}
            AND pg_catalog.current_setting('laravel_authority.boundary',true)='{prefix}'||"{table}"."{column}"::text
            AND EXISTS(SELECT 1 FROM public.authority_boundaries b
                WHERE b.boundary_key='{prefix}'||"{table}"."{column}"::text
                  AND b.policy_version::text=pg_catalog.current_setting('laravel_authority.version',true)
                  AND b.revision::text=pg_catalog.current_setting('laravel_authority.revision',true))
            AND EXISTS(SELECT 1 FROM public.authority_identity_lifecycle l
                JOIN public.authority_entity_types e USING(boundary_key,entity_type)
                WHERE l.boundary_key='{prefix}'||"{table}"."{column}"::text
                  AND l.entity_type=pg_catalog.current_setting('laravel_authority.actor_type',true)
                  AND l.entity_key=pg_catalog.current_setting('laravel_authority.actor_key',true)
                  AND l.generation::text=pg_catalog.current_setting('laravel_authority.generation',true)
                  AND l.state=1 AND e.actor AND e.principal
                  AND extract(epoch FROM pg_catalog.statement_timestamp()) <
                    nullif(pg_catalog.current_setting('laravel_authority.expires',true),'')::bigint)
            AND NOT EXISTS(SELECT 1 FROM public.authority_identity_lifecycle l
                WHERE l.boundary_key='{prefix}'||"{table}"."{column}"::text
                  AND l.entity_type='{resource}' AND l.entity_key='{native}:'||"{table}"."{id}"::text
                  AND l.state=3)
        "#
        ))
    }

    /// Inspect actual writer login and structural protection (no ownership,
    /// role memberships, BYPASSRLS, elevated role attributes or TRUNCATE).
    pub async fn inspect(&self, boundary: AuthorizationBoundary) -> laravel::Result<RlsStatus> {
        let conn = self.authority.connection(boundary)?.outside_transaction();
        Box::pin(conn.transaction(async |tx| self.status(tx).await)).await
    }

    async fn status(&self, tx: &mut AnyTransaction<'_>) -> laravel::Result<RlsStatus> {
        let table = self.table();
        let role = self.role.as_str();
        let tenant = self.tenant;
        let id = R::ID_FIELD;
        let tenant_type = match self.tenant_kind {
            IdKind::BigInt => "bigint",
            IdKind::Uuid => "uuid",
        };
        let id_type = match R::Id::KIND {
            Kind::Integer => "bigint",
            Kind::Uuid => "uuid",
            _ => return Err(abort_with(422, "Invalid RLS resource ID")),
        };
        tx.query("SELECT current_user::text AS runtime_role,
            (current_user::text=$1 AND current_user=session_user) AS expected_role,
            (c.relkind='r' AND NOT c.relispartition
             AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid)
             AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attname=$2
                AND a.attnotnull AND NOT a.attisdropped AND a.atttypid=pg_catalog.to_regtype($3))
             AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attname=$4
                AND a.attnotnull AND NOT a.attisdropped AND a.atttypid=pg_catalog.to_regtype($5))) AS table_shape,
            c.relrowsecurity AS enabled,c.relforcerowsecurity AS forced,(pg_catalog.row_security_active(c.oid) AND pg_catalog.current_setting('row_security')='on') AS active,
            (r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication
             AND c.relowner<>r.oid AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles m WHERE m.oid<>r.oid
                AND pg_catalog.pg_has_role(r.oid,m.oid,'MEMBER'))) AS restricted_role,
            NOT pg_catalog.has_table_privilege(c.oid,'TRUNCATE') AS no_truncate,
            NOT pg_catalog.has_table_privilege(c.oid,'TRIGGER') AS no_trigger,
            (pg_catalog.has_table_privilege('public.authority_boundaries','SELECT') AND NOT pg_catalog.has_table_privilege('public.authority_boundaries','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
             AND NOT pg_catalog.has_any_column_privilege('public.authority_boundaries','INSERT,UPDATE')
             AND pg_catalog.has_table_privilege('public.authority_entity_types','SELECT') AND NOT pg_catalog.has_table_privilege('public.authority_entity_types','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
             AND NOT pg_catalog.has_any_column_privilege('public.authority_entity_types','INSERT,UPDATE')
             AND pg_catalog.has_table_privilege('public.authority_identity_lifecycle','SELECT') AND NOT pg_catalog.has_table_privilege('public.authority_identity_lifecycle','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
             AND NOT pg_catalog.has_any_column_privilege('public.authority_identity_lifecycle','INSERT,UPDATE')) AS metadata_read_only,
            ((SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid)=2
             AND EXISTS(SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid AND p.polname='authority_tenant_gate'
                AND NOT p.polpermissive AND p.polcmd='*' AND p.polroles=ARRAY[0::oid] AND p.polqual IS NOT NULL AND p.polwithcheck IS NOT NULL
                AND pg_catalog.obj_description(p.oid,'pg_policy')='authority_rls_v1:'||pg_catalog.md5(p.polqual::text||':'||p.polwithcheck::text))
             AND EXISTS(SELECT 1 FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_roles target ON target.rolname=$1
                WHERE p.polrelid=c.oid AND p.polname='authority_runtime_access' AND p.polpermissive AND p.polcmd='*'
                AND p.polroles=ARRAY[target.oid] AND p.polqual IS NOT NULL AND p.polwithcheck IS NOT NULL
                AND pg_catalog.obj_description(p.oid,'pg_policy')='authority_rls_v1:'||pg_catalog.md5(p.polqual::text||':'||p.polwithcheck::text))) AS policy_layout
            FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.rolname=current_user
            WHERE c.oid=pg_catalog.to_regclass($6)")
.bind(db::Value::Text(Some(role.to_owned().into())))
            .bind(db::Value::Text(Some(tenant.to_owned().into())))
            .bind(db::Value::Text(Some(tenant_type.to_owned().into())))
            .bind(db::Value::Text(Some(id.to_owned().into())))
            .bind(db::Value::Text(Some(id_type.to_owned().into())))
            .bind(db::Value::Text(Some(table.as_str().to_owned().into())))
                        .select_one_as::<RlsStatus>().await?.ok_or_else(||abort_with(503,"RLS table unavailable"))
    }

    /// Bounded native ID page applying the ordinary compiled row policy
    /// in the same RLS transaction. No raw row/field values are returned.
    /// Ordinary VersionedPolicy::query remains outside ambient transactions.
    pub async fn authorized_ids<V>(
        &self,
        policy: &VersionedPolicy<R>,
        context: &AuthorizationContext,
        after: Option<ResourceId<R>>,
        limit: u64,
        verify: V,
    ) -> laravel::Result<Vec<R::Id>>
    where
        R::Id: db::Decode,
        V: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        if !std::sync::Arc::ptr_eq(&self.authority.registry, &policy.authority().registry)
            || self.authority.connection != policy.authority().connection
            || !(1..=1000).contains(&limit)
        {
            return Err(abort_with(422, "Invalid RLS row policy configuration"));
        }
        let plan = policy.bind(context)?;
        let conn = self.authority.connection(context.boundary())?;
        self.run(context, policy.version(), verify, async |tx| {
            let revision = current_revision(tx, context.boundary(), policy.version()).await?;
            let query = conn
                .table(R::TABLE)
                .filter(lower(&conn, plan.predicate()) & policy.fence(&conn, context, revision))
                .filter(after.map(|id| col(R::ID_FIELD).gt(value_expr(id.value().as_value()))))
                .select([R::ID_FIELD])
                .order_by(R::ID_FIELD)
                .limit(limit);
            execute_select(tx, &query.to_sql()?)
                .await?
                .iter()
                .map(|row| {
                    row.try_get::<R::Id>(R::ID_FIELD)
                        .map_err(|_| abort_with(503, "Invalid RLS resource ID"))
                })
                .collect()
        })
        .await
    }

    /// Trusted tenant transaction, not a row or field authorization permit.
    /// The host must apply its ordinary authorization checks separately.
    /// Context is local to this root transaction; raw callback SQL must
    /// never modify settings/roles, security facts or issue external effects.
    pub async fn run<T, V, F>(
        &self,
        context: &AuthorizationContext,
        version: i64,
        verify: V,
        work: F,
    ) -> laravel::Result<T>
    where
        V: AsyncFnOnce(&mut AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<T>,
    {
        self.authority.validate_context(context)?;
        let boundary = context.boundary();
        let connection = self.authority.connection(boundary)?;
        let actor = context.actor();
        let evidence = context
            .verification()
            .ok_or_else(|| abort_with(403, "Verified context required"))?;
        let tenant = match boundary.tenant() {
            Some(SecurityId::BigInt(v)) => v.to_string(),
            Some(SecurityId::Uuid(v)) => v.to_string(),
            None => return Err(abort_with(403, "Tenant required")),
        };
        Box::pin(connection.transaction(async |tx|{
            // Explicit root/READ COMMITTED verification before any callback.
            if tx.level()!=1{return Err(abort_with(409,"RLS requires root transaction"));}
            tx.query("SET LOCAL search_path=pg_catalog,public,pg_temp").statement().await?;
            // Keep policy/table DDL stable while a context is active.
            tx.query(AssertSqlSafe(format!("LOCK TABLE {} IN ACCESS SHARE MODE",self.table()))).statement().await?;
            if !self.status(tx).await?.safe(){return Err(abort_with(403,"Unsafe RLS runtime configuration"));}
            let revision=current_revision(tx,boundary,version).await?;
            require_live_context(tx,context).await?;
            if !verify(tx,context).await?{return Err(abort_with(403,"Actor not currently authorized"));}
            if current_revision(tx,boundary,version).await?!=revision{return Err(abort_with(409,"Authorization revision changed"));}
            require_live_context(tx,context).await?;
            let scope=format!("{}:{}",R::TABLE,R::AUTHORITY_KEY);
            let boundary_key=boundary.key();
            let version_text=version.to_string();
            let revision_text=revision.to_string();
            let actor_type=actor.entity_type();
            let actor_key=actor.id().key();
            let generation=evidence.generation().to_string();
            let expires=evidence.valid_until_unix().to_string();
            db::query!(tx,"SELECT pg_catalog.set_config('laravel_authority.xid',pg_catalog.pg_current_xact_id()::text,true),
                pg_catalog.set_config('laravel_authority.scope',{scope},true),
                pg_catalog.set_config('laravel_authority.boundary',{boundary_key},true),
                pg_catalog.set_config('laravel_authority.tenant',{tenant},true),
                pg_catalog.set_config('laravel_authority.version',{version_text},true),
                pg_catalog.set_config('laravel_authority.revision',{revision_text},true),
                pg_catalog.set_config('laravel_authority.actor_type',{actor_type},true),
                pg_catalog.set_config('laravel_authority.actor_key',{actor_key},true),
                pg_catalog.set_config('laravel_authority.generation',{generation},true),
                pg_catalog.set_config('laravel_authority.expires',{expires},true)").statement().await?;
            let result=Box::pin(work(tx)).await?;
            if current_revision(tx,boundary,version).await?!=revision{return Err(abort_with(409,"Authorization revision changed"));}
            require_live_context(tx,context).await?;
            Ok(result)
        })).await
    }
}
