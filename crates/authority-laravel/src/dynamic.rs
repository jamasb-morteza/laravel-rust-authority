//! Immutable published runtime manifests. One authoritative version,
//! one compiler, one audited revision transaction.
use crate::{
    ApprovalPolicy, ApprovalTicket, ApprovalUse, Authority, AuthorizedQuery, DelegationDepth,
    FactAdminAction, FactChangeResult, FieldRule, GrantId, GrantTerms, MetricOperation,
    MutationPatch, MutationPolicy, ProjectedRow, PublicationAdministration, RelationshipSubject,
    RoleId, StaticRelease, VersionedPolicy,
    approval::{self, Command},
    audit::AuditMeta,
    fields::project,
    grants::{RootGrant, issue_root},
    lower,
    metrics::measure,
    mutation::execute_select,
    rbac::{change_direct_permission, change_role_permission},
    relationships::change_dynamic_relationship,
    revision::{advance_policy_version, current_revision},
    value_expr,
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, DynamicManifest, DynamicPermissionSpec,
    DynamicResource, DynamicValue, EntityIdentity, Identifier, Kind, PermissionCatalog,
    PermissionEffect, Resource, ResourceId, SecurityId, TypedExpr, dynamic_permission_key,
};
use laravel::{
    abort_with,
    db::{self, col},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const MAX_RELEASE_MANIFESTS: usize = 128;
const MAX_RELEASE_BYTES: usize = 1_048_576;
const TABLE: &str = "authority_dynamic_schemas";

/// Validated source tied to the exact trusted Authority configuration.
/// Fields are private; publication cannot accept arbitrary raw SQL or an
/// unvalidated policy. No runtime permission decision is cached here.
pub struct PreparedDynamicManifest {
    authority: Authority,
    resource_type: &'static str,
    object_key: String,
    source: String,
    storage_contract: String,
    id_kind: i16,
    permissions: Vec<DynamicPermissionSpec>,
}
impl PreparedDynamicManifest {
    pub fn object_key(&self) -> &str {
        &self.object_key
    }
    pub const fn resource_type(&self) -> &'static str {
        self.resource_type
    }
    /// Trusted reviewer access to the exact validated candidate source.
    /// Never expose policy logic to untrusted request callers.
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn storage_contract(&self) -> &str {
        &self.storage_contract
    }
}

/// A permission that will retain its exact identity and all attached facts.
#[derive(Debug, Clone, db::FromRow)]
pub struct RetainedPermission {
    pub id: i64,
    pub resource_type: String,
    pub permission_key: String,
    pub role_permissions: i64,
    pub direct_permissions: i64,
    pub relationships: i64,
    pub grants: i64,
}

/// Opaque, revision-fenced preview of the exact snapshot to publish.
/// No mutable manifest or permission mapping is exposed to the caller.
pub struct RetentionPreview {
    authority: Authority,
    boundary: AuthorizationBoundary,
    expected: i64,
    version: i64,
    revision: i64,
    manifests: Vec<PreparedDynamicManifest>,
    permissions: Vec<RetainedPermission>,
}
impl RetentionPreview {
    pub fn boundary(&self) -> AuthorizationBoundary {
        self.boundary
    }
    pub fn current_version(&self) -> i64 {
        self.expected
    }
    pub fn next_version(&self) -> i64 {
        self.version
    }
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn permissions(&self) -> &[RetainedPermission] {
        &self.permissions
    }
    /// Read-only candidate snapshot for an independently authorized reviewer.
    pub fn manifests(&self) -> &[PreparedDynamicManifest] {
        &self.manifests
    }
}

/// Exact complete snapshot, with explicit reset or retention semantics.
pub enum DynamicSnapshot<'a> {
    Replace {
        version: i64,
        manifests: &'a [PreparedDynamicManifest],
        reset_permissions: bool,
    },
    Retain(&'a RetentionPreview),
}
pub struct DynamicRelease<'a> {
    pub artifact_sha256: [u8; 32],
    pub snapshot: DynamicSnapshot<'a>,
}

#[derive(Clone, Copy)]
enum PublicationMode {
    Empty,
    Reset,
    Retain(i64),
}

/// Trusted administrative publication and historical inspection interface.
/// Host must authorize schema changes before using it.
pub struct DynamicSchemaRegistry {
    authority: Authority,
    #[cfg(feature = "distributed-cache")]
    manifest_cache: Option<crate::ManifestCacheConfig>,
}
impl DynamicSchemaRegistry {
    pub(crate) fn new(authority: Authority) -> Self {
        Self {
            authority,
            #[cfg(feature = "distributed-cache")]
            manifest_cache: None,
        }
    }

    /// Optional shared native cache. Only immutable source is cached;
    /// the current version/digest always comes from the writer.
    #[cfg(feature = "distributed-cache")]
    pub fn with_manifest_cache(mut self, cache: crate::ManifestCacheConfig) -> Self {
        self.manifest_cache = Some(cache);
        self
    }

    async fn load_manifest<R: DynamicResource>(
        &self,
        connection: &db::AnyConnection,
        boundary: AuthorizationBoundary,
        object: &str,
    ) -> laravel::Result<StoredManifest> {
        let boundary_key = boundary.key();
        let resource_type = R::AUTHORITY_KEY;
        #[cfg(feature = "distributed-cache")]
        if let Some(cache) = &self.manifest_cache {
            #[derive(db::FromRow)]
            struct Header {
                policy_version: i64,
                storage_contract: String,
                digest: String,
            }
            // The immutable authoritative manifest digest is read from the
            // writer, never from Redis. No stale cache-only access path.
            let header=measure(self.authority.metrics(),MetricOperation::ManifestWriterSql,db::query!(connection,"SELECT m.policy_version,m.storage_contract,
                encode(sha256(convert_to(m.source,'UTF8')),'hex') AS digest
                FROM authority_dynamic_schemas m JOIN authority_boundaries b
                ON b.boundary_key=m.boundary_key AND b.policy_version=m.policy_version
                WHERE m.boundary_key={boundary_key} AND m.resource_type={resource_type} AND m.object_key={object}")
                .use_write_connection().select_one_as::<Header>()).await?
                .ok_or_else(||abort_with(404,"Published dynamic schema unavailable"))?;
            if header.storage_contract != storage_contract::<R>() {
                return Err(abort_with(503, "Dynamic backing contract changed"));
            }
            let version = header.policy_version;
            let key = cache.key(
                &boundary_key,
                resource_type,
                object,
                version,
                &header.digest,
            );
            let source=cache.read_through(&key,&header.digest,self.authority.metrics(),async || {
                let source=measure(self.authority.metrics(),MetricOperation::ManifestWriterSql,db::query!(connection,"SELECT m.source FROM authority_dynamic_schemas m
                    JOIN authority_boundaries b ON b.boundary_key=m.boundary_key AND b.policy_version=m.policy_version
                    WHERE m.boundary_key={boundary_key} AND m.resource_type={resource_type}
                    AND m.object_key={object} AND m.policy_version={version}")
                    .use_write_connection().scalar::<String>()).await?
                    .ok_or_else(||abort_with(503,"Published dynamic schema changed"))?;
                if !crate::manifest_cache::matches_digest(&source,&header.digest) {
                    return Err(abort_with(503,"Published manifest digest changed"));
                }
                Ok(source)
            }).await?;
            return Ok(StoredManifest {
                policy_version: version,
                source,
                storage_contract: header.storage_contract,
            });
        }
        measure(self.authority.metrics(),MetricOperation::ManifestWriterSql,db::query!(connection,"SELECT m.policy_version,m.source,m.storage_contract FROM authority_dynamic_schemas m
            JOIN authority_boundaries b ON b.boundary_key=m.boundary_key AND b.policy_version=m.policy_version
            WHERE m.boundary_key={boundary_key} AND m.resource_type={resource_type} AND m.object_key={object}")
            .use_write_connection().select_one_as::<StoredManifest>()).await?
            .ok_or_else(||abort_with(404,"Published dynamic schema unavailable"))
    }

    /// Parse and validate every rule against the declared backing resource.
    /// Diagnostics expose codes/locations but never source text or values.
    pub fn prepare<R: DynamicResource>(
        &self,
        source: &str,
    ) -> laravel::Result<PreparedDynamicManifest> {
        self.authority.validate_resource::<R>()?;
        let manifest =
            DynamicManifest::parse(source).map_err(|e| abort_with(422, e.to_string()))?;
        manifest
            .schema::<R>(1, self.authority.registry())
            .map_err(|e| abort_with(422, e.to_string()))?;
        Ok(PreparedDynamicManifest {
            authority: self.authority.clone(),
            resource_type: R::AUTHORITY_KEY,
            object_key: manifest.object_key().to_owned(),
            source: source.to_owned(),
            permissions: manifest.permissions().to_vec(),
            storage_contract: storage_contract::<R>(),
            id_kind: match R::Id::KIND {
                Kind::Integer => 1,
                Kind::Uuid => 2,
                _ => return Err(abort_with(422, "Unsupported dynamic ID kind")),
            },
        })
    }

    /// Atomically publish the complete dynamic snapshot at a new boundary
    /// policy version. Omitted logical objects have no executable policy in
    /// the new release. Supply all desired manifests, including unchanged
    /// ones. Empty snapshot explicitly removes all dynamic objects.
    ///
    /// Expected version prevents lost updates; rollback means re-publication
    /// under a new version. Static policies must also use the new release.
    pub async fn publish(
        &self,
        boundary: AuthorizationBoundary,
        expected: i64,
        version: i64,
        manifests: &[PreparedDynamicManifest],
    ) -> laravel::Result<()> {
        self.publish_inner(
            boundary,
            expected,
            version,
            manifests,
            PublicationMode::Empty,
        )
        .await
    }

    /// Explicitly replace a permission-enabled release. All previous
    /// dynamic Allows AND Denies become inactive. This requires a trusted
    /// administrative decision; never use automatically as error recovery.
    /// No implicit copying of facts, even if a manifest is unchanged.
    pub async fn publish_reset_permissions(
        &self,
        boundary: AuthorizationBoundary,
        expected: i64,
        version: i64,
        manifests: &[PreparedDynamicManifest],
    ) -> laravel::Result<()> {
        self.publish_inner(
            boundary,
            expected,
            version,
            manifests,
            PublicationMode::Reset,
        )
        .await
    }

    /// Trusted read-only impact preview. Every current permission-bearing
    /// object must have an exact unchanged source and backing contract in
    /// the proposed complete snapshot. New objects may be added. No
    /// implicit reset or cross-object mapping. Counts include inactive grants.
    pub async fn preview_retention(
        &self,
        boundary: AuthorizationBoundary,
        expected: i64,
        version: i64,
        manifests: Vec<PreparedDynamicManifest>,
    ) -> laravel::Result<RetentionPreview> {
        self.validate_release(expected, version, &manifests)?;
        let connection = self.authority.connection(boundary)?;
        let key = boundary.key();
        let (revision, permissions) = Box::pin(connection.transaction(async |tx| {
            current_revision(tx, boundary, expected).await?;
            let revision = db::query!(
                tx,
                "SELECT revision FROM authority_boundaries
                WHERE boundary_key={key} AND policy_version={expected} FOR SHARE"
            )
            .scalar::<i64>()
            .await?
            .ok_or_else(|| abort_with(409, "Retention preview version conflict"))?;
            let permissions = retention_permissions(tx, boundary, expected, &manifests).await?;
            Ok((revision, permissions))
        }))
        .await?;
        Ok(RetentionPreview {
            authority: self.authority.clone(),
            boundary,
            expected,
            version,
            revision,
            manifests,
            permissions,
        })
    }

    /// Consume an exact preview, requiring that no intervening fact or
    /// release mutation committed. Atomically re-key retained permission
    /// definitions without changing their IDs, facts or validity windows.
    pub async fn publish_retained(&self, preview: RetentionPreview) -> laravel::Result<()> {
        if !Arc::ptr_eq(&self.authority.registry, &preview.authority.registry)
            || self.authority.connection != preview.authority.connection
        {
            return Err(abort_with(422, "Retention preview configuration mismatch"));
        }
        self.publish_inner(
            preview.boundary,
            preview.expected,
            preview.version,
            &preview.manifests,
            PublicationMode::Retain(preview.revision),
        )
        .await
    }

    fn validate_release(
        &self,
        expected: i64,
        version: i64,
        manifests: &[PreparedDynamicManifest],
    ) -> laravel::Result<()> {
        if expected <= 0 || version <= expected || manifests.len() > MAX_RELEASE_MANIFESTS {
            return Err(abort_with(422, "Invalid dynamic schema release"));
        }
        let mut bytes = 0_usize;
        let mut keys = BTreeSet::new();
        let mut contracts = BTreeMap::new();
        for m in manifests {
            bytes = bytes.saturating_add(m.source.len());
            if bytes > MAX_RELEASE_BYTES
                || !keys.insert((m.resource_type, m.object_key.as_str()))
                || contracts
                    .insert(m.resource_type, m.storage_contract.as_str())
                    .is_some_and(|prior| prior != m.storage_contract)
                || !Arc::ptr_eq(&self.authority.registry, &m.authority.registry)
                || self.authority.connection != m.authority.connection
            {
                return Err(abort_with(422, "Invalid or duplicate prepared manifest"));
            }
        }
        Ok(())
    }

    async fn publish_inner(
        &self,
        boundary: AuthorizationBoundary,
        expected: i64,
        version: i64,
        manifests: &[PreparedDynamicManifest],
        mode: PublicationMode,
    ) -> laravel::Result<()> {
        self.publish_checked(
            boundary,
            expected,
            version,
            manifests,
            mode,
            AuditMeta::maintenance("dynamic_schemas_published"),
            async |_, _| Ok(()),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_checked<F>(
        &self,
        boundary: AuthorizationBoundary,
        expected: i64,
        version: i64,
        manifests: &[PreparedDynamicManifest],
        mode: PublicationMode,
        meta: AuditMeta,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut db::AnyTransaction<'_>, i64) -> laravel::Result<()>,
    {
        self.validate_release(expected, version, manifests)?;
        let boundary_key = boundary.key();
        self.authority.revisions().mutate_recorded(boundary,meta,async |tx| {
            let revision=current_revision(tx,boundary,expected).await?;
            verify(tx,revision).await?;
            let active_prefix=format!("dynamic.v{expected}.%");
            let mut retained=BTreeMap::new();
            match mode {
                PublicationMode::Empty=>{
                    let active=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_permissions
                        WHERE boundary_key={boundary_key} AND permission_key LIKE {active_prefix})").scalar::<bool>().await?;
                    if active!=Some(false) {
                        return Err(abort_with(409,"Replacing a dynamic permission release requires explicit reset or retention"));
                    }
                },
                PublicationMode::Reset=>{},
                PublicationMode::Retain(reviewed_revision)=>{
                    if revision.checked_sub(1)!=Some(reviewed_revision) {
                        return Err(abort_with(409,"Retention preview is stale"));
                    }
                    for row in retention_permissions(tx,boundary,expected,manifests).await? {
                        retained.insert((row.resource_type,row.permission_key),row.id);
                    }
                },
            }
            advance_policy_version(tx,boundary,Some(expected),version).await?;
            for m in manifests {
                let resource_type=m.resource_type;let object_key=m.object_key.as_str();let source=m.source.as_str();let contract=m.storage_contract.as_str();let id_kind=m.id_kind;
                let registered=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_entity_types
                    WHERE boundary_key={boundary_key} AND entity_type={resource_type}
                      AND id_kind={id_kind} AND resource)").scalar::<bool>().await?;
                if registered!=Some(true) {return Err(abort_with(403,"Dynamic resource not registered in boundary"));}

                db::query!(tx,"INSERT INTO authority_dynamic_schemas(boundary_key,resource_type,object_key,policy_version,published_revision,source,storage_contract)
                    VALUES ({boundary_key},{resource_type},{object_key},{version},{revision},{source},{contract})").insert().await?;
                for spec in &m.permissions {
                    let permission_key=dynamic_permission_key(version,object_key,&spec.ability)
                        .map_err(|_|abort_with(422,"Invalid logical permission key"))?;
                    let old_key=dynamic_permission_key(expected,object_key,&spec.ability)
                        .map_err(|_|abort_with(422,"Invalid logical permission key"))?;
                    if let Some(id)=retained.remove(&(resource_type.to_owned(),old_key.clone())) {
                        let changed=db::query!(tx,"UPDATE authority_permissions SET permission_key={permission_key}
                            WHERE boundary_key={boundary_key} AND id={id} AND resource_key={resource_type}
                            AND permission_key={old_key} AND resource_id_kind={id_kind}").update().await?;
                        if changed!=1 {return Err(abort_with(409,"Retained permission changed"));}
                    }else{
                        db::query!(tx,"INSERT INTO authority_permissions(boundary_key,resource_key,resource_id_kind,permission_key)
                            VALUES ({boundary_key},{resource_type},{id_kind},{permission_key})").insert().await?;
                    }
                }

            }
            if !retained.is_empty(){return Err(abort_with(409,"Incomplete retention mapping"));}
            Ok(())
        }).await
    }

    fn guarded_snapshot<'a, A: Resource>(
        &self,
        admin: &PublicationAdministration<A>,
        boundary: AuthorizationBoundary,
        target: ResourceId<A>,
        release: &DynamicRelease<'a>,
    ) -> laravel::Result<(i64, &'a [PreparedDynamicManifest], PublicationMode, Command)> {
        if !Arc::ptr_eq(&self.authority.registry, &admin.policy.authority().registry)
            || self.authority.connection != admin.policy.authority().connection
        {
            return Err(abort_with(422, "Publication configuration mismatch"));
        }
        let expected = admin.version();
        let (version, manifests, mode) = match &release.snapshot {
            DynamicSnapshot::Replace {
                version,
                manifests,
                reset_permissions,
            } => (
                *version,
                *manifests,
                if *reset_permissions {
                    PublicationMode::Reset
                } else {
                    PublicationMode::Empty
                },
            ),
            DynamicSnapshot::Retain(preview) => {
                if preview.boundary != boundary
                    || preview.expected != expected
                    || !Arc::ptr_eq(&self.authority.registry, &preview.authority.registry)
                    || self.authority.connection != preview.authority.connection
                {
                    return Err(abort_with(422, "Retention preview configuration mismatch"));
                }
                (
                    preview.version,
                    preview.manifests.as_slice(),
                    PublicationMode::Retain(preview.revision),
                )
            }
        };
        self.validate_release(expected, version, manifests)?;
        let mut command = admin.command(
            "dynamic_publication",
            target,
            StaticRelease {
                version,
                artifact_sha256: release.artifact_sha256,
            },
        )?;
        match mode {
            PublicationMode::Empty => command.push("empty"),
            PublicationMode::Reset => command.push("reset"),
            PublicationMode::Retain(revision) => {
                command.push("retain");
                command.integer(revision);
            }
        }
        command.integer(manifests.len() as i64);
        for m in manifests {
            command.push(m.resource_type);
            command.push(&m.object_key);
            command.push(&m.source);
            command.push(&m.storage_contract);
            command.integer(i64::from(m.id_kind));
        }
        Ok((version, manifests, mode, command))
    }

    /// Issue only for the exact prepared snapshot and deployment artifact.
    /// The verifier must review the release (including permission reset or
    /// retention), current membership and independent actual actors.
    // Keep all security inputs explicit at the transaction boundary.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_release<A: Resource, F>(
        &self,
        admin: &PublicationAdministration<A>,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        target: ResourceId<A>,
        release: &DynamicRelease<'_>,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            &DynamicRelease<'_>,
        ) -> laravel::Result<bool>,
    {
        let (_, _, mode, command) =
            self.guarded_snapshot(admin, requester.boundary(), target, release)?;
        admin
            .approve_command(
                requester,
                approver,
                target,
                &command,
                ttl,
                async |tx, revision| {
                    if matches!(mode,PublicationMode::Retain(r) if r!=revision) {
                        return Err(abort_with(409, "Retention preview is stale"));
                    }
                    verify(tx, requester, approver, target, release).await
                },
            )
            .await
    }

    pub async fn publish_approved<A: Resource, F>(
        &self,
        admin: &PublicationAdministration<A>,
        requester: &AuthorizationContext,
        target: ResourceId<A>,
        release: &DynamicRelease<'_>,
        ticket: ApprovalUse,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            &DynamicRelease<'_>,
        ) -> laravel::Result<bool>,
    {
        self.authority.validate_context(requester)?;
        let boundary = requester.boundary();
        let (version, manifests, mode, command) =
            self.guarded_snapshot(admin, boundary, target, release)?;
        self.publish_checked(
            boundary,
            admin.version(),
            version,
            manifests,
            mode,
            AuditMeta::guarded(
                "dynamic_schemas_published",
                requester.actor(),
                Some((A::AUTHORITY_KEY, target.value().revision_key())),
            ),
            async |tx, revision| {
                admin
                    .consume_command(
                        tx,
                        requester,
                        target,
                        ticket,
                        &command,
                        revision,
                        async |tx| verify(tx, requester, &ticket.approver, target, release).await,
                    )
                    .await
            },
        )
        .await
    }

    /// Trusted historical inspection. Never return this source to an
    /// unauthorized client; it contains the application's policy logic.
    pub async fn source_at<R: DynamicResource>(
        &self,
        boundary: AuthorizationBoundary,
        version: i64,
        object: &str,
    ) -> laravel::Result<Option<String>> {
        self.authority.validate_resource::<R>()?;
        validate_object(object)?;
        if version <= 0 {
            return Err(abort_with(422, "Invalid policy version"));
        }
        let connection = self.authority.connection(boundary)?.outside_transaction();
        connection
            .table(TABLE)
            .filter(col("boundary_key").eq(boundary.key()))
            .filter(col("resource_type").eq(R::AUTHORITY_KEY))
            .filter(col("object_key").eq(object))
            .filter(col("policy_version").eq(version))
            .use_write_connection()
            .select(["source"])
            .first::<String>()
            .await
    }

    /// Load only the authoritative current release on the writer. Re-parse
    /// and revalidate using the local trusted Resource/ability contract.
    /// Old loaded policies and previously returned scopes remain version-
    /// fenced even if publication races with this load.
    pub async fn load<R: DynamicResource>(
        &self,
        boundary: AuthorizationBoundary,
        object: &str,
        ability: &str,
        capacity: usize,
    ) -> laravel::Result<DynamicPolicy<R>> {
        measure(
            self.authority.metrics(),
            MetricOperation::ManifestLoad,
            Box::pin(async {
                self.authority.validate_resource::<R>()?;
                validate_object(object)?;
                let connection = self.authority.connection(boundary)?.outside_transaction();
                let boundary_key = boundary.key();
                let resource_type = R::AUTHORITY_KEY;
                let row = self
                    .load_manifest::<R>(&connection, boundary, object)
                    .await?;
                if row.storage_contract != storage_contract::<R>() {
                    return Err(abort_with(503, "Dynamic backing contract changed"));
                }
                let manifest = DynamicManifest::parse(&row.source)
                    .map_err(|_| abort_with(503, "Stored manifest invalid"))?;
                if manifest.object_key() != object {
                    return Err(abort_with(503, "Stored object mismatch"));
                }
                let logical_ability = ability;
                let (ability, rules) = manifest
                    .compile::<R>(
                        row.policy_version,
                        self.authority.registry(),
                        logical_ability,
                    )
                    .map_err(|_| abort_with(422, "Invalid published schema or ability mapping"))?;
                let discriminator = R::FIELDS
                    .iter()
                    .find(|f| f.name == manifest.discriminator())
                    .ok_or_else(|| abort_with(503, "Invalid stored discriminator"))?
                    .name;
                let spec = manifest
                    .permissions()
                    .iter()
                    .find(|p| p.ability == logical_ability);
                let (inner, permission) = if let Some(spec) = spec {
                    let permission_key =
                        dynamic_permission_key(row.policy_version, object, logical_ability)
                            .map_err(|_| abort_with(503, "Invalid logical permission key"))?;
                    let id = measure(
                        self.authority.metrics(),
                        MetricOperation::ManifestWriterSql,
                        db::query!(
                            connection,
                            "SELECT id FROM authority_permissions
                WHERE boundary_key={boundary_key} AND resource_key={resource_type}
                  AND permission_key={permission_key}"
                        )
                        .use_write_connection()
                        .scalar::<i64>(),
                    )
                    .await?
                    .ok_or_else(|| abort_with(503, "Dynamic permission catalog unavailable"))?;
                    let catalog = PermissionCatalog::<R>::for_dynamic_object(
                        ability,
                        row.policy_version,
                        object,
                        logical_ability,
                        spec.relationships.then_some(id),
                        spec.grants,
                    )
                    .map_err(|_| abort_with(503, "Invalid dynamic permission catalog"))?;
                    let policy = VersionedPolicy::with_dynamic_permissions(
                        self.authority.clone(),
                        row.policy_version,
                        ability,
                        rules,
                        catalog,
                        capacity,
                    )?;
                    (
                        policy,
                        Some(DynamicPermission {
                            id,
                            relationships: spec.relationships,
                            grants: spec.grants,
                        }),
                    )
                } else {
                    (
                        VersionedPolicy::new(
                            self.authority.clone(),
                            row.policy_version,
                            ability,
                            rules,
                            capacity,
                        )?,
                        None,
                    )
                };
                let mut read_fields = BTreeMap::new();
                let mut write_fields = BTreeMap::new();
                for field in manifest
                    .compile_fields::<R>(
                        row.policy_version,
                        self.authority.registry(),
                        logical_ability,
                    )
                    .map_err(|_| abort_with(422, "Invalid published field rules"))?
                {
                    let read = FieldRule::from_column(field.column, field.kind, field.read)?;
                    read.validate(&inner)?;
                    read_fields.insert(field.name.clone(), read);
                    if !field.write.is_empty() {
                        let write = FieldRule::from_column(field.column, field.kind, field.write)?;
                        write.validate(&inner)?;
                        write_fields.insert(field.name, write);
                    }
                }
                Ok(DynamicPolicy {
                    inner,
                    boundary,
                    object: object.to_owned(),
                    logical_ability: logical_ability.to_owned(),
                    discriminator,
                    permission,
                    read_fields,
                    write_fields,
                })
            }),
        )
        .await
    }
}
// Exact snapshot validation; no syntactic or semantic equivalence guessing.
async fn retention_permissions(
    tx: &mut db::AnyTransaction<'_>,
    boundary: AuthorizationBoundary,
    expected: i64,
    manifests: &[PreparedDynamicManifest],
) -> laravel::Result<Vec<RetainedPermission>> {
    let key = boundary.key();
    let prefix = format!("dynamic.v{expected}.%");
    let active=db::query!(tx,"SELECT p.id,p.resource_key AS resource_type,p.permission_key,
        (SELECT count(*) FROM authority_role_permissions r WHERE r.boundary_key=p.boundary_key AND r.permission_id=p.id) AS role_permissions,
        (SELECT count(*) FROM authority_principal_permissions r WHERE r.boundary_key=p.boundary_key AND r.permission_id=p.id) AS direct_permissions,
        (SELECT count(*) FROM authority_relationship_tuples r WHERE r.boundary_key=p.boundary_key AND r.object_type=p.resource_key AND r.relation_key='dynamic-'||p.id::text) AS relationships,
        (SELECT count(*) FROM authority_resource_grants g WHERE g.boundary_key=p.boundary_key AND g.permission_id=p.id) AS grants
        FROM authority_permissions p WHERE p.boundary_key={key} AND p.permission_key LIKE {prefix}
        ORDER BY p.resource_key,p.permission_key").select_as::<RetainedPermission>().await?;
    let mut unmatched = active
        .iter()
        .map(|p| (p.resource_type.clone(), p.permission_key.clone()))
        .collect::<BTreeSet<_>>();
    for m in manifests {
        let resource_type = m.resource_type;
        let object = m.object_key.as_str();
        let mut matched = false;
        for spec in &m.permissions {
            let old_key = dynamic_permission_key(expected, object, &spec.ability)
                .map_err(|_| abort_with(422, "Invalid logical permission key"))?;
            matched |= unmatched.remove(&(resource_type.to_owned(), old_key));
        }
        if matched {
            let old=db::query!(tx,"SELECT policy_version,source,storage_contract FROM authority_dynamic_schemas
                WHERE boundary_key={key} AND policy_version={expected} AND resource_type={resource_type} AND object_key={object}")
                .select_one_as::<StoredManifest>().await?
                .ok_or_else(||abort_with(409,"Retained manifest missing"))?;
            if old.source != m.source || old.storage_contract != m.storage_contract {
                return Err(abort_with(
                    409,
                    "Retention requires an unchanged permission-bearing manifest",
                ));
            }
            // Detect incomplete/inconsistent catalog before publication.
            for spec in &m.permissions {
                let old_key = dynamic_permission_key(expected, object, &spec.ability)
                    .map_err(|_| abort_with(422, "Invalid logical permission key"))?;
                if !active
                    .iter()
                    .any(|p| p.resource_type == resource_type && p.permission_key == old_key)
                {
                    return Err(abort_with(409, "Retained manifest catalog incomplete"));
                }
            }
        }
    }
    if !unmatched.is_empty() {
        return Err(abort_with(
            409,
            "Retention cannot omit current permission definitions",
        ));
    }
    Ok(active)
}

#[derive(db::FromRow)]
struct StoredManifest {
    policy_version: i64,
    source: String,
    storage_contract: String,
}

// Deterministic contract from validated, delimiter-safe identifiers. Store
// the full contract instead of relying on a non-cryptographic fingerprint.
// Host must increment CONTRACT_VERSION for changed ability-slot semantics.
fn storage_contract<R: DynamicResource>() -> String {
    fn kind(kind: Kind) -> &'static str {
        match kind {
            Kind::Integer => "integer",
            Kind::Boolean => "boolean",
            Kind::Uuid => "uuid",
            Kind::Text => "text",
        }
    }
    let mut fields = R::FIELDS.to_vec();
    fields.sort_unstable_by_key(|f| f.name);
    let mut contract = format!(
        "manifest2|{}|{}|{}|{}|{}|{}|{}|{}",
        R::CONTRACT_VERSION,
        R::OBJECT_DISCRIMINATOR,
        R::AUTHORITY_KEY,
        R::TABLE,
        R::ID_FIELD,
        kind(R::Id::KIND),
        R::TENANT_FIELD.unwrap_or("-"),
        R::TENANT_KIND.map(kind).unwrap_or("-")
    );
    for field in fields {
        contract.push('|');
        contract.push_str(field.name);
        contract.push(':');
        contract.push_str(kind(field.kind));
    }
    contract
}

fn validate_object(object: &str) -> laravel::Result<()> {
    if object.len() > 63
        || !object
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
        || !object
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(abort_with(422, "Invalid logical object key"));
    }
    Ok(())
}

/// Read-only policy for one boundary, logical object and ability.
/// It cannot execute for a different boundary even at the same version.
pub struct DynamicPolicy<R: Resource> {
    inner: VersionedPolicy<R>,
    boundary: AuthorizationBoundary,
    object: String,
    logical_ability: String,
    discriminator: &'static str,
    permission: Option<DynamicPermission>,
    read_fields: BTreeMap<String, FieldRule<R>>,
    write_fields: BTreeMap<String, FieldRule<R>>,
}
#[derive(Clone, Copy)]
struct DynamicPermission {
    id: i64,
    relationships: bool,
    grants: bool,
}
impl<R: Resource> DynamicPolicy<R> {
    pub async fn query(
        &self,
        context: &AuthorizationContext,
    ) -> laravel::Result<AuthorizedQuery<R>> {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        self.inner.query(context).await
    }

    /// Trusted current-object diagnostics, never expose raw values or
    /// details about another logical object or boundary.
    pub async fn inspect_many(
        &self,
        context: &AuthorizationContext,
        ids: &[ResourceId<R>],
    ) -> laravel::Result<Vec<crate::InspectionRow<R::Id>>>
    where
        R::Id: db::Decode,
    {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        crate::inspector::inspect(
            &self.inner,
            context,
            ids,
            None,
            Some((self.discriminator, &self.object)),
        )
        .await
        .map(|rows| {
            rows.into_iter()
                .map(|r| crate::InspectionRow {
                    id: r.id,
                    report: r.current,
                })
                .collect()
        })
    }

    /// Simulate proposed rules for this one logical ability against
    /// current facts. The selected permission mapping must not change.
    /// This is not a preview of reset/retention publication.
    pub async fn simulate_manifest(
        &self,
        context: &AuthorizationContext,
        ids: &[ResourceId<R>],
        source: &str,
    ) -> laravel::Result<crate::PolicyImpact<R::Id>>
    where
        R: DynamicResource,
        R::Id: db::Decode,
    {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        let candidate = self.operator_candidate(context, source)?;
        let rows = crate::inspector::inspect(
            &self.inner,
            context,
            ids,
            Some(&candidate),
            Some((self.discriminator, &self.object)),
        )
        .await?;
        Ok(crate::inspector::summarize(rows))
    }

    pub(crate) fn operator_policy(&self) -> &VersionedPolicy<R> {
        &self.inner
    }

    pub(crate) fn operator_scope(&self) -> (AuthorizationBoundary, &'static str, &str) {
        (self.boundary, self.discriminator, &self.object)
    }

    pub(crate) fn operator_candidate(
        &self,
        context: &AuthorizationContext,
        source: &str,
    ) -> laravel::Result<authority_core::Plan<R>>
    where
        R: DynamicResource,
    {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        let manifest =
            DynamicManifest::parse(source).map_err(|e| abort_with(422, e.to_string()))?;
        if manifest.object_key() != self.object || manifest.discriminator() != self.discriminator {
            return Err(abort_with(422, "Candidate object mismatch"));
        }
        let spec = manifest
            .permissions()
            .iter()
            .find(|p| p.ability == self.logical_ability);
        if spec.map(|p| (p.relationships, p.grants))
            != self.permission.map(|p| (p.relationships, p.grants))
        {
            return Err(abort_with(422, "Candidate changes permission mapping"));
        }
        let registry = self.inner.authority().registry();
        manifest
            .schema::<R>(self.version(), registry)
            .map_err(|e| abort_with(422, e.to_string()))?;
        let (ability, rules) = manifest
            .compile::<R>(self.version(), registry, &self.logical_ability)
            .map_err(|e| abort_with(422, e.to_string()))?;
        if ability != self.inner.ability() {
            return Err(abort_with(422, "Candidate changes ability slot"));
        }
        self.inner.bind_candidate(context, rules)
    }

    /// Search uses logical field names from the current published manifest.
    pub async fn search(
        &self,
        context: &AuthorizationContext,
        request: &crate::SearchRequest,
    ) -> laravel::Result<crate::FieldSearch<'_, R>> {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        crate::FieldSearch::new(&self.inner, &self.read_fields, context, request).await
    }

    fn selected_fields(&self, names: &[&str]) -> laravel::Result<BTreeMap<String, &FieldRule<R>>> {
        if names.is_empty() || names.len() > 64 {
            return Err(abort_with(422, "Invalid field selection"));
        }
        let mut selected = BTreeMap::new();
        for name in names {
            let rule = self
                .read_fields
                .get(*name)
                .ok_or_else(|| abort_with(422, "Unknown logical field"))?;
            if selected.insert((*name).to_owned(), rule).is_some() {
                return Err(abort_with(422, "Duplicate logical field"));
            }
        }
        Ok(selected)
    }

    /// Logical field names only. A declared field without a Read rule is hidden.
    pub async fn read_fields(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        names: &[&str],
    ) -> laravel::Result<Option<ProjectedRow<R::Id>>>
    where
        R::Id: db::Decode,
    {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        let selected = self.selected_fields(names)?;
        Ok(project(&self.inner, context, &selected, Some(id), None, 1)
            .await?
            .pop())
    }
    pub async fn page_fields(
        &self,
        context: &AuthorizationContext,
        after: Option<ResourceId<R>>,
        limit: u64,
        names: &[&str],
    ) -> laravel::Result<Vec<ProjectedRow<R::Id>>>
    where
        R::Id: db::Decode,
    {
        if context.boundary() != self.boundary {
            return Err(abort_with(403, "Dynamic policy boundary mismatch"));
        }
        let selected = self.selected_fields(names)?;
        project(&self.inner, context, &selected, None, after, limit).await
    }

    /// Choose a bounded trusted set of logical writable fields. All fields
    /// must have declared Write rules for this logical ability. The dynamic
    /// object discriminator is enforced again on the stored state.
    pub fn into_mutation(mut self, names: &[&str]) -> laravel::Result<DynamicFieldMutation<R>> {
        if names.is_empty() || names.len() > 64 {
            return Err(abort_with(422, "Invalid dynamic writable field set"));
        }
        let mut mapping = BTreeMap::new();
        let mut rules = Vec::new();
        for name in names {
            let rule = self
                .write_fields
                .remove(*name)
                .ok_or_else(|| abort_with(403, "Logical field has no write rules"))?;
            mapping.insert((*name).to_owned(), (rule.column, rule.kind));
            rules.push(rule);
        }
        let writable = rules.iter().map(|rule| rule.column).collect::<Vec<_>>();
        let policy = MutationPolicy::new(self.inner, &writable, TypedExpr::always())?
            .with_field_rules(rules)?;
        Ok(DynamicFieldMutation {
            policy,
            boundary: self.boundary,
            mapping,
        })
    }

    pub fn object_key(&self) -> &str {
        &self.object
    }
    pub fn logical_ability(&self) -> &str {
        &self.logical_ability
    }
    pub fn version(&self) -> i64 {
        self.inner.version()
    }

    /// Trusted maintenance only. Every fact change requires the exact
    /// loaded release, object and ability. No arbitrary permission key.
    pub async fn change_role_permission(&self, role: RoleId, grant: bool) -> laravel::Result<()> {
        self.maintain(DynamicFactChange::RolePermission { role, grant })
            .await
            .map(|_| ())
    }

    pub async fn change_direct_permission(
        &self,
        principal: EntityIdentity,
        effect: Option<PermissionEffect>,
    ) -> laravel::Result<()> {
        self.maintain(DynamicFactChange::DirectPermission { principal, effect })
            .await
            .map(|_| ())
    }

    pub async fn change_relationship(
        &self,
        target: ResourceId<R>,
        subject: RelationshipSubject,
        grant: bool,
    ) -> laravel::Result<()> {
        self.maintain(DynamicFactChange::Relationship {
            target,
            subject,
            grant,
        })
        .await
        .map(|_| ())
    }

    pub async fn issue_grant(
        &self,
        target: ResourceId<R>,
        subject: RelationshipSubject,
        terms: GrantTerms,
    ) -> laravel::Result<GrantId> {
        match self
            .maintain(DynamicFactChange::IssueGrant {
                target,
                subject,
                terms,
            })
            .await?
        {
            FactChangeResult::Issued(id) => Ok(id),
            FactChangeResult::Changed => Err(abort_with(500, "Dynamic grant result unavailable")),
        }
    }

    pub async fn revoke_grant(&self, id: GrantId) -> laravel::Result<()> {
        self.maintain(DynamicFactChange::RevokeGrant { id })
            .await
            .map(|_| ())
    }

    async fn maintain(&self, change: DynamicFactChange<R>) -> laravel::Result<FactChangeResult> {
        self.inner
            .authority()
            .revisions()
            .mutate_recorded(
                self.boundary,
                AuditMeta::maintenance(change.audit_key()),
                async |tx| {
                    current_revision(tx, self.boundary, self.inner.version()).await?;
                    self.apply_fact(tx, change).await
                },
            )
            .await
    }

    // One transaction executor for trusted maintenance and guarded admin.
    async fn apply_fact(
        &self,
        tx: &mut db::AnyTransaction<'_>,
        change: DynamicFactChange<R>,
    ) -> laravel::Result<FactChangeResult> {
        let catalog = self.catalog()?;
        let ability = self.inner.ability();
        match change {
            DynamicFactChange::RolePermission { role, grant } => {
                change_role_permission(tx, self.boundary, catalog, role, ability, grant).await?;
            }
            DynamicFactChange::DirectPermission { principal, effect } => {
                change_direct_permission(tx, self.boundary, catalog, principal, ability, effect)
                    .await?;
            }
            DynamicFactChange::Relationship {
                target,
                subject,
                grant,
            } => {
                let permission = self
                    .permission
                    .filter(|p| p.relationships)
                    .ok_or_else(|| abort_with(422, "Dynamic relationships not enabled"))?;
                self.lock_object(tx, target).await?;
                let identity = self.object_identity(target)?;
                change_dynamic_relationship(
                    tx,
                    self.boundary,
                    subject,
                    permission.id,
                    identity,
                    grant,
                )
                .await?;
            }
            DynamicFactChange::IssueGrant {
                target,
                subject,
                terms,
            } => {
                if !self.permission.is_some_and(|p| p.grants) {
                    return Err(abort_with(422, "Dynamic grants not enabled"));
                }
                self.lock_object(tx, target).await?;
                let id = issue_root(
                    tx,
                    self.boundary,
                    catalog,
                    RootGrant {
                        target,
                        ability,
                        subject,
                        terms,
                        depth: DelegationDepth::new(0).expect("nondelegable root"),
                    },
                )
                .await?;
                return Ok(FactChangeResult::Issued(id));
            }
            DynamicFactChange::RevokeGrant { id } => {
                let permission_id = self
                    .permission
                    .filter(|p| p.grants)
                    .ok_or_else(|| abort_with(422, "Dynamic grants not enabled"))?
                    .id;
                let boundary_key = self.boundary.key();
                let id = id.get();
                let changed=db::query!(tx,"UPDATE authority_resource_grants SET revoked_at=statement_timestamp()
                    WHERE boundary_key={boundary_key} AND permission_id={permission_id} AND id={id} AND revoked_at IS NULL
                      AND parent_grant_id IS NULL AND remaining_depth=0").update().await?;
                if changed != 1 {
                    return Err(abort_with(404, "Active dynamic grant not found"));
                }
            }
        }
        Ok(FactChangeResult::Changed)
    }

    fn object_identity(&self, target: ResourceId<R>) -> laravel::Result<EntityIdentity> {
        self.inner
            .authority()
            .registry()
            .resolve(
                self.boundary,
                R::AUTHORITY_KEY,
                SecurityId::from_identifier(target.value())
                    .map_err(|_| abort_with(422, "Invalid dynamic object ID"))?,
            )
            .map_err(|_| abort_with(403, "Invalid dynamic object identity"))
    }

    fn catalog(&self) -> laravel::Result<&PermissionCatalog<R>> {
        self.inner
            .permission_catalog()
            .ok_or_else(|| abort_with(422, "Dynamic permission paths not enabled"))
    }

    // Authorization of these administrative operations is owned by trusted
    // host code. Still enforce actual target existence and exact object
    // discrimination inside the revision transaction before issuing facts.
    async fn lock_object(
        &self,
        tx: &mut db::AnyTransaction<'_>,
        target: ResourceId<R>,
    ) -> laravel::Result<()> {
        let connection = self.inner.authority().connection(self.boundary)?;
        let tenant = match (R::TENANT_FIELD, self.boundary.tenant()) {
            (None, None) => None,
            (Some(field), Some(tenant)) => Some(col(field).eq(value_expr(tenant.as_value()))),
            _ => return Err(abort_with(403, "Dynamic resource boundary mismatch")),
        };
        let sql = connection
            .table(R::TABLE)
            .filter(col(R::ID_FIELD).eq(value_expr(target.value().as_value())))
            .filter(col(self.discriminator).eq(self.object.as_str()))
            .filter(tenant)
            .filter(crate::lifecycle::resource_fence::<R>(
                &connection,
                self.boundary,
            ))
            .select([R::ID_FIELD])
            .lock_for_update()
            .to_sql()?;
        if execute_select(tx, &sql).await?.len() != 1 {
            return Err(abort_with(404, "Dynamic object record unavailable"));
        }
        Ok(())
    }
}

/// Exact command on the loaded object/ability. No caller-supplied logical
/// ability, relation namespace, permission ID or publication version.
pub enum DynamicFactChange<R: Resource> {
    DirectPermission {
        principal: EntityIdentity,
        effect: Option<PermissionEffect>,
    },
    RolePermission {
        role: RoleId,
        grant: bool,
    },
    Relationship {
        target: ResourceId<R>,
        subject: RelationshipSubject,
        grant: bool,
    },
    IssueGrant {
        target: ResourceId<R>,
        subject: RelationshipSubject,
        terms: GrantTerms,
    },
    RevokeGrant {
        id: GrantId,
    },
}
impl<R: Resource> Copy for DynamicFactChange<R> {}
impl<R: Resource> Clone for DynamicFactChange<R> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource> DynamicFactChange<R> {
    pub fn action(&self) -> FactAdminAction {
        use FactAdminAction::*;
        match self {
            Self::DirectPermission {
                effect: Some(PermissionEffect::Allow),
                ..
            } => DirectAllow,
            Self::DirectPermission {
                effect: Some(PermissionEffect::Deny),
                ..
            } => DirectDeny,
            Self::DirectPermission { effect: None, .. } => DirectRevoke,
            Self::RolePermission { grant: true, .. } => RolePermissionGrant,
            Self::RolePermission { grant: false, .. } => RolePermissionRevoke,
            Self::Relationship { grant: true, .. } => RelationshipGrant,
            Self::Relationship { grant: false, .. } => RelationshipRevoke,
            Self::IssueGrant { terms, .. } => match terms.effect {
                PermissionEffect::Allow => GrantAllow,
                PermissionEffect::Deny => GrantDeny,
            },
            Self::RevokeGrant { .. } => GrantRevoke,
        }
    }
    fn audit_key(&self) -> &'static str {
        match self {
            Self::DirectPermission { .. } => "dynamic_direct_permission_changed",
            Self::RolePermission { .. } => "dynamic_role_permission_changed",
            Self::Relationship { .. } => "dynamic_relationship_changed",
            Self::IssueGrant { .. } => "dynamic_grant_issued",
            Self::RevokeGrant { .. } => "dynamic_grant_revoked",
        }
    }
}

/// Guarded administration of one published dynamic logical ability.
/// Separate trusted administrative policy, exact action, boundary and
/// version; host verifier owns indirect escalation/approval and mapping.
pub struct DynamicFactAdministration<A: Resource, R: Resource> {
    policy: VersionedPolicy<A>,
    target: DynamicPolicy<R>,
    action: FactAdminAction,
    approval: Option<ApprovalPolicy<A>>,
}
impl<A: Resource, R: Resource> DynamicFactAdministration<A, R> {
    pub fn new(
        policy: VersionedPolicy<A>,
        target: DynamicPolicy<R>,
        action: FactAdminAction,
    ) -> laravel::Result<Self> {
        if policy.version() != target.inner.version()
            || !Arc::ptr_eq(
                &policy.authority().registry,
                &target.inner.authority().registry,
            )
            || policy.authority().connection != target.inner.authority().connection
        {
            return Err(abort_with(
                422,
                "Dynamic administrative configuration mismatch",
            ));
        }
        target.catalog()?;
        Ok(Self {
            policy,
            target,
            action,
            approval: None,
        })
    }

    pub fn object_key(&self) -> &str {
        self.target.object_key()
    }
    pub fn logical_ability(&self) -> &str {
        self.target.logical_ability()
    }
    pub fn version(&self) -> i64 {
        self.target.version()
    }

    pub fn require_approval(mut self, approval: ApprovalPolicy<A>) -> laravel::Result<Self> {
        approval.compatible(&self.policy)?;
        self.approval = Some(approval);
        Ok(self)
    }

    fn command(
        &self,
        admin_target: ResourceId<A>,
        change: &DynamicFactChange<R>,
    ) -> laravel::Result<Command> {
        if change.action() != self.action {
            return Err(abort_with(403, "Dynamic administrative action mismatch"));
        }
        let mut c = Command::new("dynamic_fact");
        c.push(A::AUTHORITY_KEY);
        c.push(admin_target.value().revision_key());
        c.push(R::AUTHORITY_KEY);
        c.push(self.target.object_key());
        c.push(self.target.logical_ability());
        c.push(change.action().audit_key());
        match *change {
            DynamicFactChange::DirectPermission { principal, effect } => {
                c.identity(principal);
                c.effect(effect);
            }
            DynamicFactChange::RolePermission { role, grant } => {
                c.integer(role.get());
                c.boolean(grant);
            }
            DynamicFactChange::Relationship {
                target,
                subject,
                grant,
            } => {
                c.push(target.value().revision_key());
                c.subject(subject);
                c.boolean(grant);
            }
            DynamicFactChange::IssueGrant {
                target,
                subject,
                terms,
            } => {
                c.push(target.value().revision_key());
                c.subject(subject);
                c.terms(terms);
            }
            DynamicFactChange::RevokeGrant { id } => {
                c.integer(id.get());
            }
        }
        Ok(c)
    }

    pub async fn approve_change<F>(
        &self,
        requester: &AuthorizationContext,
        approver: &AuthorizationContext,
        admin_target: ResourceId<A>,
        change: DynamicFactChange<R>,
        ttl: u32,
        verify: F,
    ) -> laravel::Result<ApprovalTicket>
    where
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            &DynamicFactChange<R>,
        ) -> laravel::Result<bool>,
    {
        let policy = self
            .approval
            .as_ref()
            .ok_or_else(|| abort_with(403, "Approval policy not configured"))?;
        let command = self.command(admin_target, &change)?;
        if requester.boundary() != self.target.boundary
            || !independent_dynamic_fact(approver.actor(), &change)
        {
            return Err(abort_with(403, "Independent dynamic approval required"));
        }
        approval::issue(
            self.policy.authority(),
            self.policy.version(),
            &policy.workflow,
            requester,
            approver,
            &command,
            ttl,
            async |tx, revision| {
                if !unaffected_independent_dynamic_fact(tx, requester.actor(), &change).await?
                    || !unaffected_independent_dynamic_fact(tx, approver.actor(), &change).await?
                {
                    return Ok(false);
                }

                if !approval::guard(tx, &self.policy, requester, admin_target, revision, true)
                    .await?
                    || !policy.guard(tx, approver, admin_target, revision).await?
                {
                    return Ok(false);
                }
                match change {
                    DynamicFactChange::Relationship { target, .. }
                    | DynamicFactChange::IssueGrant { target, .. } => {
                        self.target.lock_object(tx, target).await?
                    }
                    _ => {}
                }
                if !verify(tx, requester, approver, admin_target, &change).await? {
                    return Ok(false);
                }
                Ok(
                    approval::guard(tx, &self.policy, requester, admin_target, revision, false)
                        .await?
                        && policy.guard(tx, approver, admin_target, revision).await?,
                )
            },
        )
        .await
    }

    /// The verifier is trusted host code. Check exact admin target mapping,
    /// logical object/ability scope, current membership, contextual
    /// attenuation, indirect self-escalation (aliases/usersets/role holders,
    /// Deny removal) and approvals. No authorization writes or external
    /// effects inside the verifier. Direct self changes are rejected here.
    pub async fn change<F>(
        &self,
        context: &AuthorizationContext,
        admin_target: ResourceId<A>,
        change: DynamicFactChange<R>,
        verify: F,
    ) -> laravel::Result<FactChangeResult>
    where
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            &AuthorizationContext,
            ResourceId<A>,
            &DynamicFactChange<R>,
        ) -> laravel::Result<bool>,
    {
        self.change_inner(context, admin_target, change, None, verify)
            .await
    }

    pub async fn change_approved<F>(
        &self,
        context: &AuthorizationContext,
        admin_target: ResourceId<A>,
        change: DynamicFactChange<R>,
        ticket: ApprovalUse,
        verify: F,
    ) -> laravel::Result<FactChangeResult>
    where
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            &AuthorizationContext,
            &AuthorizationContext,
            ResourceId<A>,
            &DynamicFactChange<R>,
        ) -> laravel::Result<bool>,
    {
        self.change_inner(
            context,
            admin_target,
            change,
            Some(ticket),
            async |tx, requester, target, change| {
                verify(tx, requester, &ticket.approver, target, change).await
            },
        )
        .await
    }

    async fn change_inner<F>(
        &self,
        context: &AuthorizationContext,
        admin_target: ResourceId<A>,
        change: DynamicFactChange<R>,
        ticket: Option<ApprovalUse>,
        verify: F,
    ) -> laravel::Result<FactChangeResult>
    where
        F: AsyncFnOnce(
            &mut db::AnyTransaction<'_>,
            &AuthorizationContext,
            ResourceId<A>,
            &DynamicFactChange<R>,
        ) -> laravel::Result<bool>,
    {
        if self.approval.is_some() != ticket.is_some() {
            return Err(abort_with(403, "Durable approval required"));
        }
        if context.boundary() != self.target.boundary || change.action() != self.action {
            return Err(abort_with(403, "Dynamic administrative scope mismatch"));
        }
        let authority = self.policy.authority();
        let boundary = context.boundary();
        let actor = context.actor();
        let check = |identity: EntityIdentity| {
            if identity.boundary() != boundary
                || identity == actor
                || identity == context.principal()
            {
                Err(abort_with(403, "Invalid dynamic administrative target"))
            } else {
                Ok(())
            }
        };
        match change {
            DynamicFactChange::DirectPermission { principal, .. } => check(principal)?,
            DynamicFactChange::Relationship {
                target, subject, ..
            }
            | DynamicFactChange::IssueGrant {
                target, subject, ..
            } => {
                check(subject.parts().0)?;
                check(self.target.object_identity(target)?)?;
            }
            _ => {}
        }
        let plan = self.policy.bind(context)?;
        let conn = authority.connection(boundary)?;
        authority.revisions().mutate_recorded(boundary,
            AuditMeta::guarded(change.audit_key(),actor,Some((A::AUTHORITY_KEY,admin_target.value().revision_key()))),
            async |tx|{
                let revision=current_revision(tx,boundary,self.policy.version()).await?;
                crate::lifecycle::require_live_context(tx,context).await?;
                let query=conn.table(A::TABLE)
                    .filter(col(A::ID_FIELD).eq(value_expr(admin_target.value().as_value())))
                    .filter(lower(&conn,plan.predicate()) & self.policy.fence(&conn,context,revision))
                    .select([A::ID_FIELD]);
                if execute_select(tx,&query.clone().lock_for_update().to_sql()?).await?.len()!=1{
                    return Err(abort_with(403,"Dynamic administrative policy denied"));
                }
                let key=boundary.key();
                let principal_type=actor.entity_type();
                let principal_key=actor.id().key();
                // Lock record-specific targets before final administrative
                // authorization, so an expiry during the wait cannot authorize.
                match change {
                    DynamicFactChange::RolePermission{role,..}=>{
                        let role_id=role.get();
                        let self_change=db::query!(tx,"SELECT EXISTS (
                            SELECT 1 FROM authority_principal_roles a
                            JOIN authority_role_closure c ON c.boundary_key=a.boundary_key AND c.ancestor_role_id=a.role_id
                            WHERE a.boundary_key={key} AND a.principal_type={principal_type}
                              AND a.principal_key={principal_key} AND c.descendant_role_id={role_id})").scalar::<bool>().await?;
                        if self_change!=Some(false){return Err(abort_with(403,"Self-benefiting role change denied"));}
                    },
                    DynamicFactChange::Relationship{target,..}|DynamicFactChange::IssueGrant{target,..}=>{
                        self.target.lock_object(tx,target).await?;
                        crate::audit::record_target(tx,boundary,self.target.object_identity(target)?).await?;
                    },
                    DynamicFactChange::RevokeGrant{id}=>{
                        let grant_id=id.get();
                        let permission_id=self.target.permission.filter(|p|p.grants)
                            .ok_or_else(||abort_with(422,"Dynamic grants not enabled"))?.id;
                        let self_change=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_resource_grants
                            WHERE boundary_key={key} AND permission_id={permission_id} AND id={grant_id}
                              AND subject_type={principal_type} AND subject_key={principal_key} AND subject_relation IS NULL)").scalar::<bool>().await?;
                        if self_change!=Some(false){return Err(abort_with(403,"Self-targeted grant change denied"));}
                    },
                    _=>{},
                }
                if !verify(tx,context,admin_target,&change).await? ||
                    execute_select(tx,&query.to_sql()?).await?.len()!=1 {
                    return Err(abort_with(403,"Dynamic administrative policy denied"));
                }
                if let (Some(approval_policy),Some(ticket))=(&self.approval,ticket) {
                    if !unaffected_independent_dynamic_fact(tx,ticket.approver.actor(),&change).await? ||
                        ticket.approver.boundary()!=boundary ||
                        !approval_policy.guard(tx,&ticket.approver,admin_target,revision).await? {
                        return Err(abort_with(403,"Independent dynamic approval denied"));
                    }
                    approval::consume(tx,authority,self.policy.version(),&approval_policy.workflow,context,ticket,
                        &self.command(admin_target,&change)?,revision).await?;
                }
                self.target.apply_fact(tx,change).await
            }).await
    }
}

async fn unaffected_independent_dynamic_fact<R: Resource>(
    tx: &mut db::AnyTransaction<'_>,
    actor: EntityIdentity,
    change: &DynamicFactChange<R>,
) -> laravel::Result<bool> {
    if !independent_dynamic_fact(actor, change) {
        return Ok(false);
    }
    match *change {
        DynamicFactChange::RolePermission { role, .. } => {
            approval::unaffected_role(tx, actor, role).await
        }
        DynamicFactChange::RevokeGrant { id } => approval::unaffected_grant(tx, actor, id).await,
        _ => Ok(true),
    }
}

fn independent_dynamic_fact<R: Resource>(
    approver: EntityIdentity,
    change: &DynamicFactChange<R>,
) -> bool {
    match *change {
        DynamicFactChange::DirectPermission { principal, .. } => principal != approver,
        DynamicFactChange::Relationship { subject, .. }
        | DynamicFactChange::IssueGrant { subject, .. } => subject.parts().0 != approver,
        _ => true,
    }
}

/// Protected single-row update of declared dynamic fields. The caller cannot
/// change the logical object, tenant, identity, or backing column mapping.
pub struct DynamicFieldMutation<R: Resource> {
    policy: MutationPolicy<R>,
    boundary: AuthorizationBoundary,
    mapping: BTreeMap<String, (&'static str, Kind)>,
}
impl<R: Resource> DynamicFieldMutation<R> {
    pub fn with_duty(mut self, action: crate::DutyAction) -> Self {
        self.policy = self.policy.with_duty(action);
        self
    }
    pub async fn update<F>(
        &self,
        context: &AuthorizationContext,
        id: ResourceId<R>,
        values: Vec<(String, DynamicValue)>,
        verify: F,
    ) -> laravel::Result<()>
    where
        F: AsyncFnOnce(&mut db::AnyTransaction<'_>, &AuthorizationContext) -> laravel::Result<bool>,
    {
        if context.boundary() != self.boundary || values.is_empty() || values.len() > 64 {
            return Err(abort_with(
                403,
                "Invalid dynamic mutation boundary or patch",
            ));
        }
        let mut patch = MutationPatch::<R>::new();
        for (name, value) in values {
            let (column, kind) = self
                .mapping
                .get(&name)
                .ok_or_else(|| abort_with(403, "Logical field not writable"))?;
            let (actual, value) = match value {
                DynamicValue::Integer(v) => (Kind::Integer, db::Value::BigInteger(Some(v))),
                DynamicValue::Boolean(v) => (Kind::Boolean, db::Value::Boolean(Some(v))),
                DynamicValue::Uuid(v) => (Kind::Uuid, db::Value::Uuid(Some(v))),
                DynamicValue::Text(v) => (Kind::Text, db::Value::Text(Some(v.into()))),
            };
            if *kind != actual {
                return Err(abort_with(422, "Dynamic field value type mismatch"));
            }
            patch = patch.insert(column, *kind, value)?;
        }
        self.policy.update(context, id, patch, verify).await
    }
}
