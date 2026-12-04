//! Immutable published runtime manifests. One authoritative version,
//! one compiler, one audited revision transaction.
use crate::{
    Authority, AuthorizedQuery, DelegationDepth, FieldRule, GrantId, GrantTerms, MutationPatch,
    MutationPolicy, ProjectedRow, RelationshipSubject, RoleId, VersionedPolicy,
    audit::AuditMeta,
    fields::project,
    grants::{RootGrant, issue_root},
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
}

/// Trusted administrative publication and historical inspection interface.
/// Host must authorize schema changes before using it.
pub struct DynamicSchemaRegistry {
    authority: Authority,
}
impl DynamicSchemaRegistry {
    pub(crate) fn new(authority: Authority) -> Self {
        Self { authority }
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
        self.publish_inner(boundary, expected, version, manifests, false)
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
        self.publish_inner(boundary, expected, version, manifests, true)
            .await
    }

    async fn publish_inner(
        &self,
        boundary: AuthorizationBoundary,
        expected: i64,
        version: i64,
        manifests: &[PreparedDynamicManifest],
        reset_permissions: bool,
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
        let boundary_key = boundary.key();
        self.authority.revisions().mutate_recorded(boundary,AuditMeta::maintenance("dynamic_schemas_published"),async |tx| {
            let revision=current_revision(tx,boundary,expected).await?;
            let active_prefix=format!("dynamic.v{expected}.%");
            if !reset_permissions {
                let active=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_permissions
                    WHERE boundary_key={boundary_key} AND permission_key LIKE {active_prefix})")
                    .scalar::<bool>().await?;
                if active!=Some(false) {
                    return Err(abort_with(409,"Replacing a dynamic permission release requires explicit reset"));
                }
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
                    db::query!(tx,"INSERT INTO authority_permissions(boundary_key,resource_key,resource_id_kind,permission_key)
                        VALUES ({boundary_key},{resource_type},{id_kind},{permission_key})").insert().await?;
                }

            }
            Ok(())
        }).await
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
        self.authority.validate_resource::<R>()?;
        validate_object(object)?;
        let connection = self.authority.connection(boundary)?.outside_transaction();
        let boundary_key = boundary.key();
        let resource_type = R::AUTHORITY_KEY;
        let row=db::query!(connection,"SELECT m.policy_version,m.source,m.storage_contract FROM authority_dynamic_schemas m
            JOIN authority_boundaries b ON b.boundary_key=m.boundary_key AND b.policy_version=m.policy_version
            WHERE m.boundary_key={boundary_key} AND m.resource_type={resource_type} AND m.object_key={object}")
            .use_write_connection().select_one_as::<StoredManifest>().await?
            .ok_or_else(||abort_with(404,"Published dynamic schema unavailable"))?;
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
            let id = db::query!(
                connection,
                "SELECT id FROM authority_permissions
                WHERE boundary_key={boundary_key} AND resource_key={resource_type}
                  AND permission_key={permission_key}"
            )
            .use_write_connection()
            .scalar::<i64>()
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
            discriminator,
            permission,
            read_fields,
            write_fields,
        })
    }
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

    /// Trusted maintenance only. Every fact change requires the exact
    /// loaded release, object and ability. No arbitrary permission key.
    pub async fn change_role_permission(&self, role: RoleId, grant: bool) -> laravel::Result<()> {
        let catalog = self.catalog()?;
        self.inner
            .authority()
            .revisions()
            .mutate_recorded(
                self.boundary,
                AuditMeta::maintenance("dynamic_role_permission_changed"),
                async |tx| {
                    current_revision(tx, self.boundary, self.inner.version()).await?;
                    change_role_permission(
                        tx,
                        self.boundary,
                        catalog,
                        role,
                        self.inner.ability(),
                        grant,
                    )
                    .await
                },
            )
            .await
    }

    pub async fn change_direct_permission(
        &self,
        principal: EntityIdentity,
        effect: Option<PermissionEffect>,
    ) -> laravel::Result<()> {
        let catalog = self.catalog()?;
        self.inner
            .authority()
            .revisions()
            .mutate_recorded(
                self.boundary,
                AuditMeta::maintenance("dynamic_direct_permission_changed"),
                async |tx| {
                    current_revision(tx, self.boundary, self.inner.version()).await?;
                    change_direct_permission(
                        tx,
                        self.boundary,
                        catalog,
                        principal,
                        self.inner.ability(),
                        effect,
                    )
                    .await
                },
            )
            .await
    }

    pub async fn change_relationship(
        &self,
        target: ResourceId<R>,
        subject: RelationshipSubject,
        grant: bool,
    ) -> laravel::Result<()> {
        let permission = self
            .permission
            .filter(|p| p.relationships)
            .ok_or_else(|| abort_with(422, "Dynamic relationships not enabled"))?;
        self.inner
            .authority()
            .revisions()
            .mutate_recorded(
                self.boundary,
                AuditMeta::maintenance("dynamic_relationship_changed"),
                async |tx| {
                    current_revision(tx, self.boundary, self.inner.version()).await?;
                    self.lock_object(tx, target).await?;
                    let identity = self
                        .inner
                        .authority()
                        .registry()
                        .resolve(
                            self.boundary,
                            R::AUTHORITY_KEY,
                            SecurityId::from_identifier(target.value())
                                .map_err(|_| abort_with(422, "Invalid dynamic object ID"))?,
                        )
                        .map_err(|_| abort_with(403, "Invalid dynamic object identity"))?;
                    change_dynamic_relationship(
                        tx,
                        self.boundary,
                        subject,
                        permission.id,
                        identity,
                        grant,
                    )
                    .await
                },
            )
            .await
    }

    pub async fn issue_grant(
        &self,
        target: ResourceId<R>,
        subject: RelationshipSubject,
        terms: GrantTerms,
    ) -> laravel::Result<GrantId> {
        let catalog = self.catalog()?;
        if !self.permission.is_some_and(|p| p.grants) {
            return Err(abort_with(422, "Dynamic grants not enabled"));
        }
        self.inner
            .authority()
            .revisions()
            .mutate_recorded(
                self.boundary,
                AuditMeta::maintenance("dynamic_grant_issued"),
                async |tx| {
                    current_revision(tx, self.boundary, self.inner.version()).await?;
                    self.lock_object(tx, target).await?;
                    issue_root(
                        tx,
                        self.boundary,
                        catalog,
                        RootGrant {
                            target,
                            ability: self.inner.ability(),
                            subject,
                            terms,
                            depth: DelegationDepth::new(0).expect("nondelegable root"),
                        },
                    )
                    .await
                },
            )
            .await
    }

    pub async fn revoke_grant(&self, id: GrantId) -> laravel::Result<()> {
        let permission = self
            .permission
            .filter(|p| p.grants)
            .ok_or_else(|| abort_with(422, "Dynamic grants not enabled"))?;
        let boundary_key = self.boundary.key();
        let id = id.get();
        let permission_id = permission.id;
        self.inner.authority().revisions().mutate_recorded(self.boundary,AuditMeta::maintenance("dynamic_grant_revoked"),async |tx| {
            current_revision(tx,self.boundary,self.inner.version()).await?;
            let changed=db::query!(tx,"UPDATE authority_resource_grants SET revoked_at=statement_timestamp()
                WHERE boundary_key={boundary_key} AND permission_id={permission_id} AND id={id} AND revoked_at IS NULL
                  AND parent_grant_id IS NULL AND remaining_depth=0").update().await?;
            if changed!=1 {return Err(abort_with(404,"Active dynamic grant not found"));}
            Ok(())
        }).await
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
