//! Immutable published runtime manifests. One authoritative version,
//! one compiler, one audited revision transaction.
use crate::{
    Authority, AuthorizedQuery, VersionedPolicy,
    audit::AuditMeta,
    revision::{advance_policy_version, current_revision},
};
use authority_core::{
    AuthorizationBoundary, AuthorizationContext, DynamicManifest, DynamicResource, Identifier,
    Kind, Resource,
};
use laravel::{
    abort_with,
    db::{self, col},
};
use std::{collections::BTreeSet, sync::Arc};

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
        if expected <= 0 || version <= expected || manifests.len() > MAX_RELEASE_MANIFESTS {
            return Err(abort_with(422, "Invalid dynamic schema release"));
        }
        let mut bytes = 0_usize;
        let mut keys = BTreeSet::new();
        for m in manifests {
            bytes = bytes.saturating_add(m.source.len());
            if bytes > MAX_RELEASE_BYTES
                || !keys.insert((m.resource_type, m.object_key.as_str()))
                || !Arc::ptr_eq(&self.authority.registry, &m.authority.registry)
                || self.authority.connection != m.authority.connection
            {
                return Err(abort_with(422, "Invalid or duplicate prepared manifest"));
            }
        }
        let boundary_key = boundary.key();
        self.authority.revisions().mutate_recorded(boundary,AuditMeta::maintenance("dynamic_schemas_published"),async |tx| {
            let revision=current_revision(tx,boundary,expected).await?;
            advance_policy_version(tx,boundary,Some(expected),version).await?;
            for m in manifests {
                let resource_type=m.resource_type;let object_key=m.object_key.as_str();let source=m.source.as_str();let contract=m.storage_contract.as_str();let id_kind=m.id_kind;
                let registered=db::query!(tx,"SELECT EXISTS (SELECT 1 FROM authority_entity_types
                    WHERE boundary_key={boundary_key} AND entity_type={resource_type}
                      AND id_kind={id_kind} AND resource)").scalar::<bool>().await?;
                if registered!=Some(true) {return Err(abort_with(403,"Dynamic resource not registered in boundary"));}

                db::query!(tx,"INSERT INTO authority_dynamic_schemas(boundary_key,resource_type,object_key,policy_version,published_revision,source,storage_contract)
                    VALUES ({boundary_key},{resource_type},{object_key},{version},{revision},{source},{contract})").insert().await?;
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
        let (ability, rules) = manifest
            .compile::<R>(row.policy_version, self.authority.registry(), ability)
            .map_err(|_| abort_with(422, "Invalid published schema or ability mapping"))?;
        let inner = VersionedPolicy::new(
            self.authority.clone(),
            row.policy_version,
            ability,
            rules,
            capacity,
        )?;
        Ok(DynamicPolicy { inner, boundary })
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
        "manifest1|{}|{}|{}|{}|{}|{}|{}",
        R::CONTRACT_VERSION,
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
}
