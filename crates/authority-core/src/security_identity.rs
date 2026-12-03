//! Boundary and polymorphic identity foundation for AUTH-B09/B10.
//!
//! These types are framework-independent. They do not authenticate a caller,
//! resolve host membership, migrate stored facts, or authorize a resource.
//! The engine consumes these contracts for every authorization model.
use crate::{Identifier, Uuid, Value};
use std::marker::PhantomData;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    InvalidAlias,
    DuplicateEntityType,
    RegistryLimit,
    UnknownEntityType,
    WrongIdKind,
    BoundaryMismatch,
    MissingTenant,
    UnexpectedTenant,
    IneligibleEntity,
    InvalidVerification,
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for IdentityError {}

fn valid_alias(alias: &str) -> bool {
    let mut bytes = alias.bytes();
    alias.len() <= 63
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdKind {
    BigInt,
    Uuid,
}

/// Closed identifier representation; boolean values are not identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityId {
    BigInt(i64),
    Uuid(Uuid),
}
impl SecurityId {
    pub const fn kind(self) -> IdKind {
        match self {
            Self::BigInt(_) => IdKind::BigInt,
            Self::Uuid(_) => IdKind::Uuid,
        }
    }

    pub const fn as_value(self) -> Value {
        match self {
            Self::BigInt(id) => Value::Integer(id),
            Self::Uuid(id) => Value::Uuid(id),
        }
    }

    pub fn from_identifier<I: Identifier>(id: I) -> Result<Self, IdentityError> {
        match id.as_value() {
            Value::Integer(id) => Ok(Self::BigInt(id)),
            Value::Uuid(id) => Ok(Self::Uuid(id)),
            Value::Boolean(_) | Value::Text(_) => Err(IdentityError::WrongIdKind),
        }
    }

    pub fn key(self) -> String {
        match self {
            Self::BigInt(id) => id.revision_key(),
            Self::Uuid(id) => id.revision_key(),
        }
    }
}
impl From<i64> for SecurityId {
    fn from(id: i64) -> Self {
        Self::BigInt(id)
    }
}
impl From<Uuid> for SecurityId {
    fn from(id: Uuid) -> Self {
        Self::Uuid(id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundaryMode {
    Standalone,
    Tenant(IdKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BoundaryKind {
    Standalone,
    Tenant(SecurityId),
}

/// A boundary resolved under trusted application/storage configuration.
/// Standalone is a distinct variant, never a fake or absent tenant ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorizationBoundary {
    application: &'static str,
    storage: &'static str,
    kind: BoundaryKind,
}
impl AuthorizationBoundary {
    pub const fn application(self) -> &'static str {
        self.application
    }
    pub const fn storage(self) -> &'static str {
        self.storage
    }
    pub const fn tenant(self) -> Option<SecurityId> {
        match self.kind {
            BoundaryKind::Standalone => None,
            BoundaryKind::Tenant(id) => Some(id),
        }
    }
    pub const fn is_standalone(self) -> bool {
        matches!(self.kind, BoundaryKind::Standalone)
    }
    /// Canonical, collision-free metadata/cache key. Aliases cannot contain ':'.
    pub fn key(self) -> String {
        let scope = match self.kind {
            BoundaryKind::Standalone => "standalone".to_owned(),
            BoundaryKind::Tenant(id) => format!("tenant:{}", id.key()),
        };
        format!("app:{}:storage:{}:{scope}", self.application, self.storage)
    }
}

/// Trusted startup configuration, not a request option.
/// Storage alias must identify the actual authoritative storage namespace;
/// these pure types do not implement connection routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryConfig {
    application: &'static str,
    storage: &'static str,
    mode: BoundaryMode,
}
impl BoundaryConfig {
    pub fn new(
        application: &'static str,
        storage: &'static str,
        mode: BoundaryMode,
    ) -> Result<Self, IdentityError> {
        if !valid_alias(application) || !valid_alias(storage) {
            return Err(IdentityError::InvalidAlias);
        }
        Ok(Self {
            application,
            storage,
            mode,
        })
    }

    pub const fn mode(self) -> BoundaryMode {
        self.mode
    }

    /// The host must authenticate and verify the tenant before supplying it.
    /// Missing tenant context never falls back to standalone.
    pub fn resolve(
        self,
        verified_tenant: Option<SecurityId>,
    ) -> Result<AuthorizationBoundary, IdentityError> {
        let kind = match (self.mode, verified_tenant) {
            (BoundaryMode::Standalone, None) => BoundaryKind::Standalone,
            (BoundaryMode::Standalone, Some(_)) => return Err(IdentityError::UnexpectedTenant),
            (BoundaryMode::Tenant(_), None) => return Err(IdentityError::MissingTenant),
            (BoundaryMode::Tenant(expected), Some(id)) if id.kind() == expected => {
                BoundaryKind::Tenant(id)
            }
            (BoundaryMode::Tenant(_), Some(_)) => return Err(IdentityError::WrongIdKind),
        };
        Ok(AuthorizationBoundary {
            application: self.application,
            storage: self.storage,
            kind,
        })
    }

    pub fn accepts(self, boundary: AuthorizationBoundary) -> bool {
        self.resolve(boundary.tenant()) == Ok(boundary)
    }
}

/// Eligibility flags are explicit type configuration, not grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntityEligibility {
    pub principal: bool,
    pub actor: bool,
    pub resource: bool,
    pub relationship_node: bool,
    pub delegator: bool,
    pub delegation_recipient: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityType {
    pub alias: &'static str,
    pub id_kind: IdKind,
    pub eligibility: EntityEligibility,
}

/// A host model descriptor. No authentication trait is required for a model
/// to hold roles, permissions or grants.
pub trait EntityModel: 'static {
    type Id: Identifier;
    const ALIAS: &'static str;
}

/// Model-branded ID. Identical scalar IDs belonging to different model types
/// cannot be accidentally passed as one another.
///
/// ```compile_fail
/// use authority_core::{EntityModel, ModelId};
/// struct User;
/// struct Contact;
/// impl EntityModel for User { type Id = i64; const ALIAS: &'static str = "user"; }
/// impl EntityModel for Contact { type Id = i64; const ALIAS: &'static str = "contact"; }
/// let user = ModelId::<User>::new(42);
/// let _: ModelId<Contact> = user;
/// ```
pub struct ModelId<M: EntityModel> {
    id: M::Id,
    _model: PhantomData<fn() -> M>,
}
impl<M: EntityModel> ModelId<M> {
    pub const fn new(id: M::Id) -> Self {
        Self {
            id,
            _model: PhantomData,
        }
    }
    pub const fn value(&self) -> M::Id {
        self.id
    }
}

/// Registry-validated erased identity. Equality includes full boundary,
/// entity alias and native ID. Not proof of database existence or membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntityIdentity {
    boundary: AuthorizationBoundary,
    entity_type: &'static str,
    id: SecurityId,
}
impl EntityIdentity {
    pub const fn boundary(self) -> AuthorizationBoundary {
        self.boundary
    }
    pub const fn entity_type(self) -> &'static str {
        self.entity_type
    }
    pub const fn id(self) -> SecurityId {
        self.id
    }
    pub fn key(self) -> String {
        format!(
            "{}:entity:{}:{}",
            self.boundary.key(),
            self.entity_type,
            self.id.key()
        )
    }
}

/// Authentication method attested by the trusted host. This is not a
/// credential, session token, or an implied ordering of assurance levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationMethod {
    Password,
    Mfa,
    Federated,
    Service,
    Other,
}

/// Time-limited host verification bound to one identity lifecycle generation.
/// An assertion from trusted adapter code, not cryptographic proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContextVerification {
    generation: i64,
    valid_until_unix: i64,
    method: AuthenticationMethod,
}
impl ContextVerification {
    pub fn new(
        generation: i64,
        valid_until_unix: i64,
        method: AuthenticationMethod,
    ) -> Result<Self, IdentityError> {
        if generation <= 0 || valid_until_unix <= 0 {
            return Err(IdentityError::InvalidVerification);
        }
        Ok(Self {
            generation,
            valid_until_unix,
            method,
        })
    }
    pub const fn generation(self) -> i64 {
        self.generation
    }
    pub const fn valid_until_unix(self) -> i64 {
        self.valid_until_unix
    }
    pub const fn method(self) -> AuthenticationMethod {
        self.method
    }
}

/// Direct actor context with optional host verification evidence. Effective
/// principal equals actor; represented identity needs a separate contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectIdentityContext {
    actor: EntityIdentity,
    verification: Option<ContextVerification>,
}

/// Current authorization context alias. The first implementation deliberately
/// supports direct actor == effective principal only; impersonation requires a
/// separate trusted proof and is not exposed as a caller-controlled setter.
pub type AuthorizationContext = DirectIdentityContext;

impl DirectIdentityContext {
    pub const fn actor(self) -> EntityIdentity {
        self.actor
    }
    pub const fn principal(self) -> EntityIdentity {
        self.actor
    }
    pub const fn boundary(self) -> AuthorizationBoundary {
        self.actor.boundary
    }
    pub const fn verification(self) -> Option<ContextVerification> {
        self.verification
    }
}

/// Immutable application-local registry of trusted type aliases and ID kinds.
/// Construct at configuration time; never from client-supplied definitions.
#[derive(Clone)]
pub struct IdentityRegistry {
    config: BoundaryConfig,
    entries: Vec<EntityType>,
}
impl IdentityRegistry {
    pub fn new(config: BoundaryConfig, entries: Vec<EntityType>) -> Result<Self, IdentityError> {
        if entries.len() > 256 {
            return Err(IdentityError::RegistryLimit);
        }
        for (i, entry) in entries.iter().enumerate() {
            if !valid_alias(entry.alias) {
                return Err(IdentityError::InvalidAlias);
            }
            if entry.eligibility.actor && !entry.eligibility.principal {
                return Err(IdentityError::IneligibleEntity);
            }
            if entries[..i]
                .iter()
                .any(|previous| previous.alias == entry.alias)
            {
                return Err(IdentityError::DuplicateEntityType);
            }
        }
        Ok(Self { config, entries })
    }

    pub const fn config(&self) -> BoundaryConfig {
        self.config
    }

    pub fn entries(&self) -> &[EntityType] {
        &self.entries
    }

    pub fn entity_type(&self, alias: &str) -> Result<&EntityType, IdentityError> {
        self.entries
            .iter()
            .find(|entry| entry.alias == alias)
            .ok_or(IdentityError::UnknownEntityType)
    }

    pub fn resolve(
        &self,
        boundary: AuthorizationBoundary,
        alias: &str,
        id: SecurityId,
    ) -> Result<EntityIdentity, IdentityError> {
        if !self.config.accepts(boundary) {
            return Err(IdentityError::BoundaryMismatch);
        }
        let entity = self.entity_type(alias)?;
        if entity.id_kind != id.kind() {
            return Err(IdentityError::WrongIdKind);
        }
        Ok(EntityIdentity {
            boundary,
            entity_type: entity.alias,
            id,
        })
    }

    pub fn resolve_model<M: EntityModel>(
        &self,
        boundary: AuthorizationBoundary,
        id: ModelId<M>,
    ) -> Result<EntityIdentity, IdentityError> {
        self.resolve(boundary, M::ALIAS, SecurityId::from_identifier(id.value())?)
    }

    /// Only call with a verified current actor from the host authentication
    /// and membership adapter. This validates type eligibility, not credentials.
    pub fn from_verified_direct_actor(
        &self,
        actor: EntityIdentity,
    ) -> Result<DirectIdentityContext, IdentityError> {
        let actor = self.resolve(actor.boundary, actor.entity_type, actor.id)?;
        let eligibility = self.entity_type(actor.entity_type)?.eligibility;
        if !eligibility.actor || !eligibility.principal {
            return Err(IdentityError::IneligibleEntity);
        }
        Ok(DirectIdentityContext {
            actor,
            verification: None,
        })
    }

    /// Trusted adapter only: attach evidence after real host authentication,
    /// membership and authoritative lifecycle verification. Pure core cannot
    /// validate the external evidence; executable adapters must do so.
    pub fn from_verified_session(
        &self,
        actor: EntityIdentity,
        verification: ContextVerification,
    ) -> Result<AuthorizationContext, IdentityError> {
        let mut context = self.from_verified_direct_actor(actor)?;
        context.verification = Some(verification);
        Ok(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    struct User;
    impl EntityModel for User {
        type Id = i64;
        const ALIAS: &'static str = "user";
    }
    struct Contact;
    impl EntityModel for Contact {
        type Id = i64;
        const ALIAS: &'static str = "contact";
    }

    fn config(mode: BoundaryMode) -> BoundaryConfig {
        BoundaryConfig::new("authority_demo", "primary", mode).unwrap()
    }
    fn types() -> Vec<EntityType> {
        vec![
            EntityType {
                alias: "user",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    principal: true,
                    actor: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "contact",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    principal: true,
                    resource: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "service_account",
                id_kind: IdKind::Uuid,
                eligibility: EntityEligibility {
                    principal: true,
                    actor: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "team",
                id_kind: IdKind::Uuid,
                eligibility: EntityEligibility {
                    principal: true,
                    relationship_node: true,
                    ..Default::default()
                },
            },
        ]
    }

    #[test]
    fn standalone_does_not_require_tenant_and_modes_never_fallback() {
        let standalone = config(BoundaryMode::Standalone);
        let boundary = standalone.resolve(None).unwrap();
        assert!(boundary.is_standalone());
        assert_eq!(boundary.tenant(), None);
        assert_eq!(
            standalone.resolve(Some(0_i64.into())),
            Err(IdentityError::UnexpectedTenant)
        );
        let tenant = config(BoundaryMode::Tenant(IdKind::BigInt));
        assert_eq!(tenant.resolve(None), Err(IdentityError::MissingTenant));
        assert_eq!(
            tenant.resolve(Some(Uuid::from_u128(1).into())),
            Err(IdentityError::WrongIdKind)
        );
        let t0 = tenant.resolve(Some(0_i64.into())).unwrap();
        assert_ne!(boundary, t0);
        assert_ne!(boundary.key(), t0.key());
        let registry = IdentityRegistry::new(tenant, types()).unwrap();
        assert_eq!(
            registry.resolve(boundary, "user", 42_i64.into()),
            Err(IdentityError::BoundaryMismatch)
        );
    }

    #[test]
    fn full_identity_prevents_model_and_id_kind_collisions() {
        let cfg = config(BoundaryMode::Standalone);
        let registry = IdentityRegistry::new(cfg, types()).unwrap();
        let boundary = cfg.resolve(None).unwrap();
        let user = registry
            .resolve_model(boundary, ModelId::<User>::new(42))
            .unwrap();
        let contact = registry
            .resolve_model(boundary, ModelId::<Contact>::new(42))
            .unwrap();
        let id = Uuid::from_u128(42);
        let service = registry
            .resolve(boundary, "service_account", id.into())
            .unwrap();
        let team = registry.resolve(boundary, "team", id.into()).unwrap();
        let identities = [user, contact, service, team];
        assert_eq!(identities.into_iter().collect::<HashSet<_>>().len(), 4);
        assert_eq!(
            identities
                .into_iter()
                .map(EntityIdentity::key)
                .collect::<HashSet<_>>()
                .len(),
            4
        );
        assert_eq!(
            registry.resolve(boundary, "user", id.into()),
            Err(IdentityError::WrongIdKind)
        );
        assert_eq!(
            registry.resolve(boundary, "unknown", 42_i64.into()),
            Err(IdentityError::UnknownEntityType)
        );
    }

    #[test]
    fn boundary_keys_isolate_application_storage_and_tenant() {
        let cfg = config(BoundaryMode::Tenant(IdKind::BigInt));
        let registry = IdentityRegistry::new(cfg, types()).unwrap();
        let a = cfg.resolve(Some(1_i64.into())).unwrap();
        let b = cfg.resolve(Some(2_i64.into())).unwrap();
        let uuid = config(BoundaryMode::Tenant(IdKind::Uuid))
            .resolve(Some(Uuid::from_u128(1).into()))
            .unwrap();
        let other_app = BoundaryConfig::new("other_app", "primary", cfg.mode())
            .unwrap()
            .resolve(Some(1_i64.into()))
            .unwrap();
        let other_storage = BoundaryConfig::new("authority_demo", "secondary", cfg.mode())
            .unwrap()
            .resolve(Some(1_i64.into()))
            .unwrap();
        assert_eq!(
            [a, b, uuid, other_app, other_storage]
                .into_iter()
                .map(AuthorizationBoundary::key)
                .collect::<HashSet<_>>()
                .len(),
            5
        );
        let first = registry.resolve_model(a, ModelId::<User>::new(42)).unwrap();
        let second = registry.resolve_model(b, ModelId::<User>::new(42)).unwrap();
        assert_ne!(first, second);
        assert_ne!(first.key(), second.key());
        for foreign in [uuid, other_app, other_storage] {
            assert_eq!(
                registry.resolve(foreign, "user", 42_i64.into()),
                Err(IdentityError::BoundaryMismatch)
            );
        }
    }

    #[test]
    fn actor_eligibility_does_not_follow_role_holding_eligibility() {
        let cfg = config(BoundaryMode::Standalone);
        let registry = IdentityRegistry::new(cfg, types()).unwrap();
        let boundary = cfg.resolve(None).unwrap();
        let user = registry
            .resolve_model(boundary, ModelId::<User>::new(42))
            .unwrap();
        let contact = registry
            .resolve_model(boundary, ModelId::<Contact>::new(42))
            .unwrap();
        let ctx = registry.from_verified_direct_actor(user).unwrap();
        assert_eq!(ctx.actor(), user);
        assert_eq!(ctx.principal(), user);
        assert_eq!(ctx.boundary(), boundary);
        assert!(
            registry
                .entity_type("contact")
                .unwrap()
                .eligibility
                .principal
        );
        assert_eq!(
            registry.from_verified_direct_actor(contact),
            Err(IdentityError::IneligibleEntity)
        );
        let service = registry
            .resolve(boundary, "service_account", Uuid::from_u128(1).into())
            .unwrap();
        assert!(registry.from_verified_direct_actor(service).is_ok());
    }

    #[test]
    fn configuration_rejects_ambiguous_or_unbounded_aliases() {
        let cfg = config(BoundaryMode::Standalone);
        for alias in ["", "User", "user:42", "user model", "user;drop", "1user"] {
            assert_eq!(
                BoundaryConfig::new(alias, "primary", BoundaryMode::Standalone),
                Err(IdentityError::InvalidAlias)
            );
            let mut entries = types();
            entries[0].alias = alias;
            assert!(matches!(
                IdentityRegistry::new(cfg, entries),
                Err(IdentityError::InvalidAlias)
            ));
        }
        let mut entries = types();
        entries.push(entries[0]);
        assert!(matches!(
            IdentityRegistry::new(cfg, entries),
            Err(IdentityError::DuplicateEntityType)
        ));
        assert!(matches!(
            IdentityRegistry::new(cfg, vec![types()[0]; 257]),
            Err(IdentityError::RegistryLimit)
        ));
    }
}
