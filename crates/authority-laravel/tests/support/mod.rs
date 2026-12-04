//! Shared disposable PostgreSQL fixture contracts.
#![allow(dead_code)]
use authority_core::*;
use authority_laravel::Authority;
use laravel::db;

pub(super) fn boundary(id: impl Into<SecurityId>) -> AuthorizationBoundary {
    let id = id.into();
    BoundaryConfig::new("default_app", "primary", BoundaryMode::Tenant(id.kind()))
        .unwrap()
        .resolve(Some(id))
        .unwrap()
}
pub(super) fn fixture_registry(b: AuthorizationBoundary) -> IdentityRegistry {
    let mode = b
        .tenant()
        .map(|id| BoundaryMode::Tenant(id.kind()))
        .unwrap_or(BoundaryMode::Standalone);
    let config = BoundaryConfig::new(b.application(), b.storage(), mode).unwrap();
    let mut entries = vec![
        EntityType {
            alias: "user",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                delegator: true,
                delegation_recipient: true,
                ..Default::default()
            },
        },
        EntityType {
            alias: "contact",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                delegator: true,
                delegation_recipient: true,
                ..Default::default()
            },
        },
        EntityType {
            alias: "uuid_user",
            id_kind: IdKind::Uuid,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                delegator: true,
                delegation_recipient: true,
                ..Default::default()
            },
        },
    ];
    for (alias, id_kind) in [
        ("authority_test_files", IdKind::BigInt),
        ("authority_test_composite_files", IdKind::BigInt),
        ("authority_test_workflow", IdKind::BigInt),
        ("authority_test_assignments", IdKind::BigInt),
        ("standalone_assignment", IdKind::Uuid),
        ("authority_test_custom_objects", IdKind::BigInt),
        ("authority_test_custom_standalone", IdKind::Uuid),
        ("authority_test_deals", IdKind::Uuid),
        ("documents", IdKind::BigInt),
        ("team", IdKind::BigInt),
        ("workspace", IdKind::Uuid),
        ("folder", IdKind::BigInt),
        ("depth_node", IdKind::BigInt),
        ("race_node", IdKind::BigInt),
        ("group", IdKind::BigInt),
        ("grant_team", IdKind::BigInt),
        ("grant_group", IdKind::Uuid),
    ] {
        entries.push(EntityType {
            alias,
            id_kind,
            eligibility: EntityEligibility {
                resource: true,
                relationship_node: true,
                ..Default::default()
            },
        });
    }
    IdentityRegistry::new(config, entries).unwrap()
}
pub(super) fn entity(
    b: AuthorizationBoundary,
    alias: &str,
    id: impl Into<SecurityId>,
) -> EntityIdentity {
    fixture_registry(b).resolve(b, alias, id.into()).unwrap()
}
pub(super) fn principal(b: AuthorizationBoundary, id: impl Into<SecurityId>) -> EntityIdentity {
    let id = id.into();
    let alias = match id.kind() {
        IdKind::BigInt => "user",
        IdKind::Uuid => "uuid_user",
    };
    entity(b, alias, id)
}
pub(super) fn resource<R: Resource>(b: AuthorizationBoundary, id: ResourceId<R>) -> EntityIdentity {
    entity(
        b,
        R::AUTHORITY_KEY,
        SecurityId::from_identifier(id.value()).unwrap(),
    )
}
pub(super) async fn fixture_context(
    authority: &Authority,
    identity: EntityIdentity,
) -> laravel::Result<AuthorizationContext> {
    let store = authority.identities();
    let verify = async |_: &mut db::AnyTransaction<'_>, _: EntityIdentity| Ok(true);
    // Disposable fixture only: explicit bootstrap of newly encountered
    // actors. Never use this helper as a production authentication adapter.
    if let Ok(context) = store
        .verify_context(identity, AuthenticationMethod::Mfa, 900, verify)
        .await
    {
        return Ok(context);
    }
    store.enroll_actor(identity, verify).await?;
    store
        .verify_context(identity, AuthenticationMethod::Mfa, 900, verify)
        .await
}
pub(super) async fn verified_context(
    b: AuthorizationBoundary,
    identity: EntityIdentity,
) -> laravel::Result<AuthorizationContext> {
    assert_eq!(b, identity.boundary());
    fixture_context(&authority_for(b), identity).await
}
pub(super) fn authority_for(b: AuthorizationBoundary) -> Authority {
    Authority::new(fixture_registry(b), "authority_test").unwrap()
}
pub(super) fn bigint_authority() -> Authority {
    authority_for(boundary(1_i64))
}
pub(super) fn uuid_authority() -> Authority {
    authority_for(boundary(Uuid::from_u128(1)))
}
pub(super) async fn initialize(b: AuthorizationBoundary, version: i64) -> laravel::Result<()> {
    authority_for(b).revisions().initialize(b, version).await
}

pub(super) struct File {
    pub(super) id: i64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ability {
    View,
    Update,
}
impl Resource for File {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_files";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}

#[cfg(feature = "dynamic-policy")]
pub(super) struct CustomObject;
#[cfg(feature = "dynamic-policy")]
impl Resource for CustomObject {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "authority_test_custom_objects";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "object_kind",
            kind: Kind::Text,
        },
        Field {
            name: "number_slot",
            kind: Kind::Integer,
        },
        Field {
            name: "text_slot",
            kind: Kind::Text,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}

#[cfg(feature = "dynamic-policy")]
impl DynamicResource for CustomObject {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        match name {
            "view" => Some(Ability::View),
            "update" => Some(Ability::Update),
            _ => None,
        }
    }
}
