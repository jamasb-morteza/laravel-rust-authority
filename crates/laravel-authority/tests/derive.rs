#![cfg(feature = "derive")]
#![allow(dead_code)]
use laravel_authority::*;

#[derive(AuthorityEntity)]
#[authority(alias = "user", id = i64)]
struct User;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
    Edit,
}

#[derive(AuthorityResource)]
#[authority(table = "documents", key = "document", ability = Ability)]
struct Document {
    #[authority(id, column = "document_id")]
    id: Uuid,
    #[authority(tenant)]
    tenant_id: i64,
    owner_id: i64,
    title: Option<String>,
    locked: bool,
    #[authority(skip)]
    local_cache: Vec<u8>,
}

#[test]
fn derived_schema_is_usable_by_the_existing_engine() {
    assert_eq!(Document::TABLE, "documents");
    assert_eq!(Document::AUTHORITY_KEY, "document");
    assert_eq!(Document::ID_FIELD, "document_id");
    assert_eq!(Document::TENANT_FIELD, Some("tenant_id"));
    assert_eq!(Document::TENANT_KIND, Some(Kind::Integer));
    assert_eq!(Document::FIELDS.len(), 5);
    assert_eq!(Document::FIELD_TITLE.name(), "title");
    let id = ResourceId::<Document>::new(Uuid::from_u128(1));
    assert_eq!(id.value(), Uuid::from_u128(1));
    let registry = IdentityRegistry::new(
        BoundaryConfig::new(
            "derive_test",
            "primary",
            BoundaryMode::Tenant(IdKind::BigInt),
        )
        .unwrap(),
        vec![EntityType {
            alias: User::ALIAS,
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let boundary = registry.config().resolve(Some(1_i64.into())).unwrap();
    let actor = registry
        .resolve_model(boundary, ModelId::<User>::new(7))
        .unwrap();
    let ctx = registry.from_verified_direct_actor(actor).unwrap();
    let policy = ValidatedPolicy::new(vec![
        Rule::allow(
            Ability::Read,
            Document::FIELD_OWNER_ID.eq_principal_of::<User>(),
        ),
        Rule::deny(Ability::Read, Document::FIELD_LOCKED.eq(true)),
    ])
    .unwrap();
    let plan = policy.bind_authorization(&ctx, Ability::Read).unwrap();
    let row = Row::from([
        ("document_id", Value::Uuid(id.value())),
        ("tenant_id", Value::Integer(1)),
        ("owner_id", Value::Integer(7)),
        ("locked", Value::Boolean(false)),
    ]);
    assert!(plan.check(&row).allowed());
    let mut row = row;
    row.insert("tenant_id", Value::Integer(2));
    assert!(!plan.check(&row).allowed());
}

#[derive(AuthorityResource)]
#[authority(table="notes",ability=Ability)]
struct Note {
    #[authority(id)]
    id: i64,
    body: String,
}
#[test]
fn standalone_is_not_a_fake_tenant() {
    assert_eq!(Note::TENANT_FIELD, None);
    assert_eq!(Note::TENANT_KIND, None);
    assert_eq!(Note::AUTHORITY_KEY, "notes");
    assert_eq!(Note::FIELD_BODY.name(), "body");
    assert!(ValidatedPolicy::<Note>::new(vec![]).is_ok());
}

#[cfg(feature = "laravel")]
#[derive(AuthorityAbility)]
#[authority(resource=Document,ability=Ability::Edit)]
struct EditDocument;
#[cfg(feature = "laravel")]
#[test]
fn marker_is_branded_to_exact_ability() {
    assert!(<EditDocument as AbilityMarker<Document>>::ABILITY == Ability::Edit);
}
