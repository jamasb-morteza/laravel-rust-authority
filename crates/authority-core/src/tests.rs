use super::*;
struct File;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
    Delete,
}
impl Resource for File {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "files";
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

struct UserModel;
impl EntityModel for UserModel {
    type Id = i64;
    const ALIAS: &'static str = "user";
}
struct UuidUserModel;
impl EntityModel for UuidUserModel {
    type Id = Uuid;
    const ALIAS: &'static str = "uuid_user";
}

fn fixture_context(
    tenant: SecurityId,
    id: SecurityId,
    alias: &'static str,
) -> AuthorizationContext {
    let config = BoundaryConfig::new(
        "default_app",
        "primary",
        BoundaryMode::Tenant(tenant.kind()),
    )
    .unwrap();
    let registry = IdentityRegistry::new(
        config,
        vec![EntityType {
            alias,
            id_kind: id.kind(),
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let identity = registry
        .resolve(config.resolve(Some(tenant)).unwrap(), alias, id)
        .unwrap();
    registry.from_verified_direct_actor(identity).unwrap()
}
fn context() -> AuthorizationContext {
    fixture_context(1_i64.into(), 7_i64.into(), "user")
}
fn rules() -> Vec<Rule<File>> {
    vec![
        Rule {
            ability: Ability::View,
            effect: Effect::Allow,
            when: Expr::Eq("owner_id", Operand::PrincipalOf("user", Kind::Integer)),
        },
        Rule {
            ability: Ability::View,
            effect: Effect::Deny,
            when: Expr::Eq("locked", Operand::Literal(Value::Boolean(true))),
        },
    ]
}
fn row(t: i64, o: i64, l: bool) -> Row {
    BTreeMap::from([
        ("id", Value::Integer(1)),
        ("tenant_id", Value::Integer(t)),
        ("owner_id", Value::Integer(o)),
        ("locked", Value::Boolean(l)),
    ])
}
#[test]
fn owner_allowed() {
    assert_eq!(
        compile::<File>(&context(), Ability::View, &rules())
            .unwrap()
            .check(&row(1, 7, false)),
        Decision::Allowed
    );
}
#[test]
fn tenant_and_deny_precedence() {
    let p = compile::<File>(&context(), Ability::View, &rules()).unwrap();
    for r in [row(2, 7, false), row(1, 7, true), row(1, 8, false)] {
        assert_eq!(p.check(&r), Decision::Denied);
    }
}
#[test]
fn default_deny_and_other_ability() {
    assert_eq!(
        compile::<File>(&context(), Ability::Delete, &rules())
            .unwrap()
            .check(&row(1, 7, false)),
        Decision::Denied
    );
}
#[test]
fn missing_deny_field_is_indeterminate() {
    let mut r = row(1, 7, false);
    r.remove("locked");
    assert_eq!(
        compile::<File>(&context(), Ability::View, &rules())
            .unwrap()
            .check(&r),
        Decision::Indeterminate
    );
}
#[test]
fn type_mismatch_and_injection_rejected() {
    for name in ["locked", "owner_id; drop table files"] {
        let r = [Rule {
            ability: Ability::View,
            effect: Effect::Allow,
            when: Expr::Eq(name, Operand::PrincipalOf("user", Kind::Integer)),
        }];
        assert!(matches!(
            compile::<File>(&context(), Ability::View, &r),
            Err(Error::InvalidExpression)
        ));
    }
}
#[test]
fn missing_under_negation() {
    let r = [Rule {
        ability: Ability::View,
        effect: Effect::Allow,
        when: Expr::Not(Box::new(Expr::Eq(
            "locked",
            Operand::Literal(Value::Boolean(true)),
        ))),
    }];
    let mut data = row(1, 7, false);
    data.remove("locked");
    assert_eq!(
        compile::<File>(&context(), Ability::View, &r)
            .unwrap()
            .check(&data),
        Decision::Indeterminate
    );
}
#[test]
fn empty_and_depth_rejected() {
    let mut e = Expr::Eq("owner_id", Operand::PrincipalOf("user", Kind::Integer));
    for _ in 0..34 {
        e = Expr::Not(Box::new(e));
    }
    for when in [Expr::All(vec![]), e] {
        assert!(
            compile::<File>(
                &context(),
                Ability::View,
                &[Rule {
                    ability: Ability::View,
                    effect: Effect::Allow,
                    when
                }]
            )
            .is_err()
        );
    }
}

const OWNER: TypedField<File, i64> = TypedField::new("owner_id");
const LOCKED: TypedField<File, bool> = TypedField::new("locked");
const TENANT: TypedField<File, i64> = TypedField::new("tenant_id");

#[test]
fn typed_dsl_constraints_and_explanations() {
    let rules = vec![
        Rule::allow(
            Ability::View,
            OWNER
                .eq_principal_of::<UserModel>()
                .or(OWNER.one_of([8, 9])),
        ),
        Rule::deny(Ability::View, LOCKED.eq(true)),
        Rule::require(
            Ability::View,
            OWNER.ge(7).and(OWNER.lt(9)).and(TENANT.eq_tenant()),
        ),
    ];
    let policy = ValidatedPolicy::new(rules).unwrap();
    let plan = policy
        .bind_authorization(&context(), Ability::View)
        .unwrap();
    for (r, reason) in [
        (row(1, 7, false), Reason::Allowed),
        (row(1, 8, false), Reason::Allowed),
        (row(1, 9, false), Reason::RequiredConstraint),
        (row(1, 7, true), Reason::ExplicitDeny),
        (row(2, 7, false), Reason::AuthorizationBoundary),
    ] {
        assert_eq!(plan.explain(&r).reason, reason);
    }
    let no_match = ValidatedPolicy::new(vec![Rule::allow(Ability::View, OWNER.eq(42))]).unwrap();
    assert_eq!(
        no_match
            .bind_authorization(&context(), Ability::View)
            .unwrap()
            .explain(&row(1, 7, false))
            .reason,
        Reason::NoApplicableAllow
    );
}

#[test]
fn constant_folding_preserves_required_attributes() {
    let policy = ValidatedPolicy::new(vec![
        Rule::allow(Ability::View, TypedExpr::always().or(LOCKED.eq(false))),
        Rule::deny(Ability::View, TypedExpr::never().and(OWNER.eq(7))),
    ])
    .unwrap();
    let plan = policy
        .bind_authorization(&context(), Ability::View)
        .unwrap();
    let mut r = row(1, 7, false);
    assert!(plan.check(&r).allowed());
    r.remove("locked");
    assert_eq!(plan.explain(&r).reason, Reason::MissingOrInvalidAttribute);
    r.insert("locked", Value::Boolean(false));
    r.remove("owner_id");
    assert_eq!(plan.check(&r), Decision::Indeterminate);
}
#[test]
fn validation_checks_inactive_abilities_and_field_declarations() {
    let wrong = TypedField::<File, bool>::new("owner_id");
    let wrong2 = TypedField::<File, bool>::new("tenant_id");
    assert!(matches!(
        ValidatedPolicy::new(vec![
            Rule::allow(Ability::View, TypedExpr::always()),
            Rule::allow(Ability::Delete, wrong.eq_field(wrong2)),
        ]),
        Err(Error::InvalidExpression)
    ));
    assert!(
        compile::<File>(
            &context(),
            Ability::View,
            &[
                Rule::allow(Ability::View, TypedExpr::always()),
                Rule {
                    ability: Ability::Delete,
                    effect: Effect::Allow,
                    when: Expr::Eq("unknown", Operand::PrincipalOf("user", Kind::Integer))
                },
            ]
        )
        .is_err()
    );
}
#[test]
fn list_validation_and_ordered_comparison() {
    assert!(matches!(
        ValidatedPolicy::new(vec![Rule::allow(
            Ability::View,
            OWNER.one_of(std::iter::repeat(7))
        )]),
        Err(Error::ComplexityLimit)
    ));
    assert!(matches!(
        ValidatedPolicy::new(vec![Rule::allow(Ability::View, OWNER.one_of([]))]),
        Err(Error::InvalidExpression)
    ));
    assert!(matches!(
        ValidatedPolicy::new(vec![Rule::<File> {
            ability: Ability::View,
            effect: Effect::Allow,
            when: Expr::Compare(
                "locked",
                Compare::Gt,
                Operand::Literal(Value::Boolean(true))
            )
        }]),
        Err(Error::InvalidExpression)
    ));
    let plan = compile::<File>(
        &context(),
        Ability::View,
        &[Rule::allow(
            Ability::View,
            OWNER.ge_field(TENANT).and(OWNER.ne_field(TENANT)),
        )],
    )
    .unwrap();
    assert!(plan.check(&row(1, 7, false)).allowed());
    assert!(!plan.check(&row(1, 1, false)).allowed());
}

struct UuidFile;
impl Resource for UuidFile {
    type Ability = Ability;
    type Id = Uuid;
    const TABLE: &'static str = "uuid_files";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Uuid);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Uuid,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "owner_id",
            kind: Kind::Uuid,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}

#[test]
fn uuid_context_and_resource_id() {
    let (tenant, owner, id) = (Uuid::from_u128(1), Uuid::from_u128(7), Uuid::from_u128(8));
    let context = fixture_context(tenant.into(), owner.into(), "uuid_user");
    let owner_field = TypedField::<UuidFile, Uuid>::new("owner_id");
    let plan = compile::<UuidFile>(
        &context,
        Ability::View,
        &[Rule::allow(
            Ability::View,
            owner_field.eq_principal_of::<UuidUserModel>(),
        )],
    )
    .unwrap();
    let mut r = Row::from([
        ("id", Value::Uuid(id)),
        ("tenant_id", Value::Uuid(tenant)),
        ("owner_id", Value::Uuid(owner)),
    ]);
    assert!(plan.check(&r).allowed());
    r.insert("tenant_id", Value::Uuid(Uuid::from_u128(2)));
    assert_eq!(plan.explain(&r).reason, Reason::AuthorizationBoundary);
    assert_ne!(1_i64.revision_key(), tenant.revision_key());
    assert_eq!(ResourceId::<UuidFile>::new(id).value(), id);
}

#[test]
fn permission_catalog_is_validated_and_row_evaluation_stays_indeterminate() {
    let catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_relation("viewer"),
    ])
    .unwrap();
    assert_eq!(catalog.relation_for(Ability::View), Some("viewer"));
    assert_eq!(catalog.key_for(Ability::View), Some("files.view"));
    assert!(
        PermissionCatalog::<File>::new(vec![
            Permission::new(Ability::View, "files.view"),
            Permission::new(Ability::View, "files.read"),
        ])
        .is_err()
    );
    assert!(
        PermissionCatalog::<File>::new(vec![
            Permission::new(Ability::View, "files.view"),
            Permission::new(Ability::Delete, "files.view"),
        ])
        .is_err()
    );
    assert!(
        PermissionCatalog::<File>::new(vec![Permission::new(Ability::View, "files..view"),])
            .is_err()
    );
    assert!(
        PermissionCatalog::<File>::new(vec![
            Permission::new(Ability::View, "files.view").with_relation("Viewer"),
        ])
        .is_err()
    );

    let policy = ValidatedPolicy::new(vec![Rule {
        ability: Ability::View,
        effect: Effect::Deny,
        when: Expr::Eq("locked", Operand::Literal(Value::Boolean(true))),
    }])
    .unwrap();
    let plan = policy
        .bind_with_permissions(&context(), Ability::View, &catalog)
        .unwrap();
    assert!(plan.requires_permission_state());
    assert!(
        !policy
            .bind_authorization(&context(), Ability::View)
            .unwrap()
            .requires_permission_state()
    );
    let always_denied =
        ValidatedPolicy::new(vec![Rule::deny(Ability::View, TypedExpr::<File>::always())]).unwrap();
    let normalized = always_denied
        .bind_with_permissions(&context(), Ability::View, &catalog)
        .unwrap();
    assert_eq!(normalized.predicate(), &Predicate::Constant(false));
    assert!(normalized.requires_permission_state());
    assert_eq!(plan.check(&row(1, 7, true)), Decision::Denied);
    assert_eq!(plan.explain(&row(1, 7, true)).reason, Reason::ExplicitDeny);
    assert_eq!(plan.check(&row(1, 7, false)), Decision::Indeterminate);
    assert_eq!(
        plan.explain(&row(1, 7, false)).reason,
        Reason::ExternalAuthorizationRequired
    );
    let required = ValidatedPolicy::new(vec![Rule::require(Ability::View, OWNER.eq(99))]).unwrap();
    let required_plan = required
        .bind_with_permissions(&context(), Ability::View, &catalog)
        .unwrap();
    assert_eq!(
        required_plan.explain(&row(1, 7, false)).reason,
        Reason::RequiredConstraint
    );
    assert_eq!(plan.check(&row(2, 7, false)), Decision::Denied);
}

struct StandaloneDocument;
impl Resource for StandaloneDocument {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "documents";
    const AUTHORITY_KEY: &'static str = "documents";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_type",
            kind: Kind::Text,
        },
        Field {
            name: "owner_id_bigint",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id_uuid",
            kind: Kind::Uuid,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
    ];
}
const DOCUMENT_OWNER: TypedIdentityField<StandaloneDocument> =
    TypedIdentityField::new("owner_type", "owner_id_bigint", "owner_id_uuid");

struct RegisteredUser;
impl EntityModel for RegisteredUser {
    type Id = i64;
    const ALIAS: &'static str = "user";
}
struct RegisteredContact;
impl EntityModel for RegisteredContact {
    type Id = i64;
    const ALIAS: &'static str = "contact";
}
fn standalone_registry() -> (
    IdentityRegistry,
    AuthorizationBoundary,
    EntityIdentity,
    EntityIdentity,
) {
    let config =
        BoundaryConfig::new("authority_demo", "primary", BoundaryMode::Standalone).unwrap();
    let registry = IdentityRegistry::new(
        config,
        vec![
            EntityType {
                alias: "user",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    actor: true,
                    principal: true,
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
                    actor: true,
                    principal: true,
                    ..Default::default()
                },
            },
        ],
    )
    .unwrap();
    let boundary = config.resolve(None).unwrap();
    let user = registry
        .resolve_model(boundary, ModelId::<RegisteredUser>::new(42))
        .unwrap();
    let contact = registry
        .resolve_model(boundary, ModelId::<RegisteredContact>::new(42))
        .unwrap();
    (registry, boundary, user, contact)
}

struct TenantDocument;
impl Resource for TenantDocument {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "tenant_documents";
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
            name: "owner_type",
            kind: Kind::Text,
        },
        Field {
            name: "owner_id_bigint",
            kind: Kind::Integer,
        },
        Field {
            name: "owner_id_uuid",
            kind: Kind::Uuid,
        },
    ];
}
const TENANT_DOCUMENT_OWNER: TypedIdentityField<TenantDocument> =
    TypedIdentityField::new("owner_type", "owner_id_bigint", "owner_id_uuid");

fn document_row(
    id: i64,
    owner_type: &'static str,
    bigint_id: Option<i64>,
    uuid_id: Option<Uuid>,
    locked: bool,
) -> Row {
    let mut row = Row::from([
        ("id", Value::Integer(id)),
        ("owner_type", Value::Text(owner_type)),
        ("locked", Value::Boolean(locked)),
    ]);
    if let Some(id) = bigint_id {
        row.insert("owner_id_bigint", Value::Integer(id));
    }
    if let Some(id) = uuid_id {
        row.insert("owner_id_uuid", Value::Uuid(id));
    }
    row
}

#[test]
fn standalone_resource_has_no_tenant_or_principal_type_contract() {
    let (registry, boundary, user, contact) = standalone_registry();
    assert_eq!(boundary.tenant(), None);
    assert_eq!(StandaloneDocument::TENANT_FIELD, None);
    assert_eq!(StandaloneDocument::TENANT_KIND, None);
    assert!(!registry.entity_type("contact").unwrap().eligibility.actor);

    let context = registry.from_verified_direct_actor(user).unwrap();
    let policy = ValidatedPolicy::new(vec![
        Rule::allow(Ability::View, DOCUMENT_OWNER.eq_principal()),
        Rule::deny(
            Ability::View,
            TypedField::<StandaloneDocument, bool>::new("locked").eq(true),
        ),
    ])
    .unwrap();
    let plan = policy.bind_authorization(&context, Ability::View).unwrap();

    assert_eq!(
        plan.check(&document_row(1, "user", Some(42), None, false)),
        Decision::Allowed
    );
    assert_eq!(
        plan.check(&document_row(2, "contact", Some(42), None, false)),
        Decision::Denied
    );
    assert_eq!(
        plan.check(&document_row(3, "user", Some(43), None, false)),
        Decision::Denied
    );
    assert_eq!(
        plan.check(&document_row(4, "user", Some(42), None, true)),
        Decision::Denied
    );
    assert_eq!(
        plan.check(&document_row(
            5,
            "service_account",
            None,
            Some(Uuid::from_u128(42)),
            false
        )),
        Decision::Denied
    );

    let explicit_contact = ValidatedPolicy::new(vec![Rule::allow(
        Ability::View,
        DOCUMENT_OWNER.eq_identity(contact),
    )])
    .unwrap()
    .bind_authorization(&context, Ability::View)
    .unwrap();
    assert_eq!(
        explicit_contact.check(&document_row(2, "contact", Some(42), None, false)),
        Decision::Allowed
    );
    assert_eq!(
        explicit_contact.check(&document_row(1, "user", Some(42), None, false)),
        Decision::Denied
    );
}

#[test]
fn optional_tenancy_uses_the_same_identity_aware_resource_contract() {
    let config = BoundaryConfig::new(
        "authority_tenant_demo",
        "primary",
        BoundaryMode::Tenant(IdKind::BigInt),
    )
    .unwrap();
    let registry = IdentityRegistry::new(
        config,
        vec![EntityType {
            alias: "user",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                actor: true,
                principal: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    assert_eq!(config.resolve(None), Err(IdentityError::MissingTenant));
    let boundary = config.resolve(Some(7_i64.into())).unwrap();
    let actor = registry.resolve(boundary, "user", 42_i64.into()).unwrap();
    let context = registry.from_verified_direct_actor(actor).unwrap();
    let policy = ValidatedPolicy::new(vec![Rule::allow(
        Ability::View,
        TENANT_DOCUMENT_OWNER.eq_principal(),
    )])
    .unwrap();
    let plan = policy.bind_authorization(&context, Ability::View).unwrap();

    let in_boundary = Row::from([
        ("id", Value::Integer(1)),
        ("tenant_id", Value::Integer(7)),
        ("owner_type", Value::Text("user")),
        ("owner_id_bigint", Value::Integer(42)),
    ]);
    let outside_boundary = Row::from([
        ("id", Value::Integer(2)),
        ("tenant_id", Value::Integer(8)),
        ("owner_type", Value::Text("user")),
        ("owner_id_bigint", Value::Integer(42)),
    ]);
    assert_eq!(plan.check(&in_boundary), Decision::Allowed);
    assert_eq!(
        plan.explain(&outside_boundary).reason,
        Reason::AuthorizationBoundary
    );

    let standalone_config =
        BoundaryConfig::new("authority_tenant_demo", "primary", BoundaryMode::Standalone).unwrap();
    let standalone_registry = IdentityRegistry::new(
        standalone_config,
        vec![EntityType {
            alias: "user",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                actor: true,
                principal: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let standalone_actor = standalone_registry
        .resolve(
            standalone_config.resolve(None).unwrap(),
            "user",
            42_i64.into(),
        )
        .unwrap();
    let standalone_context = standalone_registry
        .from_verified_direct_actor(standalone_actor)
        .unwrap();
    assert_eq!(
        policy
            .bind_authorization(&standalone_context, Ability::View)
            .err(),
        Some(Error::BoundaryMismatch)
    );
}

#[test]
fn identity_context_rejects_resource_and_identity_boundary_mismatch() {
    let (registry, _boundary, user, contact) = standalone_registry();
    let context = registry.from_verified_direct_actor(user).unwrap();
    let policy = ValidatedPolicy::new(vec![Rule::allow(
        Ability::View,
        DOCUMENT_OWNER.eq_identity(contact),
    )])
    .unwrap();

    let other_config =
        BoundaryConfig::new("other_app", "primary", BoundaryMode::Standalone).unwrap();
    let other_registry = IdentityRegistry::new(
        other_config,
        vec![EntityType {
            alias: "contact",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let other_boundary = other_config.resolve(None).unwrap();
    let other_contact = other_registry
        .resolve(other_boundary, "contact", 42_i64.into())
        .unwrap();
    let foreign_policy = ValidatedPolicy::new(vec![Rule::allow(
        Ability::View,
        DOCUMENT_OWNER.eq_identity(other_contact),
    )])
    .unwrap();
    assert_eq!(
        foreign_policy
            .bind_authorization(&context, Ability::View)
            .err(),
        Some(Error::BoundaryMismatch)
    );

    let other_storage =
        BoundaryConfig::new("authority_demo", "replica", BoundaryMode::Standalone).unwrap();
    let other_storage_registry = IdentityRegistry::new(
        other_storage,
        vec![EntityType {
            alias: "user",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                actor: true,
                principal: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let other_storage_actor = other_storage_registry
        .resolve(other_storage.resolve(None).unwrap(), "user", 42_i64.into())
        .unwrap();
    let other_storage_context = other_storage_registry
        .from_verified_direct_actor(other_storage_actor)
        .unwrap();
    assert_eq!(
        policy
            .bind_authorization(&other_storage_context, Ability::View)
            .err(),
        Some(Error::BoundaryMismatch)
    );
}

#[test]
fn single_type_owner_mapping_rejects_other_entity_with_same_id() {
    let ctx = fixture_context(1_i64.into(), 7_i64.into(), "contact");
    let policy = ValidatedPolicy::new(rules()).unwrap();
    let plan = policy.bind_authorization(&ctx, Ability::View).unwrap();
    assert_eq!(plan.check(&row(1, 7, false)), Decision::Denied);
}

#[test]
fn malformed_polymorphic_owner_fails_closed_even_under_negation_or_folding() {
    let (registry, _, user, _) = standalone_registry();
    let ctx = registry.from_verified_direct_actor(user).unwrap();
    let policy = ValidatedPolicy::new(vec![Rule::allow(
        Ability::View,
        TypedExpr::always().or(!DOCUMENT_OWNER.eq_principal()),
    )])
    .unwrap();
    let plan = policy.bind_authorization(&ctx, Ability::View).unwrap();
    let mut missing = document_row(1, "user", None, None, false);
    assert_eq!(plan.check(&missing), Decision::Indeterminate);
    missing.insert("owner_id_bigint", Value::Integer(42));
    missing.insert("owner_id_uuid", Value::Uuid(Uuid::from_u128(42)));
    assert_eq!(plan.check(&missing), Decision::Indeterminate);
    missing.remove("owner_id_uuid");
    assert!(plan.check(&missing).allowed());
}
#[test]
fn conventional_morph_pair_matches_entity_type_and_native_id() {
    let (registry, _, user, _) = standalone_registry();
    let ctx = registry.from_verified_direct_actor(user).unwrap();
    let field = TypedMorphField::<StandaloneDocument, i64>::new("owner_type", "owner_id_bigint");
    let policy =
        ValidatedPolicy::new(vec![Rule::allow(Ability::View, field.eq_principal())]).unwrap();
    let plan = policy.bind_authorization(&ctx, Ability::View).unwrap();
    assert!(
        plan.check(&document_row(1, "user", Some(42), None, false))
            .allowed()
    );
    assert!(
        !plan
            .check(&document_row(1, "contact", Some(42), None, false))
            .allowed()
    );
    assert!(
        !plan
            .check(&document_row(1, "user", None, None, false))
            .allowed()
    );
}

#[test]
fn relationship_constraints_are_external_and_do_not_create_allow() {
    let ctx = context();
    let required = vec![Rule::<File>::require(
        Ability::View,
        TypedExpr::related("team"),
    )];
    let row = Row::from([("id", Value::Integer(1)), ("tenant_id", Value::Integer(1))]);
    let plan = compile(&ctx, Ability::View, &required).unwrap();
    assert!(plan.requires_permission_state());
    assert!(!plan.check(&row).allowed());
    let mut with_allow = required;
    with_allow.push(Rule::allow(Ability::View, TypedExpr::always()));
    let plan = compile(&ctx, Ability::View, &with_allow).unwrap();
    assert_eq!(plan.check(&row), Decision::Indeterminate);
    let folded = compile::<File>(
        &ctx,
        Ability::View,
        &[Rule::allow(
            Ability::View,
            TypedExpr::always().or(TypedExpr::related("team")),
        )],
    )
    .unwrap();
    assert!(folded.requires_permission_state());
    let invalid = ValidatedPolicy::<File>::new(vec![Rule::require(
        Ability::View,
        TypedExpr::related("bad;sql"),
    )]);
    assert!(invalid.is_err());
}

#[test]
fn authentication_method_is_an_explicit_verified_context_constraint() {
    let unverified = context();
    let registry = IdentityRegistry::new(
        BoundaryConfig::new(
            "default_app",
            "primary",
            BoundaryMode::Tenant(IdKind::BigInt),
        )
        .unwrap(),
        vec![EntityType {
            alias: "user",
            id_kind: IdKind::BigInt,
            eligibility: EntityEligibility {
                principal: true,
                actor: true,
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let method = |method| {
        registry
            .from_verified_session(
                unverified.actor(),
                ContextVerification::new(1, 2_000_000_000, method).unwrap(),
            )
            .unwrap()
    };
    let password = method(AuthenticationMethod::Password);
    let mfa = method(AuthenticationMethod::Mfa);
    let rules = vec![
        Rule::<File>::allow(Ability::View, TypedExpr::always()),
        Rule::require(
            Ability::View,
            TypedExpr::authenticated_with(AuthenticationMethod::Mfa),
        ),
    ];
    assert!(compile(&unverified, Ability::View, &rules).is_err());
    assert!(
        !compile(&password, Ability::View, &rules)
            .unwrap()
            .check(&row(1, 7, false))
            .allowed()
    );
    assert!(
        compile(&mfa, Ability::View, &rules)
            .unwrap()
            .check(&row(1, 7, false))
            .allowed()
    );
    let negated = vec![Rule::<File>::allow(
        Ability::View,
        !TypedExpr::authenticated_with(AuthenticationMethod::Mfa),
    )];
    assert!(compile(&unverified, Ability::View, &negated).is_err());
    assert!(ContextVerification::new(0, 2_000_000_000, AuthenticationMethod::Mfa).is_err());
    let catalog = PermissionCatalog::<File>::new(vec![
        Permission::new(Ability::View, "files.view").with_delegation(),
    ])
    .unwrap();
    assert!(
        ValidatedPolicy::new(rules)
            .unwrap()
            .validate_delegation(Ability::View, &catalog)
            .is_err()
    );
}
