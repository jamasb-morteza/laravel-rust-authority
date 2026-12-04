//! Consumer-facing example. No internal crate imports or tenant model.
use laravel_authority::*;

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
struct Team;
impl EntityModel for Team {
    type Id = i64;
    const ALIAS: &'static str = "team";
}
impl Resource for Team {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "teams";
    const AUTHORITY_KEY: &'static str = "team";
    const FIELDS: &'static [Field] = &[Field {
        name: "id",
        kind: Kind::Integer,
    }];
}
struct Document;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
    Assign,
    #[cfg(feature = "laravel")]
    Create,
    #[cfg(feature = "laravel")]
    Delete,
    #[cfg(feature = "laravel")]
    Edit,
}
#[cfg(feature = "dynamic-policy")]
impl DynamicResource for Document {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "object_kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        (name == "view").then_some(Ability::View)
    }
}
impl Resource for Document {
    type Id = i64;
    type Ability = Ability;
    const TABLE: &'static str = "documents";
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "object_kind",
            kind: Kind::Text,
        },
        Field {
            name: "owner_type",
            kind: Kind::Text,
        },
        Field {
            name: "owner_id",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
        Field {
            name: "owner_uuid",
            kind: Kind::Uuid,
        },
    ];
}

#[cfg(feature = "laravel")]
struct ViewDocument;
#[cfg(feature = "laravel")]
impl AbilityMarker<Document> for ViewDocument {
    const ABILITY: Ability = Ability::View;
}

#[cfg(feature = "laravel")]
struct EditDocument;
#[cfg(feature = "laravel")]
impl AbilityMarker<Document> for EditDocument {
    const ABILITY: Ability = Ability::Edit;
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = BoundaryConfig::new("example", "primary", BoundaryMode::Standalone)?;
    let registry = IdentityRegistry::new(
        config,
        vec![
            EntityType {
                alias: User::ALIAS,
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    actor: true,
                    principal: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: Contact::ALIAS,
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    principal: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: "team",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    resource: true,
                    relationship_node: true,
                    ..Default::default()
                },
            },
            EntityType {
                alias: Document::AUTHORITY_KEY,
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    resource: true,
                    relationship_node: true,
                    ..Default::default()
                },
            },
        ],
    )?;
    let boundary = config.resolve(None)?;
    // Example values only. Real hosts must verify current authenticated actor.
    let user = registry.resolve_model(boundary, ModelId::<User>::new(42))?;
    let contact = registry.resolve_model(boundary, ModelId::<Contact>::new(42))?;
    assert_ne!(user, contact);
    let ctx = registry.from_verified_direct_actor(user)?;
    let organizational = ValidatedPolicy::<Document>::new(vec![Rule::require(
        Ability::Assign,
        TypedMorphField::<Document, i64>::new("owner_type", "owner_id")
            .related_to::<Team>("member"),
    )])?;
    organizational.validate_relationship_targets(&registry)?;

    assert!(registry.from_verified_direct_actor(contact).is_err());
    let owner = TypedMorphField::<Document, i64>::new("owner_type", "owner_id");
    let locked = TypedField::<Document, bool>::new("locked");
    let transition =
        TransitionConstraint::new(locked.before().eq(false).and(locked.after().eq(true)))?;
    let old = TransitionSnapshot::from([("locked", TransitionValue::Boolean(false))]);
    let new = TransitionSnapshot::from([("locked", TransitionValue::Boolean(true))]);
    assert!(transition.allows(&old, &new));
    let rules = vec![
        Rule::allow(Ability::View, owner.eq_principal()),
        Rule::deny(Ability::View, locked.eq(true)),
    ];
    let policy = ValidatedPolicy::new(rules.clone())?;
    let plan = policy.bind_authorization(&ctx, Ability::View)?;
    let row = Row::from([
        ("id", Value::Integer(1)),
        ("owner_type", Value::Text("user")),
        ("owner_id", Value::Integer(42)),
        ("locked", Value::Boolean(false)),
    ]);
    assert!(plan.check(&row).allowed());
    let mut contact_row = row;
    contact_row.insert("owner_type", Value::Text("contact"));
    assert!(!plan.check(&contact_row).allowed());

    #[cfg(feature = "laravel")]
    {
        // App-owned connection name. Host registers the native provider, runs
        // migrations on this connection, provisions the boundary and catalog.
        let authority = Authority::new(registry, "postgres").map_err(|e| format!("{e:?}"))?;
        let _proof_policy = AuthorizedPolicy::<Document, ViewDocument>::new(
            authority
                .policy(1, Ability::View, rules.clone(), 64)
                .map_err(|e| format!("{e:?}"))?,
            vec![
                FieldRule::new(
                    locked,
                    vec![Rule::allow(Ability::View, TypedExpr::always())],
                )
                .map_err(|e| format!("{e:?}"))?,
            ],
        )
        .map_err(|e| format!("{e:?}"))?;
        let projection = FieldProjection::new(
            authority
                .policy(1, Ability::View, rules.clone(), 64)
                .map_err(|e| format!("{e:?}"))?,
            vec![
                FieldRule::new(
                    locked,
                    vec![Rule::allow(Ability::View, TypedExpr::always())],
                )
                .map_err(|e| format!("{e:?}"))?,
            ],
        )
        .map_err(|e| format!("{e:?}"))?;
        let request = SearchRequest {
            filters: vec![SearchFilter::Compare {
                field: "locked".into(),
                op: Compare::Eq,
                value: TransitionValue::Boolean(false),
            }],
            sort: vec![SearchSort {
                field: "locked".into(),
                direction: SortDirection::Asc,
            }],
        };
        // Compile the actual request-facing call, but do not execute in the
        // standalone smoke example: host must issue live verified evidence.
        let _search = async {
            let scope = projection.search(&ctx, &request).await?;
            scope.page_fields(0, 50, &["locked"]).await
        };
        // A separate capability to create inside an authorized team.
        // Host allocates a fresh ID, verifies actor/target membership and
        // defines the team ownership discriminator and domain defaults.
        let owner_type = TypedField::<Document, &'static str>::new("owner_type");
        let _create = CreatePolicy::new(
            authority
                .policy::<Team>(
                    1,
                    Ability::Create,
                    vec![Rule::allow(
                        Ability::Create,
                        TypedExpr::related("create_documents"),
                    )],
                    64,
                )
                .map_err(|e| format!("{e:?}"))?,
            authority
                .policy::<Document>(
                    1,
                    Ability::Create,
                    vec![Rule::allow(
                        Ability::Create,
                        owner_type.eq("team").and(!locked.eq(true)),
                    )],
                    64,
                )
                .map_err(|e| format!("{e:?}"))?,
            vec![
                FieldRule::new(
                    owner_type,
                    vec![Rule::allow(Ability::Create, owner_type.eq("team"))],
                )
                .map_err(|e| format!("{e:?}"))?,
                FieldRule::new(locked, vec![Rule::allow(Ability::Create, !locked.eq(true))])
                    .map_err(|e| format!("{e:?}"))?,
            ],
        )
        .and_then(|policy| policy.with_anchor_field(TypedField::<Document, i64>::new("owner_id")))
        .map_err(|e| format!("{e:?}"))?;
        let _delete = DeletePolicy::new(
            authority
                .policy::<Document>(
                    1,
                    Ability::Delete,
                    vec![Rule::allow(
                        Ability::Delete,
                        owner.eq_principal().and(!locked.eq(true)),
                    )],
                    64,
                )
                .map_err(|e| format!("{e:?}"))?,
        )
        .map_err(|e| format!("{e:?}"))?;
        let edit = MutationPolicy::new(
            authority
                .policy::<Document>(
                    1,
                    Ability::Edit,
                    vec![Rule::allow(Ability::Edit, owner.eq_principal())],
                    64,
                )
                .map_err(|e| format!("{e:?}"))?,
            &["locked"],
            owner.eq_principal(),
        )
        .map_err(|e| format!("{e:?}"))?;
        let _edit = AuthorizedMutationPolicy::<Document, EditDocument>::new(edit)
            .map_err(|e| format!("{e:?}"))?;
        let _provider = AuthorityServiceProvider::new(authority.clone());
        let catalog = PermissionCatalog::<Document>::new(vec![
            Permission::new(Ability::View, "documents.view")
                .with_grants()
                .with_relation("viewer"),
        ])?;
        let _role_administration = authority
            .role_administration(1)
            .map_err(|e| format!("{e:?}"))?;
        let _mode = RoleAdminMode::ManageWithApproval;
        // Never treat client input as a verified approval or context.
        let _decision = RoleAdminDecision::Denied;
        let _audit = authority.audit();
        let _request_authority = authority
            .clone()
            .with_audit_correlation(Uuid::from_u128(42));
        let _duties = authority
            .duties::<Document>()
            .map_err(|e| format!("{e:?}"))?;
        let _action = DutyAction::new("approve").map_err(|e| format!("{e:?}"))?;
        #[cfg(feature = "dynamic-policy")]
        {
            let _registry = authority.dynamic_schemas();
            let _manifest=_registry.prepare::<Document>(
                "object custom_documents discriminator object_kind; field closed boolean locked;
                 ability read_custom view; permission read_custom relationships grants; require read_custom when closed == false;"
            ).map_err(|e|format!("{e:?}"))?;
        }
        let source = MutationPolicy::new(
            authority
                .policy::<Document>(
                    1,
                    Ability::Assign,
                    vec![Rule::allow(Ability::Assign, owner.eq_principal())],
                    64,
                )
                .map_err(|e| format!("{e:?}"))?,
            &["owner_type", "owner_id", "owner_uuid"],
            TypedExpr::always(),
        )
        .map_err(|e| format!("{e:?}"))?;
        let source = source
            .with_transition(TransitionConstraint::new(locked.unchanged())?)
            .map_err(|e| format!("{e:?}"))?;
        let target = authority
            .policy::<Team>(
                1,
                Ability::Assign,
                vec![Rule::allow(
                    Ability::Assign,
                    TypedExpr::related("assignable"),
                )],
                64,
            )
            .map_err(|e| format!("{e:?}"))?;
        let _assignment: TargetAssignmentPolicy<Document, Team> = TargetAssignmentPolicy::new(
            source,
            target,
            TypedIdentityField::new("owner_type", "owner_id", "owner_uuid"),
        )
        .map_err(|e| format!("{e:?}"))?;
        let _scope = authority
            .policy::<Document>(
                1,
                Ability::View,
                vec![Rule::allow(
                    Ability::View,
                    TypedMorphField::<Document, i64>::new("owner_type", "owner_id")
                        .related_to::<Team>("member"),
                )],
                64,
            )
            .map_err(|e| format!("{e:?}"))?;
        let _rbac = authority.rbac(catalog.clone());
        let _grants = authority.grants(catalog.clone());
        let _relations = authority.relationships();
        let _policy = authority
            .policy_with_permissions(1, Ability::View, rules, catalog, 64)
            .map_err(|e| format!("{e:?}"))?;
    }
    Ok(())
}
