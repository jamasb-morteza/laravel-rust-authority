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
    type Tenant = i64;
    type Principal = i64;
    const TABLE: &'static str = "files";
    const TENANT_FIELD: &'static str = "tenant_id";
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
fn context() -> Context {
    Context::from_verified_membership(TenantId(1), PrincipalId(7))
}
fn rules() -> Vec<Rule<File>> {
    vec![
        Rule {
            ability: Ability::View,
            effect: Effect::Allow,
            when: Expr::Eq("owner_id", Operand::Principal),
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
            when: Expr::Eq(name, Operand::Principal),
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
    let mut e = Expr::Eq("owner_id", Operand::Principal);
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
        Rule::allow(Ability::View, OWNER.eq_principal().or(OWNER.one_of([8, 9]))),
        Rule::deny(Ability::View, LOCKED.eq(true)),
        Rule::require(
            Ability::View,
            OWNER.ge(7).and(OWNER.lt(9)).and(TENANT.eq_tenant()),
        ),
    ];
    let policy = ValidatedPolicy::new(rules).unwrap();
    let plan = policy.bind(&context(), Ability::View);
    for (r, reason) in [
        (row(1, 7, false), Reason::Allowed),
        (row(1, 8, false), Reason::Allowed),
        (row(1, 9, false), Reason::RequiredConstraint),
        (row(1, 7, true), Reason::ExplicitDeny),
        (row(2, 7, false), Reason::TenantBoundary),
    ] {
        assert_eq!(plan.explain(&r).reason, reason);
    }
    let no_match = ValidatedPolicy::new(vec![Rule::allow(Ability::View, OWNER.eq(42))]).unwrap();
    assert_eq!(
        no_match
            .bind(&context(), Ability::View)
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
    let plan = policy.bind(&context(), Ability::View);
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
                    when: Expr::Eq("unknown", Operand::Principal)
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
    type Tenant = Uuid;
    type Principal = Uuid;
    const TABLE: &'static str = "uuid_files";
    const TENANT_FIELD: &'static str = "tenant_id";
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
    let context = Context::from_verified_membership(TenantId(tenant), PrincipalId(owner));
    let owner_field = TypedField::<UuidFile, Uuid>::new("owner_id");
    let plan = compile::<UuidFile>(
        &context,
        Ability::View,
        &[Rule::allow(Ability::View, owner_field.eq_principal())],
    )
    .unwrap();
    let mut r = Row::from([
        ("id", Value::Uuid(id)),
        ("tenant_id", Value::Uuid(tenant)),
        ("owner_id", Value::Uuid(owner)),
    ]);
    assert!(plan.check(&r).allowed());
    r.insert("tenant_id", Value::Uuid(Uuid::from_u128(2)));
    assert_eq!(plan.explain(&r).reason, Reason::TenantBoundary);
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
    let plan = policy.bind_with_permissions(&context(), Ability::View, &catalog);
    assert!(plan.requires_permission_state());
    assert!(
        !policy
            .bind(&context(), Ability::View)
            .requires_permission_state()
    );
    let always_denied =
        ValidatedPolicy::new(vec![Rule::deny(Ability::View, TypedExpr::<File>::always())]).unwrap();
    let normalized = always_denied.bind_with_permissions(&context(), Ability::View, &catalog);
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
    let required_plan = required.bind_with_permissions(&context(), Ability::View, &catalog);
    assert_eq!(
        required_plan.explain(&row(1, 7, false)).reason,
        Reason::RequiredConstraint
    );
    assert_eq!(plan.check(&row(2, 7, false)), Decision::Denied);
}
