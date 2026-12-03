use super::*;
struct File;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    View,
    Delete,
}
impl Resource for File {
    type Ability = Ability;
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
