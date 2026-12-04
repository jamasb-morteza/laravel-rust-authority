//! Runtime object/field/ability names mapped to a trusted native storage
//! contract. Compilation produces the existing Rule/Expr representation.
//! No identifier interning, leaked strings, arbitrary SQL or second engine.
use crate::{
    Compare, Effect, Error, Expr, IdKind, IdentityRegistry, Kind, Operand, Resource, Rule, Uuid,
    ValidatedPolicy, Value,
};
use std::collections::{BTreeMap, BTreeSet};

/// Host-configured logical field and native backing column. The column is
/// resolved against Resource::FIELDS, never passed straight to SQL.
#[derive(Clone, Debug)]
pub struct DynamicField {
    name: String,
    column: String,
    kind: Kind,
}
impl DynamicField {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    pub fn new(name: impl Into<String>, column: impl Into<String>, kind: Kind) -> Self {
        Self {
            name: name.into(),
            column: column.into(),
            kind,
        }
    }
}

#[derive(Clone, Debug)]
pub enum DynamicValue {
    Integer(i64),
    Boolean(bool),
    Uuid(Uuid),
    Text(String),
}
#[derive(Clone, Debug)]
pub enum DynamicOperand {
    Literal(DynamicValue),
    Field(String),
    PrincipalOf(String),
    Tenant,
}
/// Restricted structured runtime policy; no executable input. Text parser
/// and serialization are separate future concerns.
#[derive(Clone, Debug)]
pub enum DynamicExpr {
    Constant(bool),
    Compare {
        field: String,
        op: Compare,
        operand: DynamicOperand,
    },
    /// Match the complete polymorphic owner with separate native ID slots.
    IdentityPrincipal {
        entity_type_field: String,
        bigint_id_field: String,
        uuid_id_field: String,
    },
    /// Match a polymorphic owner stored in a single fixed-kind ID column.
    MorphPrincipal {
        entity_type_field: String,
        id_field: String,
        id_kind: Kind,
    },
    All(Vec<DynamicExpr>),
    Any(Vec<DynamicExpr>),
    Not(Box<DynamicExpr>),
}
#[derive(Clone, Debug)]
pub struct DynamicRule {
    pub ability: String,
    pub effect: Effect,
    pub when: DynamicExpr,
}

/// One immutable schema definition for a runtime-created logical object.
/// Host storage must provide a non-null text discriminator and unique native
/// resource IDs per boundary; schema version equals the published policy
/// release. Runtime abilities map to host-declared typed slots.
pub struct DynamicSchema<R: Resource> {
    version: i64,
    object_key: String,
    discriminator: &'static str,
    fields: BTreeMap<String, &'static str>,
    abilities: BTreeMap<String, R::Ability>,
}

fn name_valid(name: &str) -> bool {
    name.len() <= 63
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl<R: Resource> DynamicSchema<R> {
    /// Trusted schema construction. No duplicate aliases/columns or ability
    /// slots; identity, tenant and discriminator cannot be remapped.
    pub fn new(
        version: i64,
        object_key: &str,
        discriminator: &str,
        fields: Vec<DynamicField>,
        abilities: Vec<(String, R::Ability)>,
    ) -> Result<Self, Error> {
        let storage = super::schema::<R>()?;
        if version <= 0
            || !name_valid(object_key)
            || fields.len() > 256
            || abilities.is_empty()
            || abilities.len() > 64
        {
            return Err(Error::InvalidSchema);
        }
        let (&discriminator, kind) = storage
            .get_key_value(discriminator)
            .ok_or(Error::InvalidSchema)?;
        if *kind != Kind::Text
            || discriminator == R::ID_FIELD
            || Some(discriminator) == R::TENANT_FIELD
        {
            return Err(Error::InvalidSchema);
        }
        let mut mapped = BTreeMap::new();
        let mut columns = BTreeSet::new();
        for field in fields {
            let (&column, kind) = storage
                .get_key_value(field.column.as_str())
                .ok_or(Error::InvalidSchema)?;
            if !name_valid(&field.name)
                || *kind != field.kind
                || column == discriminator
                || column == R::ID_FIELD
                || Some(column) == R::TENANT_FIELD
                || !columns.insert(column)
                || mapped.insert(field.name, column).is_some()
            {
                return Err(Error::InvalidSchema);
            }
        }
        let mut slots = BTreeMap::new();
        for (name, ability) in abilities {
            if !name_valid(&name)
                || slots.values().any(|a| *a == ability)
                || slots.insert(name, ability).is_some()
            {
                return Err(Error::InvalidSchema);
            }
        }
        Ok(Self {
            version,
            object_key: object_key.to_owned(),
            discriminator,
            fields: mapped,
            abilities: slots,
        })
    }
    pub const fn version(&self) -> i64 {
        self.version
    }
    pub fn object_key(&self) -> &str {
        &self.object_key
    }

    /// Compile every rule, including other abilities. Add a mandatory
    /// discriminator restriction to ALL mapped abilities before validating
    /// the complete result through the existing policy compiler.
    pub fn compile(
        &self,
        registry: &IdentityRegistry,
        ability: &str,
        rules: &[DynamicRule],
    ) -> Result<(R::Ability, Vec<Rule<R>>), Error> {
        let requested = *self
            .abilities
            .get(ability)
            .ok_or(Error::InvalidExpression)?;
        if rules.len().saturating_add(self.abilities.len()) > 256 {
            return Err(Error::ComplexityLimit);
        }
        let mut budget = 1024_usize
            .checked_sub(self.abilities.len())
            .ok_or(Error::ComplexityLimit)?;
        let mut compiled = Vec::with_capacity(rules.len() + self.abilities.len());
        for rule in rules {
            let ability = *self
                .abilities
                .get(&rule.ability)
                .ok_or(Error::InvalidExpression)?;
            let when = self.expression(registry, &rule.when, &mut budget, 0)?;
            compiled.push(Rule {
                ability,
                effect: rule.effect,
                when,
            });
        }
        for ability in self.abilities.values() {
            compiled.push(Rule {
                ability: *ability,
                effect: Effect::Require,
                when: Expr::Eq(
                    self.discriminator,
                    Operand::TextLiteral(self.object_key.as_str().into()),
                ),
            });
        }
        ValidatedPolicy::new(compiled.clone())?;
        Ok((requested, compiled))
    }
    pub(crate) fn field(&self, name: &str) -> Result<&'static str, Error> {
        self.fields
            .get(name)
            .copied()
            .ok_or(Error::InvalidExpression)
    }
    fn expression(
        &self,
        registry: &IdentityRegistry,
        expr: &DynamicExpr,
        budget: &mut usize,
        depth: usize,
    ) -> Result<Expr, Error> {
        if depth > 32 {
            return Err(Error::ComplexityLimit);
        }
        *budget = budget.checked_sub(1).ok_or(Error::ComplexityLimit)?;
        Ok(match expr {
            DynamicExpr::Constant(v) => Expr::Constant(*v),
            DynamicExpr::Compare { field, op, operand } => {
                let operand = match operand {
                    DynamicOperand::Literal(v) => match v {
                        DynamicValue::Integer(v) => Operand::Literal(Value::Integer(*v)),
                        DynamicValue::Boolean(v) => Operand::Literal(Value::Boolean(*v)),
                        DynamicValue::Uuid(v) => Operand::Literal(Value::Uuid(*v)),
                        DynamicValue::Text(v) => {
                            if v.len() > 4096 || v.contains('\0') {
                                return Err(Error::InvalidExpression);
                            }
                            Operand::TextLiteral(v.as_str().into())
                        }
                    },
                    DynamicOperand::Field(name) => Operand::Field(self.field(name)?),
                    DynamicOperand::PrincipalOf(alias) => {
                        let entity = registry
                            .entity_type(alias)
                            .map_err(|_| Error::InvalidExpression)?;
                        if !entity.eligibility.principal {
                            return Err(Error::InvalidExpression);
                        }
                        Operand::PrincipalOf(
                            entity.alias,
                            match entity.id_kind {
                                IdKind::BigInt => Kind::Integer,
                                IdKind::Uuid => Kind::Uuid,
                            },
                        )
                    }
                    DynamicOperand::Tenant => Operand::Tenant,
                };
                Expr::Compare(self.field(field)?, *op, operand)
            }
            DynamicExpr::IdentityPrincipal {
                entity_type_field,
                bigint_id_field,
                uuid_id_field,
            } => Expr::IdentityPrincipal {
                entity_type_field: self.field(entity_type_field)?,
                bigint_id_field: self.field(bigint_id_field)?,
                uuid_id_field: self.field(uuid_id_field)?,
            },
            DynamicExpr::MorphPrincipal {
                entity_type_field,
                id_field,
                id_kind,
            } => Expr::MorphPrincipal {
                entity_type_field: self.field(entity_type_field)?,
                id_field: self.field(id_field)?,
                id_kind: *id_kind,
            },
            DynamicExpr::All(children) | DynamicExpr::Any(children) => {
                if children.is_empty() || children.len() > *budget {
                    return Err(Error::ComplexityLimit);
                }
                let children = children
                    .iter()
                    .map(|child| self.expression(registry, child, budget, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                if matches!(expr, DynamicExpr::All(_)) {
                    Expr::All(children)
                } else {
                    Expr::Any(children)
                }
            }
            DynamicExpr::Not(child) => Expr::Not(Box::new(self.expression(
                registry,
                child,
                budget,
                depth + 1,
            )?)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthorizationContext, BoundaryConfig, BoundaryMode, EntityEligibility, EntityType, Field,
        Row, SecurityId, compile,
    };
    struct Object;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ability {
        Read,
        Write,
    }
    impl Resource for Object {
        type Ability = Ability;
        type Id = i64;
        const TABLE: &'static str = "objects";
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
                name: "amount",
                kind: Kind::Integer,
            },
            Field {
                name: "owner_id",
                kind: Kind::Integer,
            },
            Field {
                name: "status",
                kind: Kind::Text,
            },
        ];
    }
    fn registry() -> IdentityRegistry {
        IdentityRegistry::new(
            BoundaryConfig::new("dynamic_test", "primary", BoundaryMode::Standalone).unwrap(),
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
        .unwrap()
    }
    fn context(registry: &IdentityRegistry) -> AuthorizationContext {
        let boundary = registry.config().resolve(None).unwrap();
        registry
            .from_verified_direct_actor(
                registry
                    .resolve(boundary, "user", SecurityId::BigInt(7))
                    .unwrap(),
            )
            .unwrap()
    }
    fn fields() -> Vec<DynamicField> {
        vec![
            DynamicField::new("total", "amount", Kind::Integer),
            DynamicField::new("owner", "owner_id", Kind::Integer),
            DynamicField::new("state", "status", Kind::Text),
        ]
    }
    fn schema() -> DynamicSchema<Object> {
        DynamicSchema::new(
            1,
            "invoices",
            "object_kind",
            fields(),
            vec![
                ("read".into(), Ability::Read),
                ("write".into(), Ability::Write),
            ],
        )
        .unwrap()
    }
    fn rule(ability: &str, when: DynamicExpr) -> DynamicRule {
        DynamicRule {
            ability: ability.into(),
            effect: Effect::Allow,
            when,
        }
    }
    #[test]
    fn rejects_untrusted_storage_names_and_ambiguous_mappings() {
        let build = |fields, abilities| {
            DynamicSchema::<Object>::new(1, "invoices", "object_kind", fields, abilities)
        };
        assert!(
            build(
                vec![DynamicField::new("hidden", "unregistered", Kind::Text)],
                vec![("read".into(), Ability::Read)]
            )
            .is_err()
        );
        assert!(
            build(
                vec![DynamicField::new("id", "id", Kind::Integer)],
                vec![("read".into(), Ability::Read)]
            )
            .is_err()
        );
        assert!(
            build(
                vec![DynamicField::new("x", "object_kind", Kind::Text)],
                vec![("read".into(), Ability::Read)]
            )
            .is_err()
        );
        assert!(
            build(
                vec![
                    DynamicField::new("x", "amount", Kind::Integer),
                    DynamicField::new("y", "amount", Kind::Integer)
                ],
                vec![("read".into(), Ability::Read)]
            )
            .is_err()
        );
        assert!(
            build(
                fields(),
                vec![
                    ("read".into(), Ability::Read),
                    ("read_other".into(), Ability::Read)
                ]
            )
            .is_err()
        );
        assert!(
            build(
                fields(),
                vec![
                    ("read".into(), Ability::Read),
                    ("read".into(), Ability::Write)
                ]
            )
            .is_err()
        );
    }
    #[test]
    fn validates_inactive_rules_and_bounds_runtime_expressions() {
        let s = schema();
        let registry = registry();
        let invalid = rule(
            "write",
            DynamicExpr::Compare {
                field: "unknown".into(),
                op: Compare::Eq,
                operand: DynamicOperand::Literal(DynamicValue::Integer(1)),
            },
        );
        assert!(
            s.compile(
                &registry,
                "read",
                &[rule("read", DynamicExpr::Constant(true)), invalid]
            )
            .is_err()
        );
        let invalid = rule(
            "read",
            DynamicExpr::Compare {
                field: "total".into(),
                op: Compare::Eq,
                operand: DynamicOperand::Tenant,
            },
        );
        assert!(s.compile(&registry, "read", &[invalid]).is_err());
        let invalid = rule(
            "read",
            DynamicExpr::Compare {
                field: "owner".into(),
                op: Compare::Eq,
                operand: DynamicOperand::PrincipalOf("unknown".into()),
            },
        );
        assert!(s.compile(&registry, "read", &[invalid]).is_err());
        let mut deep = DynamicExpr::Constant(true);
        for _ in 0..34 {
            deep = DynamicExpr::Not(Box::new(deep));
        }
        assert!(matches!(
            s.compile(&registry, "read", &[rule("read", deep)]),
            Err(Error::ComplexityLimit)
        ));
        let wide = DynamicExpr::All(vec![DynamicExpr::Constant(true); 1024]);
        assert!(matches!(
            s.compile(&registry, "read", &[rule("read", wide)]),
            Err(Error::ComplexityLimit)
        ));
        let oversized = DynamicExpr::Compare {
            field: "state".into(),
            op: Compare::Eq,
            operand: DynamicOperand::Literal(DynamicValue::Text("x".repeat(4097))),
        };
        assert!(
            s.compile(&registry, "read", &[rule("read", oversized)])
                .is_err()
        );
    }
    #[test]
    fn owned_values_and_principal_bind_through_existing_ir() {
        let s = schema();
        let registry = registry();
        let ctx = context(&registry);
        let dynamic = rule(
            "read",
            DynamicExpr::All(vec![
                DynamicExpr::Compare {
                    field: "owner".into(),
                    op: Compare::Eq,
                    operand: DynamicOperand::PrincipalOf("user".into()),
                },
                DynamicExpr::Compare {
                    field: "state".into(),
                    op: Compare::Eq,
                    operand: DynamicOperand::Literal(DynamicValue::Text("ready ' ; --".into())),
                },
            ]),
        );
        let (ability, rules) = s.compile(&registry, "read", &[dynamic]).unwrap();
        let plan = compile(&ctx, ability, &rules).unwrap();
        let row = Row::from([
            ("id", Value::Integer(1)),
            ("object_kind", Value::Text("invoices")),
            ("owner_id", Value::Integer(7)),
            ("status", Value::Text("ready ' ; --")),
        ]);
        assert!(plan.check(&row).allowed());
        let mut wrong = row.clone();
        wrong.insert("object_kind", Value::Text("tickets"));
        assert!(!plan.check(&wrong).allowed());
        let mut missing = row.clone();
        missing.remove("status");
        assert!(!plan.check(&missing).allowed());
        let (ability, rules) = s.compile(&registry, "write", &[]).unwrap();
        assert!(
            !compile(&ctx, ability, &rules)
                .unwrap()
                .check(&row)
                .allowed()
        );
    }
}
