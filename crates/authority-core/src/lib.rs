//! Restricted initial authorization domain. No framework dependencies.
#![forbid(unsafe_code)]
use std::{collections::BTreeMap, marker::PhantomData};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantId(pub i64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalId(pub i64);

/// Created only by trusted host code after authenticating and checking membership.
#[derive(Debug, Clone, Copy)]
pub struct Context {
    tenant: TenantId,
    principal: PrincipalId,
}
impl Context {
    pub fn from_verified_membership(tenant: TenantId, principal: PrincipalId) -> Self {
        Self { tenant, principal }
    }
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Integer,
    Boolean,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    Boolean(bool),
}
impl Value {
    pub fn kind(self) -> Kind {
        match self {
            Self::Integer(_) => Kind::Integer,
            Self::Boolean(_) => Kind::Boolean,
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
}
/// A resource-specific identifier; the initial storage representation is bigint.
pub struct ResourceId<R: Resource> {
    value: i64,
    _resource: PhantomData<R>,
}
impl<R: Resource> ResourceId<R> {
    pub fn new(value: i64) -> Self {
        Self {
            value,
            _resource: PhantomData,
        }
    }
    pub fn value(&self) -> i64 {
        self.value
    }
}
pub trait Resource: 'static {
    type Ability: Copy + Eq;
    const TABLE: &'static str;
    const TENANT_FIELD: &'static str;
    const ID_FIELD: &'static str = "id";
    const FIELDS: &'static [Field];
}
#[derive(Debug, Clone)]
pub enum Operand {
    Literal(Value),
    Principal,
}
#[derive(Debug, Clone)]
pub enum Expr {
    Eq(&'static str, Operand),
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}
pub struct Rule<R: Resource> {
    pub ability: R::Ability,
    pub effect: Effect,
    pub when: Expr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidSchema,
    InvalidExpression,
    ComplexityLimit,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied,
    Indeterminate,
}
impl Decision {
    pub fn allowed(self) -> bool {
        self == Self::Allowed
    }
}

/// Bound predicate produced exclusively by validation and context binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    Constant(bool),
    Eq(&'static str, Value),
    All(Vec<Predicate>),
    Any(Vec<Predicate>),
    Not(Box<Predicate>),
    Required(&'static str, Kind),
}
pub struct Plan<R: Resource> {
    predicate: Predicate,
    required: BTreeMap<&'static str, Kind>,
    _resource: PhantomData<R>,
}
pub type Row = BTreeMap<&'static str, Value>;
impl<R: Resource> Plan<R> {
    pub fn predicate(&self) -> &Predicate {
        &self.predicate
    }
    pub fn check(&self, row: &Row) -> Decision {
        if self
            .required
            .iter()
            .any(|(name, kind)| row.get(name).is_none_or(|v| v.kind() != *kind))
        {
            return Decision::Indeterminate;
        }
        if evaluate(&self.predicate, row) {
            Decision::Allowed
        } else {
            Decision::Denied
        }
    }
}
fn evaluate(p: &Predicate, row: &Row) -> bool {
    match p {
        Predicate::Constant(v) => *v,
        Predicate::Eq(name, value) => row.get(name) == Some(value),
        Predicate::All(items) => items.iter().all(|p| evaluate(p, row)),
        Predicate::Any(items) => items.iter().any(|p| evaluate(p, row)),
        Predicate::Not(p) => !evaluate(p, row),
        Predicate::Required(name, kind) => row.get(name).is_some_and(|v| v.kind() == *kind),
    }
}
fn identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    s.len() <= 63
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
/// Validates the schema and all rules for this ability, then binds trusted context.
///
/// ```compile_fail
/// use authority_core::*;
/// struct File;
/// #[derive(Clone,Copy,PartialEq,Eq)] enum FileAbility { View }
/// #[derive(Clone,Copy,PartialEq,Eq)] enum DealAbility { View }
/// impl Resource for File {
///     type Ability = FileAbility;
///     const TABLE: &'static str = "files";
///     const TENANT_FIELD: &'static str = "tenant_id";
///     const FIELDS: &'static [Field] = &[];
/// }
/// let ctx = Context::from_verified_membership(TenantId(1), PrincipalId(1));
/// let _ = compile::<File>(&ctx, DealAbility::View, &[]);
/// ```
pub fn compile<R: Resource>(
    ctx: &Context,
    ability: R::Ability,
    rules: &[Rule<R>],
) -> Result<Plan<R>, Error> {
    let mut schema = BTreeMap::new();
    if !identifier(R::TABLE) {
        return Err(Error::InvalidSchema);
    }
    for f in R::FIELDS {
        if !identifier(f.name) || schema.insert(f.name, f.kind).is_some() {
            return Err(Error::InvalidSchema);
        }
    }
    if schema.get(R::TENANT_FIELD) != Some(&Kind::Integer)
        || schema.get(R::ID_FIELD) != Some(&Kind::Integer)
        || R::ID_FIELD == R::TENANT_FIELD
    {
        return Err(Error::InvalidSchema);
    }
    if rules.len() > 256 {
        return Err(Error::ComplexityLimit);
    }
    let mut required = BTreeMap::from([
        (R::TENANT_FIELD, Kind::Integer),
        (R::ID_FIELD, Kind::Integer),
    ]);
    let (mut allows, mut denies) = (Vec::new(), Vec::new());
    let mut budget = 1024;
    for rule in rules.iter().filter(|r| r.ability == ability) {
        let p = bind(&rule.when, ctx, &schema, &mut required, &mut budget, 0)?;
        match rule.effect {
            Effect::Allow => allows.push(p),
            Effect::Deny => denies.push(p),
        }
    }
    let mut clauses: Vec<_> = required
        .iter()
        .map(|(n, k)| Predicate::Required(n, *k))
        .collect();
    clauses.push(Predicate::Eq(
        R::TENANT_FIELD,
        Value::Integer(ctx.tenant().0),
    ));
    clauses.push(if allows.is_empty() {
        Predicate::Constant(false)
    } else {
        Predicate::Any(allows)
    });
    clauses.push(Predicate::Not(Box::new(if denies.is_empty() {
        Predicate::Constant(false)
    } else {
        Predicate::Any(denies)
    })));
    Ok(Plan {
        predicate: Predicate::All(clauses),
        required,
        _resource: PhantomData,
    })
}
fn bind(
    e: &Expr,
    ctx: &Context,
    schema: &BTreeMap<&'static str, Kind>,
    required: &mut BTreeMap<&'static str, Kind>,
    budget: &mut usize,
    depth: usize,
) -> Result<Predicate, Error> {
    if depth > 32 || *budget == 0 {
        return Err(Error::ComplexityLimit);
    }
    *budget -= 1;
    Ok(match e {
        Expr::Eq(name, operand) => {
            let v = match operand {
                Operand::Literal(v) => *v,
                Operand::Principal => Value::Integer(ctx.principal().0),
            };
            if schema.get(name) != Some(&v.kind()) {
                return Err(Error::InvalidExpression);
            }
            required.insert(name, v.kind());
            Predicate::Eq(name, v)
        }
        Expr::All(items) | Expr::Any(items) => {
            if items.is_empty() {
                return Err(Error::InvalidExpression);
            }
            if items.len() > *budget {
                return Err(Error::ComplexityLimit);
            }
            let ps = items
                .iter()
                .map(|e| bind(e, ctx, schema, required, budget, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            if matches!(e, Expr::All(_)) {
                Predicate::All(ps)
            } else {
                Predicate::Any(ps)
            }
        }
        Expr::Not(p) => {
            Predicate::Not(Box::new(bind(p, ctx, schema, required, budget, depth + 1)?))
        }
    })
}

#[cfg(test)]
mod tests;
