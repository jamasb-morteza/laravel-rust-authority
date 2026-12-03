//! Typed, validated static authorization domain, independent of application
//! infrastructure and database drivers.
#![forbid(unsafe_code)]
use std::{collections::BTreeMap, marker::PhantomData};
mod identity;
mod permissions;
mod security_identity;
mod typed;
pub use identity::*;
pub use permissions::*;
pub use security_identity::*;
pub use typed::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Integer,
    Boolean,
    Uuid,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    Boolean(bool),
    Uuid(Uuid),
}
impl Value {
    pub fn kind(self) -> Kind {
        match self {
            Self::Integer(_) => Kind::Integer,
            Self::Boolean(_) => Kind::Boolean,
            Self::Uuid(_) => Kind::Uuid,
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
}
pub trait Resource: 'static {
    type Ability: Copy + Eq;
    type Id: Identifier;
    type Tenant: Identifier;
    type Principal: Identifier;
    const TABLE: &'static str;
    /// Stable authorization namespace; defaults to the physical table name.
    const AUTHORITY_KEY: &'static str = Self::TABLE;
    const TENANT_FIELD: &'static str;
    const ID_FIELD: &'static str = "id";
    const FIELDS: &'static [Field];
}
pub type ResourceContext<R> = Context<<R as Resource>::Tenant, <R as Resource>::Principal>;
#[derive(Debug, Clone, Copy)]
pub enum Operand {
    Literal(Value),
    Principal,
    Tenant,
    Field(&'static str),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compare {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}
impl Compare {
    fn accepts(self, kind: Kind) -> bool {
        matches!(self, Self::Eq | Self::Ne) || kind == Kind::Integer
    }
    fn evaluate(self, left: Value, right: Value) -> bool {
        match self {
            Self::Eq => left == right,
            Self::Ne => left != right,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => {
                let (Value::Integer(l), Value::Integer(r)) = (left, right) else {
                    return false;
                };
                match self {
                    Self::Lt => l < r,
                    Self::Le => l <= r,
                    Self::Gt => l > r,
                    Self::Ge => l >= r,
                    _ => false,
                }
            }
        }
    }
}
#[derive(Debug, Clone)]
pub enum Expr {
    Constant(bool),
    Eq(&'static str, Operand),
    Compare(&'static str, Compare, Operand),
    TypedCompare(&'static str, Kind, Compare, Operand),
    In(&'static str, Vec<Value>),
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
    Require,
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
/// Internal diagnostic; never serialize directly into a public HTTP denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Allowed,
    MissingOrInvalidAttribute,
    TenantBoundary,
    ExplicitDeny,
    RequiredConstraint,
    NoApplicableAllow,
    ExternalAuthorizationRequired,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Explanation {
    pub decision: Decision,
    pub reason: Reason,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundOperand {
    Value(Value),
    Field(&'static str),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionEffect {
    Allow,
    Deny,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionCheck {
    pub tenant_key: String,
    pub principal_key: String,
    pub resource_key: &'static str,
    pub permission_key: &'static str,
    pub relation_key: Option<&'static str>,
    pub grants: bool,
    pub resource_table: &'static str,
    pub resource_id_field: &'static str,
    pub resource_id_kind: Kind,
    pub effect: PermissionEffect,
}
/// Read-only access to the validated and context-bound relational representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    Constant(bool),
    Compare(&'static str, Compare, BoundOperand),
    All(Vec<Predicate>),
    Any(Vec<Predicate>),
    Not(Box<Predicate>),
    Required(&'static str, Kind),
    Permission(PermissionCheck),
}
pub struct Plan<R: Resource> {
    predicate: Predicate,
    requires_permission_state: bool,
    required: BTreeMap<&'static str, Kind>,
    boundary: Predicate,
    allow: Predicate,
    deny: Predicate,
    constraints: Predicate,
    _resource: PhantomData<R>,
}
pub type Row = BTreeMap<&'static str, Value>;
impl<R: Resource> Plan<R> {
    pub fn predicate(&self) -> &Predicate {
        &self.predicate
    }
    /// Permission-enabled plans require authoritative version/revision fencing,
    /// even when boolean normalization removes their database predicates.
    pub fn requires_permission_state(&self) -> bool {
        self.requires_permission_state
    }
    fn rebuild_predicate(&mut self) {
        let mut clauses: Vec<_> = self
            .required
            .iter()
            .map(|(n, k)| Predicate::Required(n, *k))
            .collect();
        clauses.extend([
            self.boundary.clone(),
            self.allow.clone(),
            negate(self.deny.clone()),
            self.constraints.clone(),
        ]);
        self.predicate = normalize_group(clauses, true);
    }
    pub fn check(&self, row: &Row) -> Decision {
        self.explain(row).decision
    }
    pub fn explain(&self, row: &Row) -> Explanation {
        let (decision, reason) = if self
            .required
            .iter()
            .any(|(name, kind)| row.get(name).is_none_or(|v| v.kind() != *kind))
        {
            (Decision::Indeterminate, Reason::MissingOrInvalidAttribute)
        } else {
            match evaluate(&self.boundary, row) {
                Some(false) => (Decision::Denied, Reason::TenantBoundary),
                None => (Decision::Indeterminate, Reason::MissingOrInvalidAttribute),
                Some(true) => {
                    let deny = evaluate(&self.deny, row);
                    let constraints = evaluate(&self.constraints, row);
                    if deny == Some(true) {
                        (Decision::Denied, Reason::ExplicitDeny)
                    } else if constraints == Some(false) {
                        (Decision::Denied, Reason::RequiredConstraint)
                    } else if deny.is_none() || constraints.is_none() {
                        (
                            Decision::Indeterminate,
                            Reason::ExternalAuthorizationRequired,
                        )
                    } else {
                        match evaluate(&self.allow, row) {
                            Some(true) => (Decision::Allowed, Reason::Allowed),
                            Some(false) => (Decision::Denied, Reason::NoApplicableAllow),
                            None => (
                                Decision::Indeterminate,
                                Reason::ExternalAuthorizationRequired,
                            ),
                        }
                    }
                }
            }
        };
        Explanation { decision, reason }
    }
}
fn evaluate(p: &Predicate, row: &Row) -> Option<bool> {
    match p {
        Predicate::Constant(v) => Some(*v),
        Predicate::Compare(n, op, rhs) => {
            let right = match rhs {
                BoundOperand::Value(v) => Some(*v),
                BoundOperand::Field(n) => row.get(n).copied(),
            };
            row.get(n)
                .copied()
                .zip(right)
                .map(|(l, r)| op.evaluate(l, r))
        }
        Predicate::All(ps) => {
            let mut unknown = false;
            for p in ps {
                match evaluate(p, row) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => unknown = true,
                }
            }
            if unknown { None } else { Some(true) }
        }
        Predicate::Any(ps) => {
            let mut unknown = false;
            for p in ps {
                match evaluate(p, row) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            if unknown { None } else { Some(false) }
        }
        Predicate::Not(p) => evaluate(p, row).map(|value| !value),
        Predicate::Required(n, k) => Some(row.get(n).is_some_and(|v| v.kind() == *k)),
        Predicate::Permission(_) => None,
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
type Schema = BTreeMap<&'static str, Kind>;
fn schema<R: Resource>() -> Result<Schema, Error> {
    if !identifier(R::TABLE) || R::FIELDS.len() > 256 {
        return Err(Error::InvalidSchema);
    }
    let mut schema = Schema::new();
    for f in R::FIELDS {
        if !identifier(f.name) || schema.insert(f.name, f.kind).is_some() {
            return Err(Error::InvalidSchema);
        }
    }
    if R::ID_FIELD == R::TENANT_FIELD
        || schema.get(R::ID_FIELD) != Some(&R::Id::KIND)
        || schema.get(R::TENANT_FIELD) != Some(&R::Tenant::KIND)
    {
        return Err(Error::InvalidSchema);
    }
    Ok(schema)
}
fn spend(budget: &mut usize, amount: usize) -> Result<(), Error> {
    *budget = budget.checked_sub(amount).ok_or(Error::ComplexityLimit)?;
    Ok(())
}
fn validate_expr<R: Resource>(
    e: &Expr,
    schema: &Schema,
    budget: &mut usize,
    depth: usize,
) -> Result<(), Error> {
    if depth > 32 {
        return Err(Error::ComplexityLimit);
    }
    spend(budget, 1)?;
    let field = |n: &'static str| schema.get(n).copied().ok_or(Error::InvalidExpression);
    let comparison = |n: &'static str, op: Compare, rhs: &Operand| -> Result<(), Error> {
        let kind = field(n)?;
        let other = match rhs {
            Operand::Literal(v) => v.kind(),
            Operand::Principal => R::Principal::KIND,
            Operand::Tenant => R::Tenant::KIND,
            Operand::Field(n) => field(n)?,
        };
        if kind != other || !op.accepts(kind) {
            return Err(Error::InvalidExpression);
        }
        Ok(())
    };
    match e {
        Expr::Constant(_) => Ok(()),
        Expr::Eq(n, v) => comparison(n, Compare::Eq, v),
        Expr::Compare(n, op, v) => comparison(n, *op, v),
        Expr::TypedCompare(n, kind, op, v) => {
            if field(n)? != *kind {
                return Err(Error::InvalidExpression);
            }
            comparison(n, *op, v)
        }
        Expr::In(n, vs) => {
            let k = field(n)?;
            if vs.is_empty() {
                return Err(Error::InvalidExpression);
            }
            spend(budget, vs.len())?;
            if vs.iter().any(|v| v.kind() != k) {
                return Err(Error::InvalidExpression);
            }
            Ok(())
        }
        Expr::All(ps) | Expr::Any(ps) => {
            if ps.is_empty() {
                return Err(Error::InvalidExpression);
            }
            if ps.len() > *budget {
                return Err(Error::ComplexityLimit);
            }
            for p in ps {
                validate_expr::<R>(p, schema, budget, depth + 1)?;
            }
            Ok(())
        }
        Expr::Not(p) => validate_expr::<R>(p, schema, budget, depth + 1),
    }
}
fn validate<R: Resource>(rules: &[Rule<R>]) -> Result<Schema, Error> {
    let schema = schema::<R>()?;
    if rules.len() > 256 {
        return Err(Error::ComplexityLimit);
    }
    let mut budget = 1024;
    for rule in rules {
        validate_expr::<R>(&rule.when, &schema, &mut budget, 0)?;
    }
    Ok(schema)
}
/// Validates the complete policy set once, independently of the principal.
/// An invalid rule for another ability cannot silently survive publication.
pub struct ValidatedPolicy<R: Resource> {
    rules: Vec<Rule<R>>,
    schema: Schema,
}
impl<R: Resource> ValidatedPolicy<R> {
    pub fn new(rules: Vec<Rule<R>>) -> Result<Self, Error> {
        let schema = validate(&rules)?;
        Ok(Self { rules, schema })
    }
    pub fn bind(&self, ctx: &ResourceContext<R>, ability: R::Ability) -> Plan<R> {
        bind_rules(ctx, ability, &self.rules, &self.schema)
    }
    /// Bind static ABAC rules and tenant-scoped direct/RBAC permissions into
    /// the same normalized predicate. The row evaluator reports Indeterminate
    /// for database-backed permission nodes; PostgreSQL resolves them.
    pub fn bind_with_permissions(
        &self,
        ctx: &ResourceContext<R>,
        ability: R::Ability,
        catalog: &PermissionCatalog<R>,
    ) -> Plan<R> {
        let mut plan = self.bind(ctx, ability);
        if let Some(permission_key) = catalog.key_for(ability) {
            plan.requires_permission_state = true;
            let scope = |effect| PermissionCheck {
                tenant_key: ctx.tenant().0.revision_key(),
                principal_key: ctx.principal().0.revision_key(),
                resource_key: R::AUTHORITY_KEY,
                permission_key,
                relation_key: catalog.relation_for(ability),
                grants: catalog.grants_for(ability),
                resource_table: R::TABLE,
                resource_id_field: R::ID_FIELD,
                resource_id_kind: R::Id::KIND,
                effect,
            };
            plan.allow = normalize_group(
                vec![
                    plan.allow,
                    Predicate::Permission(scope(PermissionEffect::Allow)),
                ],
                false,
            );
            plan.deny = normalize_group(
                vec![
                    plan.deny,
                    Predicate::Permission(scope(PermissionEffect::Deny)),
                ],
                false,
            );
            plan.rebuild_predicate();
        }
        plan
    }
}
/// Validate and bind a static policy set. Prefer ValidatedPolicy for reuse.
///
/// ```compile_fail
/// use authority_core::*;
/// # fn example<R: Resource<Ability=bool, Tenant=i64, Principal=i64>>() {
/// let ctx = Context::from_verified_membership(TenantId(1_i64), PrincipalId(1_i64));
/// let _ = compile::<R>(&ctx, 7_i64, &[]);
/// # }
/// ```
pub fn compile<R: Resource>(
    ctx: &ResourceContext<R>,
    ability: R::Ability,
    rules: &[Rule<R>],
) -> Result<Plan<R>, Error> {
    let schema = validate(rules)?;
    Ok(bind_rules(ctx, ability, rules, &schema))
}
fn bind_rules<R: Resource>(
    ctx: &ResourceContext<R>,
    ability: R::Ability,
    rules: &[Rule<R>],
    schema: &Schema,
) -> Plan<R> {
    let mut required = Schema::from([
        (R::TENANT_FIELD, R::Tenant::KIND),
        (R::ID_FIELD, R::Id::KIND),
    ]);
    let (mut allows, mut denies, mut constraints) = (Vec::new(), Vec::new(), Vec::new());
    for r in rules.iter().filter(|r| r.ability == ability) {
        let p = bind_expr::<R>(&r.when, ctx, schema, &mut required);
        match r.effect {
            Effect::Allow => allows.push(p),
            Effect::Deny => denies.push(p),
            Effect::Require => constraints.push(p),
        }
    }
    let boundary = Predicate::Compare(
        R::TENANT_FIELD,
        Compare::Eq,
        BoundOperand::Value(ctx.tenant().0.as_value()),
    );
    let allow = normalize_group(allows, false);
    let deny = normalize_group(denies, false);
    let constraints = normalize_group(constraints, true);
    let mut plan = Plan {
        predicate: Predicate::Constant(false),
        requires_permission_state: false,
        required,
        boundary,
        allow,
        deny,
        constraints,
        _resource: PhantomData,
    };
    plan.rebuild_predicate();
    plan
}
// Normalization happens AFTER collecting required fields: constant folding may
// not weaken the fail-closed missing/null contract.
fn normalize_group(ps: Vec<Predicate>, all: bool) -> Predicate {
    let mut out = Vec::new();
    for p in ps {
        match p {
            Predicate::Constant(v) if v != all => return Predicate::Constant(v),
            Predicate::Constant(_) => {}
            Predicate::All(inner) if all => out.extend(inner),
            Predicate::Any(inner) if !all => out.extend(inner),
            p => out.push(p),
        }
    }
    match out.len() {
        0 => Predicate::Constant(all),
        1 => out.remove(0),
        _ if all => Predicate::All(out),
        _ => Predicate::Any(out),
    }
}
fn negate(p: Predicate) -> Predicate {
    match p {
        Predicate::Constant(v) => Predicate::Constant(!v),
        Predicate::Not(p) => *p,
        p => Predicate::Not(Box::new(p)),
    }
}
fn bind_expr<R: Resource>(
    e: &Expr,
    ctx: &ResourceContext<R>,
    schema: &Schema,
    required: &mut Schema,
) -> Predicate {
    let bind_compare = |n: &'static str, op, operand: &Operand, required: &mut Schema| {
        // Only called with a schema-validated expression, so all keys exist.
        if let Some(k) = schema.get(n) {
            required.insert(n, *k);
        }
        let operand = match operand {
            Operand::Literal(v) => BoundOperand::Value(*v),
            Operand::Principal => BoundOperand::Value(ctx.principal().0.as_value()),
            Operand::Tenant => BoundOperand::Value(ctx.tenant().0.as_value()),
            Operand::Field(n) => {
                if let Some(k) = schema.get(n) {
                    required.insert(n, *k);
                }
                BoundOperand::Field(n)
            }
        };
        Predicate::Compare(n, op, operand)
    };
    match e {
        Expr::Constant(v) => Predicate::Constant(*v),
        Expr::Eq(n, v) => bind_compare(n, Compare::Eq, v, required),
        Expr::Compare(n, op, v) | Expr::TypedCompare(n, _, op, v) => {
            bind_compare(n, *op, v, required)
        }
        Expr::In(n, vs) => normalize_group(
            vs.iter()
                .map(|v| bind_compare(n, Compare::Eq, &Operand::Literal(*v), required))
                .collect(),
            false,
        ),
        Expr::All(ps) | Expr::Any(ps) => {
            let children = ps
                .iter()
                .map(|p| bind_expr::<R>(p, ctx, schema, required))
                .collect();
            normalize_group(children, matches!(e, Expr::All(_)))
        }
        Expr::Not(p) => negate(bind_expr::<R>(p, ctx, schema, required)),
    }
}
#[cfg(test)]
mod tests;
