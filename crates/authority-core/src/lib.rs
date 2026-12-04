//! Typed, validated static authorization domain, independent of application
//! infrastructure and database drivers.
#![forbid(unsafe_code)]
use std::{collections::BTreeMap, marker::PhantomData};
mod dynamic;
mod identity;
#[cfg(feature = "dynamic-policy")]
mod parser;
mod permissions;
mod security_identity;
mod transition;
mod typed;
pub use dynamic::*;
pub use identity::*;
#[cfg(feature = "dynamic-policy")]
pub use parser::*;
pub use permissions::*;
pub use security_identity::*;
pub use transition::*;
pub use typed::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Integer,
    Boolean,
    Uuid,
    Text,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    Boolean(bool),
    Uuid(Uuid),
    Text(&'static str),
}
impl Value {
    pub fn kind(self) -> Kind {
        match self {
            Self::Integer(_) => Kind::Integer,
            Self::Boolean(_) => Kind::Boolean,
            Self::Uuid(_) => Kind::Uuid,
            Self::Text(_) => Kind::Text,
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
    const TABLE: &'static str;
    /// Stable authorization namespace; defaults to the physical table name.
    const AUTHORITY_KEY: &'static str = Self::TABLE;
    /// Optional tenant column. None is the normal standalone contract.
    const TENANT_FIELD: Option<&'static str> = None;
    const TENANT_KIND: Option<Kind> = None;
    const ID_FIELD: &'static str = "id";
    const FIELDS: &'static [Field];
}

#[derive(Debug, Clone)]
pub enum Operand {
    Literal(Value),
    /// Bounded owned text from runtime policy definitions.
    TextLiteral(std::sync::Arc<str>),
    PrincipalOf(&'static str, Kind),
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
    /// Exact host-attested authentication method, never a credential.
    AuthenticatedWith(AuthenticationMethod),
    /// Effective direct or inherited relationship to the current resource.
    Related(&'static str),
    /// Correlate a relationship to a declared native organizational FK.
    RelatedTo {
        id_field: &'static str,
        entity_type_field: Option<&'static str>,
        entity_type: &'static str,
        id_kind: Kind,
        relation: &'static str,
    },
    Eq(&'static str, Operand),
    Compare(&'static str, Compare, Operand),
    TypedCompare(&'static str, Kind, Compare, Operand),
    In(&'static str, Vec<Value>),
    MorphPrincipal {
        entity_type_field: &'static str,
        id_field: &'static str,
        id_kind: Kind,
    },
    IdentityPrincipal {
        entity_type_field: &'static str,
        bigint_id_field: &'static str,
        uuid_id_field: &'static str,
    },
    IdentityEquals {
        entity_type_field: &'static str,
        bigint_id_field: &'static str,
        uuid_id_field: &'static str,
        identity: EntityIdentity,
    },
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
impl<R: Resource> Clone for Rule<R> {
    fn clone(&self) -> Self {
        Self {
            ability: self.ability,
            effect: self.effect,
            when: self.when.clone(),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidSchema,
    InvalidExpression,
    ComplexityLimit,
    BoundaryMismatch,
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
    AuthorizationBoundary,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundOperand {
    Value(Value),
    TextLiteral(std::sync::Arc<str>),
    Field(&'static str),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionEffect {
    Allow,
    Deny,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionCheck {
    pub boundary_key: String,
    pub principal_type: &'static str,
    pub principal_key: String,
    pub resource_key: &'static str,
    pub permission_key: std::sync::Arc<str>,
    pub relation_key: Option<std::sync::Arc<str>>,
    pub grants: bool,
    pub delegation: bool,
    pub resource_table: &'static str,
    pub resource_id_field: &'static str,
    pub resource_id_kind: Kind,
    pub effect: PermissionEffect,
}
/// A bound relationship predicate shared by organizational constraints and
/// permission-backed relationship paths. The resource mapping is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipCheck {
    pub boundary_key: String,
    pub principal_type: &'static str,
    pub principal_key: String,
    pub resource_key: &'static str,
    pub relation_key: std::sync::Arc<str>,
    pub resource_table: &'static str,
    pub resource_id_field: &'static str,
    pub resource_id_kind: Kind,
}
impl RelationshipCheck {
    fn bind<R: Resource>(principal: EntityIdentity, relation_key: &'static str) -> Self {
        Self {
            boundary_key: principal.boundary().key(),
            principal_type: principal.entity_type(),
            principal_key: principal.id().key(),
            resource_key: R::AUTHORITY_KEY,
            relation_key: relation_key.into(),
            resource_table: R::TABLE,
            resource_id_field: R::ID_FIELD,
            resource_id_kind: R::Id::KIND,
        }
    }
}
impl PermissionCheck {
    pub fn relationship(&self) -> Option<RelationshipCheck> {
        Some(RelationshipCheck {
            boundary_key: self.boundary_key.clone(),
            principal_type: self.principal_type,
            principal_key: self.principal_key.clone(),
            resource_key: self.resource_key,
            relation_key: self.relation_key.clone()?,
            resource_table: self.resource_table,
            resource_id_field: self.resource_id_field,
            resource_id_kind: self.resource_id_kind,
        })
    }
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
    IdentityShape {
        entity_type_field: &'static str,
        bigint_id_field: &'static str,
        uuid_id_field: &'static str,
    },
    IdentityEquals {
        entity_type_field: &'static str,
        bigint_id_field: &'static str,
        uuid_id_field: &'static str,
        identity: EntityIdentity,
    },
    Permission(PermissionCheck),
    Relationship(RelationshipCheck),
}
pub struct Plan<R: Resource> {
    context: AuthorizationContext,
    predicate: Predicate,
    requires_permission_state: bool,
    mapped_permission: Option<PermissionCheck>,
    required: BTreeMap<&'static str, Kind>,
    required_shapes: Vec<Predicate>,
    boundary: Predicate,
    boundary_reason: Reason,
    allow: Predicate,
    deny: Predicate,
    constraints: Predicate,
    _resource: PhantomData<R>,
}
/// Diagnostic components of the same normalized authorization plan.
/// These are not independently executable authorization decisions.
pub struct PlanDiagnostics<'a> {
    pub valid_attributes: Predicate,
    pub allow: &'a Predicate,
    pub deny: &'a Predicate,
    pub constraints: &'a Predicate,
    pub mapped_permission: Option<&'a PermissionCheck>,
}

pub type Row = BTreeMap<&'static str, Value>;

struct BindContext {
    context: AuthorizationContext,
    boundary: Predicate,
    boundary_reason: Reason,
    principal: EntityIdentity,
    tenant: Option<Value>,
}

impl<R: Resource> Plan<R> {
    pub const fn context(&self) -> AuthorizationContext {
        self.context
    }

    pub fn predicate(&self) -> &Predicate {
        &self.predicate
    }
    /// Database-backed permission and relationship plans require authoritative version/revision fencing,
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
        clauses.extend(self.required_shapes.clone());
        clauses.extend([
            self.boundary.clone(),
            self.allow.clone(),
            negate(self.deny.clone()),
            self.constraints.clone(),
        ]);
        self.predicate = normalize_group(clauses, true);
    }
    /// Inspect the components used to build the final predicate. Required
    /// attributes remain mandatory even when boolean folding removes a rule.
    pub fn diagnostics(&self) -> PlanDiagnostics<'_> {
        let mut clauses: Vec<_> = self
            .required
            .iter()
            .map(|(name, kind)| Predicate::Required(name, *kind))
            .collect();
        clauses.extend(self.required_shapes.clone());
        PlanDiagnostics {
            valid_attributes: normalize_group(clauses, true),
            allow: &self.allow,
            deny: &self.deny,
            constraints: &self.constraints,
            mapped_permission: self.mapped_permission.as_ref(),
        }
    }

    pub fn check(&self, row: &Row) -> Decision {
        self.explain(row).decision
    }
    pub fn explain(&self, row: &Row) -> Explanation {
        let (decision, reason) = if self
            .required
            .iter()
            .any(|(name, kind)| row.get(name).is_none_or(|v| v.kind() != *kind))
            || self
                .required_shapes
                .iter()
                .any(|shape| evaluate(shape, row) != Some(true))
        {
            (Decision::Indeterminate, Reason::MissingOrInvalidAttribute)
        } else {
            match evaluate(&self.boundary, row) {
                Some(false) => (Decision::Denied, self.boundary_reason),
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
            if let BoundOperand::TextLiteral(right) = rhs {
                let Value::Text(left) = row.get(n)? else {
                    return None;
                };
                return match op {
                    Compare::Eq => Some(*left == right.as_ref()),
                    Compare::Ne => Some(*left != right.as_ref()),
                    _ => None,
                };
            }
            let right = match rhs {
                BoundOperand::TextLiteral(_) => unreachable!("handled above"),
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
        Predicate::IdentityShape {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
        } => Some(
            matches!(row.get(entity_type_field), Some(Value::Text(_)))
                && matches!(
                    (row.get(bigint_id_field), row.get(uuid_id_field)),
                    (Some(Value::Integer(_)), None) | (None, Some(Value::Uuid(_)))
                ),
        ),
        Predicate::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            identity,
        } => {
            let entity_type = row.get(entity_type_field)?;
            if *entity_type != Value::Text(identity.entity_type()) {
                return Some(false);
            }
            match identity.id() {
                SecurityId::BigInt(id) => {
                    if row.contains_key(uuid_id_field) {
                        Some(false)
                    } else {
                        Some(row.get(bigint_id_field) == Some(&Value::Integer(id)))
                    }
                }
                SecurityId::Uuid(id) => {
                    if row.contains_key(bigint_id_field) {
                        Some(false)
                    } else {
                        Some(row.get(uuid_id_field) == Some(&Value::Uuid(id)))
                    }
                }
            }
        }
        Predicate::Permission(_) | Predicate::Relationship(_) => None,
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
    if matches!(
        R::TABLE,
        "authority_boundaries"
            | "authority_entity_types"
            | "authority_identity_lifecycle"
            | "authority_dynamic_schemas"
            | "authority_roles"
            | "authority_permissions"
            | "authority_role_permissions"
            | "authority_principal_roles"
            | "authority_principal_permissions"
            | "authority_role_inheritance"
            | "authority_role_closure"
            | "authority_role_entity_types"
            | "authority_role_conflicts"
            | "authority_role_administrators"
            | "authority_relationship_tuples"
            | "authority_relationship_closure"
            | "authority_resource_grants"
            | "authority_revision_consumers"
            | "authority_audit_events"
            | "authority_audit_changes"
            | "authority_duty_conflicts"
            | "authority_duty_history"
    ) || !identifier(R::TABLE)
        || !identifier(R::AUTHORITY_KEY)
        || R::FIELDS.len() > 256
    {
        return Err(Error::InvalidSchema);
    }
    let mut schema = Schema::new();
    for f in R::FIELDS {
        if !identifier(f.name) || schema.insert(f.name, f.kind).is_some() {
            return Err(Error::InvalidSchema);
        }
    }
    if schema.get(R::ID_FIELD) != Some(&R::Id::KIND) {
        return Err(Error::InvalidSchema);
    }
    match (R::TENANT_FIELD, R::TENANT_KIND) {
        (None, None) => {}
        (Some(field), Some(kind))
            if matches!(kind, Kind::Integer | Kind::Uuid)
                && field != R::ID_FIELD
                && identifier(field)
                && schema.get(field) == Some(&kind) => {}
        _ => return Err(Error::InvalidSchema),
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
            Operand::TextLiteral(v) => {
                if v.len() > 4096 || v.contains('\0') {
                    return Err(Error::InvalidExpression);
                }
                Kind::Text
            }
            Operand::PrincipalOf(alias, kind) => {
                if !identifier(alias) || !matches!(kind, Kind::Integer | Kind::Uuid) {
                    return Err(Error::InvalidExpression);
                }
                *kind
            }
            Operand::Tenant => R::TENANT_KIND.ok_or(Error::InvalidExpression)?,
            Operand::Field(n) => field(n)?,
        };
        if kind != other || !op.accepts(kind) {
            return Err(Error::InvalidExpression);
        }
        Ok(())
    };
    match e {
        Expr::Constant(_) | Expr::AuthenticatedWith(_) => Ok(()),
        Expr::Related(relation)
            if permissions::valid_relation_key(relation) && !relation.starts_with("dynamic-") =>
        {
            Ok(())
        }
        Expr::Related(_) => Err(Error::InvalidExpression),
        Expr::RelatedTo {
            id_field,
            entity_type_field,
            entity_type,
            id_kind,
            relation,
        } => {
            if !identifier(entity_type)
                || !permissions::valid_relation_key(relation)
                || relation.starts_with("dynamic-")
                || !matches!(id_kind, Kind::Integer | Kind::Uuid)
                || field(id_field)? != *id_kind
                || entity_type_field
                    .is_some_and(|tag| tag == *id_field || field(tag) != Ok(Kind::Text))
            {
                return Err(Error::InvalidExpression);
            }
            Ok(())
        }

        Expr::Eq(n, v) => comparison(n, Compare::Eq, v),
        Expr::Compare(n, op, v) => comparison(n, *op, v),
        Expr::TypedCompare(n, kind, op, v) => {
            if field(n)? != *kind {
                return Err(Error::InvalidExpression);
            }
            comparison(n, *op, v)
        }
        Expr::MorphPrincipal {
            entity_type_field,
            id_field,
            id_kind,
        } => {
            if field(entity_type_field)? != Kind::Text
                || field(id_field)? != *id_kind
                || !matches!(id_kind, Kind::Integer | Kind::Uuid)
                || entity_type_field == id_field
            {
                return Err(Error::InvalidExpression);
            }
            Ok(())
        }
        Expr::IdentityPrincipal {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
        }
        | Expr::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            ..
        } => {
            if field(entity_type_field)? != Kind::Text
                || field(bigint_id_field)? != Kind::Integer
                || field(uuid_id_field)? != Kind::Uuid
                || entity_type_field == bigint_id_field
                || entity_type_field == uuid_id_field
                || bigint_id_field == uuid_id_field
            {
                return Err(Error::InvalidExpression);
            }
            Ok(())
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

    /// Validate mapped organizational targets against the trusted identity
    /// registry, independently of the current ability and actor. Native
    /// adapters must call this before publishing executable policies.
    pub fn validate_relationship_targets(&self, registry: &IdentityRegistry) -> Result<(), Error> {
        fn walk(expr: &Expr, registry: &IdentityRegistry) -> Result<(), Error> {
            match expr {
                Expr::RelatedTo {
                    entity_type,
                    id_kind,
                    ..
                } => {
                    let target = registry
                        .entity_type(entity_type)
                        .map_err(|_| Error::InvalidExpression)?;
                    let kind = match target.id_kind {
                        IdKind::BigInt => Kind::Integer,
                        IdKind::Uuid => Kind::Uuid,
                    };
                    if kind != *id_kind
                        || !(target.eligibility.resource || target.eligibility.relationship_node)
                    {
                        return Err(Error::InvalidExpression);
                    }
                }
                Expr::All(children) | Expr::Any(children) => {
                    for child in children {
                        walk(child, registry)?;
                    }
                }
                Expr::Not(child) => walk(child, registry)?,
                _ => {}
            }
            Ok(())
        }
        for rule in &self.rules {
            walk(&rule.when, registry)?;
        }
        Ok(())
    }

    /// Bind an identity-aware policy to a trusted direct actor context.
    /// The host adapter validates the application/storage binding. Standalone
    /// resources have no tenant column.
    pub fn bind_authorization(
        &self,
        ctx: &AuthorizationContext,
        ability: R::Ability,
    ) -> Result<Plan<R>, Error> {
        let boundary = ctx.boundary();
        let (boundary_predicate, tenant_value) = match (R::TENANT_FIELD, boundary.tenant()) {
            (None, None) if boundary.is_standalone() => (Predicate::Constant(true), None),
            (Some(field), Some(id)) if R::TENANT_KIND == Some(id.as_value().kind()) => (
                Predicate::Compare(field, Compare::Eq, BoundOperand::Value(id.as_value())),
                Some(id.as_value()),
            ),
            _ => return Err(Error::BoundaryMismatch),
        };
        validate_identity_context(&self.rules, ctx)?;
        Ok(bind_rules(
            ability,
            &self.rules,
            &self.schema,
            BindContext {
                context: *ctx,
                boundary: boundary_predicate,
                boundary_reason: Reason::AuthorizationBoundary,
                principal: ctx.principal(),
                tenant: tenant_value,
            },
        ))
    }
    /// Delegated access requires every ancestor's mandatory static and deny
    /// predicates to hold. The current relational representation can prove
    /// this for principal-independent restrictions on the same row only.
    /// Reject unsupported configurations rather than silently weaken them.
    pub fn validate_delegation(
        &self,
        ability: R::Ability,
        catalog: &PermissionCatalog<R>,
    ) -> Result<(), Error> {
        if catalog.delegation_for(ability)
            && self.rules.iter().any(|r| {
                r.ability == ability && r.effect != Effect::Allow && principal_sensitive(&r.when)
            })
        {
            return Err(Error::InvalidExpression);
        }
        Ok(())
    }

    /// Bind static ABAC rules and tenant-scoped direct/RBAC permissions into
    /// the same normalized predicate. The row evaluator reports Indeterminate
    /// for database-backed permission nodes; PostgreSQL resolves them.
    pub fn bind_with_permissions(
        &self,
        ctx: &AuthorizationContext,
        ability: R::Ability,
        catalog: &PermissionCatalog<R>,
    ) -> Result<Plan<R>, Error> {
        self.validate_delegation(ability, catalog)?;
        let mut plan = self.bind_authorization(ctx, ability)?;
        if let Some((field, object)) = catalog.object_scope() {
            if catalog.key_for(ability).is_none() {
                return Err(Error::InvalidExpression);
            }
            plan.required.insert(field, Kind::Text);
            plan.constraints = normalize_group(
                vec![
                    plan.constraints,
                    Predicate::Compare(field, Compare::Eq, BoundOperand::TextLiteral(object)),
                ],
                true,
            );
        }
        if let Some(permission_key) = catalog.key_for(ability) {
            plan.requires_permission_state = true;
            let scope = |effect| PermissionCheck {
                boundary_key: ctx.boundary().key(),
                principal_type: ctx.principal().entity_type(),
                principal_key: ctx.principal().id().key(),
                resource_key: R::AUTHORITY_KEY,
                permission_key: permission_key.into(),
                relation_key: catalog.relation_for(ability).map(Into::into),
                grants: catalog.grants_for(ability),
                delegation: catalog.delegation_for(ability),
                resource_table: R::TABLE,
                resource_id_field: R::ID_FIELD,
                resource_id_kind: R::Id::KIND,
                effect,
            };
            plan.mapped_permission = Some(scope(PermissionEffect::Allow));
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
        Ok(plan)
    }
}

fn principal_sensitive(expr: &Expr) -> bool {
    match expr {
        Expr::Eq(_, operand)
        | Expr::Compare(_, _, operand)
        | Expr::TypedCompare(_, _, _, operand) => matches!(operand, Operand::PrincipalOf(..)),
        Expr::AuthenticatedWith(_)
        | Expr::MorphPrincipal { .. }
        | Expr::IdentityPrincipal { .. }
        | Expr::Related(_)
        | Expr::RelatedTo { .. } => true,
        Expr::All(children) | Expr::Any(children) => children.iter().any(principal_sensitive),
        Expr::Not(child) => principal_sensitive(child),
        Expr::Constant(_) | Expr::In(..) | Expr::IdentityEquals { .. } => false,
    }
}

fn relationship_sensitive(expr: &Expr) -> bool {
    match expr {
        Expr::Related(_) | Expr::RelatedTo { .. } => true,
        Expr::All(children) | Expr::Any(children) => children.iter().any(relationship_sensitive),
        Expr::Not(child) => relationship_sensitive(child),
        _ => false,
    }
}

/// Validate and bind static rules using the same identity-aware compiler.
pub fn compile<R: Resource>(
    ctx: &AuthorizationContext,
    ability: R::Ability,
    rules: &[Rule<R>],
) -> Result<Plan<R>, Error> {
    ValidatedPolicy::new(rules.to_vec())?.bind_authorization(ctx, ability)
}
fn bind_rules<R: Resource>(
    ability: R::Ability,
    rules: &[Rule<R>],
    schema: &Schema,
    context: BindContext,
) -> Plan<R> {
    let mut required = Schema::from([(R::ID_FIELD, R::Id::KIND)]);
    if let (Some(field), Some(kind)) = (R::TENANT_FIELD, R::TENANT_KIND) {
        required.insert(field, kind);
    }
    let mut required_shapes = Vec::new();
    let (mut allows, mut denies, mut constraints) = (Vec::new(), Vec::new(), Vec::new());
    for r in rules.iter().filter(|r| r.ability == ability) {
        collect_identity_shapes(&r.when, &mut required_shapes);
        let p = bind_expr::<R>(
            &r.when,
            schema,
            &mut required,
            context.principal,
            context.tenant,
            context.context.verification(),
        );
        match r.effect {
            Effect::Allow => allows.push(p),
            Effect::Deny => denies.push(p),
            Effect::Require => constraints.push(p),
        }
    }
    let allow = normalize_group(allows, false);
    let deny = normalize_group(denies, false);
    let constraints = normalize_group(constraints, true);
    let mut plan = Plan {
        context: context.context,
        predicate: Predicate::Constant(false),
        mapped_permission: None,
        requires_permission_state: rules
            .iter()
            .any(|r| r.ability == ability && relationship_sensitive(&r.when)),
        required,
        required_shapes,
        boundary: context.boundary,
        boundary_reason: context.boundary_reason,
        allow,
        deny,
        constraints,
        _resource: PhantomData,
    };
    plan.rebuild_predicate();
    plan
}

fn collect_identity_shapes(expr: &Expr, shapes: &mut Vec<Predicate>) {
    match expr {
        Expr::IdentityPrincipal {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
        }
        | Expr::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            ..
        } => {
            let shape = Predicate::IdentityShape {
                entity_type_field,
                bigint_id_field,
                uuid_id_field,
            };
            if !shapes.contains(&shape) {
                shapes.push(shape);
            }
        }
        Expr::All(children) | Expr::Any(children) => {
            for child in children {
                collect_identity_shapes(child, shapes);
            }
        }
        Expr::Not(child) => collect_identity_shapes(child, shapes),
        _ => {}
    }
}

fn validate_identity_context<R: Resource>(
    rules: &[Rule<R>],
    ctx: &DirectIdentityContext,
) -> Result<(), Error> {
    fn walk(expr: &Expr, boundary: AuthorizationBoundary, verified: bool) -> Result<(), Error> {
        match expr {
            Expr::AuthenticatedWith(_) if !verified => Err(Error::InvalidExpression),
            Expr::IdentityEquals { identity, .. } if identity.boundary() != boundary => {
                Err(Error::BoundaryMismatch)
            }
            Expr::Eq(_, Operand::Tenant)
            | Expr::Compare(_, _, Operand::Tenant)
            | Expr::TypedCompare(_, _, _, Operand::Tenant)
                if boundary.tenant().is_none() =>
            {
                Err(Error::BoundaryMismatch)
            }
            Expr::All(children) | Expr::Any(children) => {
                for child in children {
                    walk(child, boundary, verified)?;
                }
                Ok(())
            }
            Expr::Not(child) => walk(child, boundary, verified),
            _ => Ok(()),
        }
    }
    for rule in rules {
        walk(&rule.when, ctx.boundary(), ctx.verification().is_some())?;
    }
    Ok(())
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
    schema: &Schema,
    required: &mut Schema,
    principal: EntityIdentity,
    tenant: Option<Value>,
    verification: Option<ContextVerification>,
) -> Predicate {
    let bind_compare = |n: &'static str, op, operand: &Operand, required: &mut Schema| {
        if let Some(k) = schema.get(n) {
            required.insert(n, *k);
        }
        let operand = match operand {
            Operand::Literal(v) => BoundOperand::Value(*v),
            Operand::TextLiteral(v) => BoundOperand::TextLiteral(v.clone()),
            Operand::PrincipalOf(alias, kind) => {
                if principal.entity_type() != *alias || principal.id().as_value().kind() != *kind {
                    return Predicate::Constant(false);
                }
                BoundOperand::Value(principal.id().as_value())
            }
            Operand::Tenant => tenant
                .map(BoundOperand::Value)
                .unwrap_or(BoundOperand::Value(Value::Boolean(false))),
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
        Expr::AuthenticatedWith(method) => {
            Predicate::Constant(verification.is_some_and(|v| v.method() == *method))
        }
        Expr::Related(relation) => {
            Predicate::Relationship(RelationshipCheck::bind::<R>(principal, relation))
        }
        Expr::RelatedTo {
            id_field,
            entity_type_field,
            entity_type,
            id_kind,
            relation,
        } => {
            required.insert(id_field, *id_kind);
            let mut check = RelationshipCheck::bind::<R>(principal, relation);
            check.resource_key = entity_type;
            check.resource_id_field = id_field;
            check.resource_id_kind = *id_kind;
            let predicate = Predicate::Relationship(check);
            if let Some(tag) = entity_type_field {
                required.insert(tag, Kind::Text);
                Predicate::All(vec![
                    Predicate::Compare(
                        tag,
                        Compare::Eq,
                        BoundOperand::Value(Value::Text(entity_type)),
                    ),
                    predicate,
                ])
            } else {
                predicate
            }
        }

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
        Expr::MorphPrincipal {
            entity_type_field,
            id_field,
            id_kind,
        } => {
            required.insert(entity_type_field, Kind::Text);
            required.insert(id_field, *id_kind);
            if principal.id().as_value().kind() != *id_kind {
                Predicate::Constant(false)
            } else {
                Predicate::All(vec![
                    Predicate::Compare(
                        entity_type_field,
                        Compare::Eq,
                        BoundOperand::Value(Value::Text(principal.entity_type())),
                    ),
                    Predicate::Compare(
                        id_field,
                        Compare::Eq,
                        BoundOperand::Value(principal.id().as_value()),
                    ),
                ])
            }
        }
        Expr::IdentityPrincipal {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
        } => Predicate::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            identity: principal,
        },
        Expr::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            identity,
        } => Predicate::IdentityEquals {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            identity: *identity,
        },
        Expr::All(ps) | Expr::Any(ps) => {
            let children = ps
                .iter()
                .map(|p| bind_expr::<R>(p, schema, required, principal, tenant, verification))
                .collect();
            normalize_group(children, matches!(e, Expr::All(_)))
        }
        Expr::Not(p) => negate(bind_expr::<R>(
            p,
            schema,
            required,
            principal,
            tenant,
            verification,
        )),
    }
}

#[cfg(test)]
mod tests;
