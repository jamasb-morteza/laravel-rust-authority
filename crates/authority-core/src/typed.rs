use crate::{Compare, Effect, Expr, Kind, Operand, Resource, Rule, Uuid, Value};
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
    impl Sealed for i64 {}
    impl Sealed for bool {}
    impl Sealed for super::Uuid {}
}
pub trait Attribute: sealed::Sealed + Copy {
    const KIND: Kind;
    fn to_value(self) -> Value;
}
impl Attribute for i64 {
    const KIND: Kind = Kind::Integer;
    fn to_value(self) -> Value {
        Value::Integer(self)
    }
}
impl Attribute for bool {
    const KIND: Kind = Kind::Boolean;
    fn to_value(self) -> Value {
        Value::Boolean(self)
    }
}
impl Attribute for Uuid {
    const KIND: Kind = Kind::Uuid;
    fn to_value(self) -> Value {
        Value::Uuid(self)
    }
}

/// Typed field declaration. Resource and value compatibility are checked by
/// the compiler. The declared column name/type is checked against the trusted
/// resource schema when validating the policy.
///
/// ```compile_fail
/// use authority_core::*;
/// # fn example<R:Resource>() {
/// let locked=TypedField::<R,bool>::new("locked");
/// let _ = locked.eq(7_i64);
/// # }
/// ```
/// ```compile_fail
/// use authority_core::*;
/// # fn example<A:Resource,B:Resource>() {
/// let a=TypedField::<A,i64>::new("owner_id");
/// let b=TypedField::<B,i64>::new("owner_id");
/// let _=a.eq_field(b);
/// # }
/// ```
pub struct TypedField<R: Resource, T: Attribute> {
    name: &'static str,
    _type: PhantomData<fn() -> (R, T)>,
}
impl<R: Resource, T: Attribute> Copy for TypedField<R, T> {}
impl<R: Resource, T: Attribute> Clone for TypedField<R, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource, T: Attribute> TypedField<R, T> {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            _type: PhantomData,
        }
    }
    fn compare(self, op: Compare, rhs: Operand) -> TypedExpr<R> {
        TypedExpr::new(Expr::TypedCompare(self.name, T::KIND, op, rhs))
    }
    pub fn eq(self, v: T) -> TypedExpr<R> {
        self.compare(Compare::Eq, Operand::Literal(v.to_value()))
    }
    pub fn ne(self, v: T) -> TypedExpr<R> {
        self.compare(Compare::Ne, Operand::Literal(v.to_value()))
    }
    pub fn eq_field(self, v: Self) -> TypedExpr<R> {
        self.compare(Compare::Eq, Operand::Field(v.name))
    }
    pub fn ne_field(self, v: Self) -> TypedExpr<R> {
        self.compare(Compare::Ne, Operand::Field(v.name))
    }
    pub fn one_of(self, values: impl IntoIterator<Item = T>) -> TypedExpr<R> {
        // Validation rejects >1024 operands. Bound the allocation even for
        // hostile or infinite iterators; retain one extra item to signal error.
        TypedExpr::new(Expr::In(
            self.name,
            values
                .into_iter()
                .take(1025)
                .map(Attribute::to_value)
                .collect(),
        ))
    }
}
impl<R: Resource> TypedField<R, i64> {
    pub fn lt(self, v: i64) -> TypedExpr<R> {
        self.compare(Compare::Lt, Operand::Literal(v.to_value()))
    }
    pub fn le(self, v: i64) -> TypedExpr<R> {
        self.compare(Compare::Le, Operand::Literal(v.to_value()))
    }
    pub fn gt(self, v: i64) -> TypedExpr<R> {
        self.compare(Compare::Gt, Operand::Literal(v.to_value()))
    }
    pub fn ge(self, v: i64) -> TypedExpr<R> {
        self.compare(Compare::Ge, Operand::Literal(v.to_value()))
    }
    pub fn le_field(self, v: Self) -> TypedExpr<R> {
        self.compare(Compare::Le, Operand::Field(v.name))
    }
    pub fn ge_field(self, v: Self) -> TypedExpr<R> {
        self.compare(Compare::Ge, Operand::Field(v.name))
    }
}
impl<R: Resource> TypedField<R, R::Principal>
where
    R::Principal: Attribute,
{
    pub fn eq_principal(self) -> TypedExpr<R> {
        self.compare(Compare::Eq, Operand::Principal)
    }
}
impl<R: Resource> TypedField<R, R::Tenant>
where
    R::Tenant: Attribute,
{
    pub fn eq_tenant(self) -> TypedExpr<R> {
        self.compare(Compare::Eq, Operand::Tenant)
    }
}
/// Resource-branded expression, only constructible through typed builders.
///
/// ```
/// use authority_core::*;
/// # fn example<R: Resource<Principal=i64>>(ability:R::Ability, ctx:&ResourceContext<R>) -> Result<(),Error> {
/// let owner=TypedField::<R,i64>::new("owner_id");
/// let locked=TypedField::<R,bool>::new("locked");
/// let policy=ValidatedPolicy::new(vec![
///     Rule::allow(ability,owner.eq_principal()),
///     Rule::deny(ability,locked.eq(true)),
///     Rule::require(ability,owner.ge(1)),
/// ])?;
/// let _plan=policy.bind(ctx,ability);
/// # Ok(())
/// # }
/// ```
pub struct TypedExpr<R: Resource> {
    expr: Expr,
    _resource: PhantomData<fn() -> R>,
}
impl<R: Resource> TypedExpr<R> {
    fn new(expr: Expr) -> Self {
        Self {
            expr,
            _resource: PhantomData,
        }
    }
    pub fn always() -> Self {
        Self::new(Expr::Constant(true))
    }
    pub fn never() -> Self {
        Self::new(Expr::Constant(false))
    }
    pub fn and(self, other: Self) -> Self {
        Self::new(Expr::All(vec![self.expr, other.expr]))
    }
    pub fn or(self, other: Self) -> Self {
        Self::new(Expr::Any(vec![self.expr, other.expr]))
    }
}
impl<R: Resource> std::ops::Not for TypedExpr<R> {
    type Output = Self;
    fn not(self) -> Self {
        Self::new(Expr::Not(Box::new(self.expr)))
    }
}
impl<R: Resource> Rule<R> {
    pub fn allow(ability: R::Ability, when: TypedExpr<R>) -> Self {
        Self {
            ability,
            effect: Effect::Allow,
            when: when.expr,
        }
    }
    pub fn deny(ability: R::Ability, when: TypedExpr<R>) -> Self {
        Self {
            ability,
            effect: Effect::Deny,
            when: when.expr,
        }
    }
    pub fn require(ability: R::Ability, when: TypedExpr<R>) -> Self {
        Self {
            ability,
            effect: Effect::Require,
            when: when.expr,
        }
    }
}
