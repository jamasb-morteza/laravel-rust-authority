use crate::{
    Compare, Effect, EntityIdentity, EntityModel, Expr, Kind, Operand, Resource, Rule, Uuid, Value,
};
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
    impl Sealed for i64 {}
    impl Sealed for bool {}
    impl Sealed for super::Uuid {}
    impl Sealed for &'static str {}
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
impl Attribute for &'static str {
    const KIND: Kind = Kind::Text;
    fn to_value(self) -> Value {
        Value::Text(self)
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
    pub const fn name(self) -> &'static str {
        self.name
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
impl<R: Resource, T: Attribute> TypedField<R, T> {
    /// Compare a single-type foreign key with a verified principal of M only.
    pub fn eq_principal_of<M: EntityModel<Id = T>>(self) -> TypedExpr<R> {
        self.compare(Compare::Eq, Operand::PrincipalOf(M::ALIAS, T::KIND))
    }
    /// A host-declared single-type native foreign key to an organizational
    /// entity. Match the actor's effective relation on that entity, not on
    /// every record owned by it. The field must never be polymorphic.
    pub fn related_to<M: EntityModel<Id = T>>(self, relation: &'static str) -> TypedExpr<R> {
        TypedExpr::new(Expr::RelatedTo {
            id_field: self.name,
            entity_type_field: None,
            entity_type: M::ALIAS,
            id_kind: T::KIND,
            relation,
        })
    }
    pub fn eq_tenant(self) -> TypedExpr<R> {
        self.compare(Compare::Eq, Operand::Tenant)
    }
}

/// A conventional morph pair (type discriminator and one native ID column).
/// For heterogeneous native ID kinds use TypedIdentityField instead.
pub struct TypedMorphField<R: Resource, T: Attribute + crate::Identifier> {
    entity_type_field: &'static str,
    id_field: &'static str,
    marker: PhantomData<fn() -> (R, T)>,
}
impl<R: Resource, T: Attribute + crate::Identifier> Copy for TypedMorphField<R, T> {}
impl<R: Resource, T: Attribute + crate::Identifier> Clone for TypedMorphField<R, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource, T: Attribute + crate::Identifier> TypedMorphField<R, T> {
    pub const fn new(entity_type_field: &'static str, id_field: &'static str) -> Self {
        Self {
            entity_type_field,
            id_field,
            marker: PhantomData,
        }
    }
    /// Match an effective relation only when the stored morph tag and
    /// native ID identify the configured organizational entity type.
    pub fn related_to<M: EntityModel<Id = T>>(self, relation: &'static str) -> TypedExpr<R> {
        TypedExpr::new(Expr::RelatedTo {
            id_field: self.id_field,
            entity_type_field: Some(self.entity_type_field),
            entity_type: M::ALIAS,
            id_kind: <T as Attribute>::KIND,
            relation,
        })
    }
    pub fn eq_principal(self) -> TypedExpr<R> {
        TypedExpr::new(Expr::MorphPrincipal {
            entity_type_field: self.entity_type_field,
            id_field: self.id_field,
            id_kind: <T as Attribute>::KIND,
        })
    }
}

/// Typed mapping for a polymorphic identity stored as a discriminator and
/// nullable native BIGINT/UUID columns. The three columns must be distinct.
pub struct TypedIdentityField<R: Resource> {
    entity_type_field: &'static str,
    bigint_id_field: &'static str,
    uuid_id_field: &'static str,
    _resource: PhantomData<fn() -> R>,
}
impl<R: Resource> Copy for TypedIdentityField<R> {}
impl<R: Resource> Clone for TypedIdentityField<R> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource> TypedIdentityField<R> {
    pub const fn new(
        entity_type_field: &'static str,
        bigint_id_field: &'static str,
        uuid_id_field: &'static str,
    ) -> Self {
        Self {
            entity_type_field,
            bigint_id_field,
            uuid_id_field,
            _resource: PhantomData,
        }
    }

    /// The registered backing column names for this identity mapping.
    pub const fn columns(self) -> (&'static str, &'static str, &'static str) {
        (
            self.entity_type_field,
            self.bigint_id_field,
            self.uuid_id_field,
        )
    }

    /// Compare the resource owner with the verified effective principal.
    /// The compiler binds both entity type and native ID representation.
    pub fn eq_principal(self) -> TypedExpr<R> {
        TypedExpr::new(Expr::IdentityPrincipal {
            entity_type_field: self.entity_type_field,
            bigint_id_field: self.bigint_id_field,
            uuid_id_field: self.uuid_id_field,
        })
    }

    /// Compare against a registry-resolved identity in the same authorization
    /// boundary. The policy binder rejects identities from another boundary.
    pub fn eq_identity(self, identity: EntityIdentity) -> TypedExpr<R> {
        TypedExpr::new(Expr::IdentityEquals {
            entity_type_field: self.entity_type_field,
            bigint_id_field: self.bigint_id_field,
            uuid_id_field: self.uuid_id_field,
            identity,
        })
    }
}

/// Resource-branded expression, only constructible through typed builders.
///
/// ```
/// use authority_core::*;
/// # fn example<R: Resource>(ability:R::Ability, ctx:&AuthorizationContext) -> Result<(),Error> {
/// let locked=TypedField::<R,bool>::new("locked");
/// let policy=ValidatedPolicy::new(vec![Rule::allow(ability,!locked.eq(true))])?;
/// let _plan=policy.bind_authorization(ctx,ability)?;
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
    /// Compose an effective relationship into a policy. Use Rule::require
    /// to constrain an existing permission rather than grant access.
    pub fn related(relation: &'static str) -> Self {
        Self::new(Expr::Related(relation))
    }
    /// Match the exact trusted authentication method. For mandatory MFA
    /// apply this with Rule::require; it does not verify credentials itself.
    pub fn authenticated_with(method: crate::AuthenticationMethod) -> Self {
        Self::new(Expr::AuthenticatedWith(method))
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
