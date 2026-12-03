use crate::{Kind, Resource, Value};
use std::marker::PhantomData;
pub use uuid::Uuid;

mod sealed {
    pub trait Sealed {}
    impl Sealed for i64 {}
    impl Sealed for super::Uuid {}
}
/// Closed set of database identifier representations whose equality semantics
/// are shared by Rust and PostgreSQL. App-specific domain newtypes may wrap
/// these representations and convert explicitly at their trusted boundary.
pub trait Identifier: sealed::Sealed + Copy + Eq + Send + Sync + 'static {
    const KIND: Kind;
    fn as_value(self) -> Value;
    fn revision_key(self) -> String;
}
impl Identifier for i64 {
    const KIND: Kind = Kind::Integer;
    fn as_value(self) -> Value {
        Value::Integer(self)
    }
    fn revision_key(self) -> String {
        format!("i64:{self}")
    }
}
impl Identifier for Uuid {
    const KIND: Kind = Kind::Uuid;
    fn as_value(self) -> Value {
        Value::Uuid(self)
    }
    fn revision_key(self) -> String {
        format!("uuid:{self}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantId<T: Identifier = i64>(pub T);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalId<T: Identifier = i64>(pub T);

/// Construct from trusted, currently verified host membership, never HTTP input.
#[derive(Debug, Clone, Copy)]
pub struct Context<T: Identifier = i64, P: Identifier = i64> {
    tenant: TenantId<T>,
    principal: PrincipalId<P>,
}
impl<T: Identifier, P: Identifier> Context<T, P> {
    pub fn from_verified_membership(tenant: TenantId<T>, principal: PrincipalId<P>) -> Self {
        Self { tenant, principal }
    }
    pub fn tenant(&self) -> TenantId<T> {
        self.tenant
    }
    pub fn principal(&self) -> PrincipalId<P> {
        self.principal
    }
}
/// Resource-specific identifier with the associated storage representation.
///
/// ```compile_fail
/// use authority_core::*;
/// # fn example<R: Resource<Id=Uuid>>() {
/// let _ = ResourceId::<R>::new(42_i64);
/// # }
/// ```
pub struct ResourceId<R: Resource> {
    value: R::Id,
    _resource: PhantomData<R>,
}
impl<R: Resource> ResourceId<R> {
    pub fn new(value: R::Id) -> Self {
        Self {
            value,
            _resource: PhantomData,
        }
    }
    pub fn value(&self) -> R::Id {
        self.value
    }
}
