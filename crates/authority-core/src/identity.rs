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
pub trait Identifier: sealed::Sealed + Copy + Eq + std::hash::Hash + Send + Sync + 'static {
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
impl<R: Resource> Copy for ResourceId<R> {}
impl<R: Resource> Clone for ResourceId<R> {
    fn clone(&self) -> Self {
        *self
    }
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
