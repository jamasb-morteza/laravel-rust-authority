//! Portable relational authorization plan boundary.
#![forbid(unsafe_code)]
use authority_core::{Plan, Predicate, Resource};

/// A fresh read scope, with no arbitrary SQL or caller-provided table name.
pub struct ReadScope<'a, R: Resource> {
    plan: &'a Plan<R>,
}
impl<'a, R: Resource> ReadScope<'a, R> {
    pub fn new(plan: &'a Plan<R>) -> Self {
        Self { plan }
    }
    pub fn table(&self) -> &'static str {
        R::TABLE
    }
    pub fn predicate(&self) -> &Predicate {
        self.plan.predicate()
    }
}
