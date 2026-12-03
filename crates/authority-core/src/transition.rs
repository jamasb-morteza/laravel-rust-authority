//! A mandatory, typed constraint on two snapshots of the same record.
//! It cannot grant access, load a row, or replace a normal authorization plan.
use crate::{Attribute, Compare, Error, Kind, Resource, TypedField, Uuid, Value};
use std::{collections::BTreeMap, marker::PhantomData, ops::Not};

/// Owned native scalar for short-lived transaction snapshots. No leaked
/// runtime text and no serialization of domain values into audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionValue {
    Integer(i64),
    Boolean(bool),
    Uuid(Uuid),
    Text(String),
}
impl TransitionValue {
    pub fn kind(&self) -> Kind {
        match self {
            Self::Integer(_) => Kind::Integer,
            Self::Boolean(_) => Kind::Boolean,
            Self::Uuid(_) => Kind::Uuid,
            Self::Text(_) => Kind::Text,
        }
    }
    fn scalar(&self) -> Option<Value> {
        match self {
            Self::Integer(v) => Some(Value::Integer(*v)),
            Self::Boolean(v) => Some(Value::Boolean(*v)),
            Self::Uuid(v) => Some(Value::Uuid(*v)),
            Self::Text(_) => None,
        }
    }
    fn compare(&self, op: Compare, rhs: &Self) -> bool {
        if self.kind() != rhs.kind() || !op.accepts(self.kind()) {
            return false;
        }
        if let (Self::Text(a), Self::Text(b)) = (self, rhs) {
            return match op {
                Compare::Eq => a == b,
                Compare::Ne => a != b,
                _ => false,
            };
        }
        self.scalar()
            .zip(rhs.scalar())
            .is_some_and(|(a, b)| op.evaluate(a, b))
    }
}
impl From<Value> for TransitionValue {
    fn from(value: Value) -> Self {
        match value {
            Value::Integer(v) => Self::Integer(v),
            Value::Boolean(v) => Self::Boolean(v),
            Value::Uuid(v) => Self::Uuid(v),
            Value::Text(v) => Self::Text(v.to_owned()),
        }
    }
}
pub type TransitionSnapshot = BTreeMap<&'static str, TransitionValue>;

#[derive(Debug, Clone, Copy)]
enum Side {
    Before,
    After,
}
#[derive(Debug, Clone, Copy)]
struct SnapshotField {
    name: &'static str,
    kind: Kind,
    side: Side,
}
enum Operand {
    Field(SnapshotField),
    Literal(TransitionValue),
}
enum Expr {
    Compare(SnapshotField, Compare, Operand),
    All(Box<Expr>, Box<Expr>),
    Any(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

/// A resource-branded operand selecting the old or proposed/stored state.
///
/// ```compile_fail
/// use authority_core::*;
/// # fn example<R: Resource>() {
/// let amount=TypedField::<R,i64>::new("amount");
/// let locked=TypedField::<R,bool>::new("locked");
/// let _=amount.after().eq_field(locked.before());
/// # }
/// ```
/// ```compile_fail
/// use authority_core::*;
/// # fn example<A: Resource,B: Resource>() {
/// let a=TypedField::<A,i64>::new("amount");
/// let b=TypedField::<B,i64>::new("amount");
/// let _=a.after().eq_field(b.before());
/// # }
/// ```
pub struct StateField<R: Resource, T: Attribute> {
    field: SnapshotField,
    marker: PhantomData<fn() -> (R, T)>,
}
impl<R: Resource, T: Attribute> Copy for StateField<R, T> {}
impl<R: Resource, T: Attribute> Clone for StateField<R, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource, T: Attribute> TypedField<R, T> {
    pub fn before(self) -> StateField<R, T> {
        StateField::new(self.name(), Side::Before)
    }
    pub fn after(self) -> StateField<R, T> {
        StateField::new(self.name(), Side::After)
    }
    pub fn changed(self) -> TransitionExpr<R> {
        self.after().ne_field(self.before())
    }
    pub fn unchanged(self) -> TransitionExpr<R> {
        self.after().eq_field(self.before())
    }
}
impl<R: Resource, T: Attribute> StateField<R, T> {
    fn new(name: &'static str, side: Side) -> Self {
        Self {
            field: SnapshotField {
                name,
                kind: T::KIND,
                side,
            },
            marker: PhantomData,
        }
    }
    fn comparison(self, op: Compare, rhs: Operand) -> TransitionExpr<R> {
        TransitionExpr::new(Expr::Compare(self.field, op, rhs))
    }
    pub fn eq(self, v: T) -> TransitionExpr<R> {
        self.comparison(Compare::Eq, Operand::Literal(v.to_value().into()))
    }
    pub fn ne(self, v: T) -> TransitionExpr<R> {
        self.comparison(Compare::Ne, Operand::Literal(v.to_value().into()))
    }
    pub fn eq_field(self, v: Self) -> TransitionExpr<R> {
        self.comparison(Compare::Eq, Operand::Field(v.field))
    }
    pub fn ne_field(self, v: Self) -> TransitionExpr<R> {
        self.comparison(Compare::Ne, Operand::Field(v.field))
    }
}
impl<R: Resource> StateField<R, i64> {
    pub fn lt(self, v: i64) -> TransitionExpr<R> {
        self.comparison(Compare::Lt, Operand::Literal(Value::Integer(v).into()))
    }
    pub fn le(self, v: i64) -> TransitionExpr<R> {
        self.comparison(Compare::Le, Operand::Literal(Value::Integer(v).into()))
    }
    pub fn gt(self, v: i64) -> TransitionExpr<R> {
        self.comparison(Compare::Gt, Operand::Literal(Value::Integer(v).into()))
    }
    pub fn ge(self, v: i64) -> TransitionExpr<R> {
        self.comparison(Compare::Ge, Operand::Literal(Value::Integer(v).into()))
    }
    pub fn lt_field(self, v: Self) -> TransitionExpr<R> {
        self.comparison(Compare::Lt, Operand::Field(v.field))
    }
    pub fn le_field(self, v: Self) -> TransitionExpr<R> {
        self.comparison(Compare::Le, Operand::Field(v.field))
    }
    pub fn gt_field(self, v: Self) -> TransitionExpr<R> {
        self.comparison(Compare::Gt, Operand::Field(v.field))
    }
    pub fn ge_field(self, v: Self) -> TransitionExpr<R> {
        self.comparison(Compare::Ge, Operand::Field(v.field))
    }
}

/// A typed mandatory pair expression. Compose via AND, OR and NOT.
pub struct TransitionExpr<R: Resource> {
    expr: Expr,
    marker: PhantomData<fn() -> R>,
}
impl<R: Resource> TransitionExpr<R> {
    fn new(expr: Expr) -> Self {
        Self {
            expr,
            marker: PhantomData,
        }
    }
    pub fn and(self, rhs: Self) -> Self {
        Self::new(Expr::All(Box::new(self.expr), Box::new(rhs.expr)))
    }
    pub fn or(self, rhs: Self) -> Self {
        Self::new(Expr::Any(Box::new(self.expr), Box::new(rhs.expr)))
    }
}
impl<R: Resource> Not for TransitionExpr<R> {
    type Output = Self;
    fn not(self) -> Self {
        Self::new(Expr::Not(Box::new(self.expr)))
    }
}

/// Validated pair constraint, independent of persistence or authentication.
/// Both snapshots must contain all referenced columns with the exact native
/// type, including those in inactive branches. Missing/NULL never authorizes.
pub struct TransitionConstraint<R: Resource> {
    expression: TransitionExpr<R>,
    required: BTreeMap<&'static str, Kind>,
}
impl<R: Resource> TransitionConstraint<R> {
    pub fn new(expression: TransitionExpr<R>) -> Result<Self, Error> {
        let schema = crate::schema::<R>()?;
        let mut required = BTreeMap::new();
        let mut budget = 1024;
        fn walk(
            expr: &Expr,
            depth: usize,
            budget: &mut usize,
            schema: &BTreeMap<&'static str, Kind>,
            required: &mut BTreeMap<&'static str, Kind>,
        ) -> Result<(), Error> {
            if depth > 32 {
                return Err(Error::ComplexityLimit);
            }
            crate::spend(budget, 1)?;
            let mut field = |f: SnapshotField| {
                if schema.get(f.name) != Some(&f.kind) {
                    return Err(Error::InvalidExpression);
                }
                required.insert(f.name, f.kind);
                if required.len() > 64 {
                    return Err(Error::ComplexityLimit);
                }
                Ok(())
            };
            match expr {
                Expr::Compare(a, op, b) => {
                    field(*a)?;
                    let kind = match b {
                        Operand::Field(f) => {
                            field(*f)?;
                            f.kind
                        }
                        Operand::Literal(v) => v.kind(),
                    };
                    if a.kind != kind || !op.accepts(kind) {
                        return Err(Error::InvalidExpression);
                    }
                }
                Expr::All(a, b) | Expr::Any(a, b) => {
                    walk(a, depth + 1, budget, schema, required)?;
                    walk(b, depth + 1, budget, schema, required)?;
                }
                Expr::Not(a) => walk(a, depth + 1, budget, schema, required)?,
            }
            Ok(())
        }
        walk(&expression.expr, 0, &mut budget, &schema, &mut required)?;
        Ok(Self {
            expression,
            required,
        })
    }
    pub fn required_fields(&self) -> impl Iterator<Item = (&'static str, Kind)> + '_ {
        self.required.iter().map(|(name, kind)| (*name, *kind))
    }
    pub fn allows(&self, before: &TransitionSnapshot, after: &TransitionSnapshot) -> bool {
        if !self.required_fields().all(|(name, kind)| {
            [before, after]
                .iter()
                .all(|row| row.get(name).is_some_and(|v| v.kind() == kind))
        }) {
            return false;
        }
        fn evaluate(expr: &Expr, before: &TransitionSnapshot, after: &TransitionSnapshot) -> bool {
            let field = |f: SnapshotField| {
                match f.side {
                    Side::Before => before,
                    Side::After => after,
                }
                .get(f.name)
                .expect("validated snapshot")
            };
            match expr {
                Expr::Compare(a, op, b) => field(*a).compare(
                    *op,
                    match b {
                        Operand::Field(f) => field(*f),
                        Operand::Literal(v) => v,
                    },
                ),
                Expr::All(a, b) => evaluate(a, before, after) && evaluate(b, before, after),
                Expr::Any(a, b) => evaluate(a, before, after) || evaluate(b, before, after),
                Expr::Not(a) => !evaluate(a, before, after),
            }
        }
        evaluate(&self.expression.expr, before, after)
    }
}
#[cfg(test)]
mod tests {
    use crate::*;
    struct Invoice;
    impl Resource for Invoice {
        type Ability = ();
        type Id = i64;
        const TABLE: &'static str = "invoices";
        const FIELDS: &'static [Field] = &[
            Field {
                name: "id",
                kind: Kind::Integer,
            },
            Field {
                name: "amount",
                kind: Kind::Integer,
            },
            Field {
                name: "status",
                kind: Kind::Text,
            },
        ];
    }
    #[test]
    fn old_new_transition_checks_the_actual_pair() {
        let amount = TypedField::<Invoice, i64>::new("amount");
        let status = TypedField::<Invoice, &'static str>::new("status");
        let rule = TransitionConstraint::new(
            status
                .before()
                .eq("draft")
                .and(status.after().eq("approved"))
                .and(amount.after().le_field(amount.before())),
        )
        .unwrap();
        let old = TransitionSnapshot::from([
            ("amount", TransitionValue::Integer(100)),
            ("status", TransitionValue::Text("draft".into())),
        ]);
        let mut new = TransitionSnapshot::from([
            ("amount", TransitionValue::Integer(90)),
            ("status", TransitionValue::Text("approved".into())),
        ]);
        assert!(rule.allows(&old, &new));
        new.insert("amount", TransitionValue::Integer(101));
        assert!(!rule.allows(&old, &new));
        new.remove("amount");
        assert!(!rule.allows(&old, &new));
    }
    #[test]
    fn missing_invalid_or_oversized_expressions_fail_closed() {
        let amount = TypedField::<Invoice, i64>::new("amount");
        let status = TypedField::<Invoice, &'static str>::new("status");
        let constraint =
            TransitionConstraint::new(status.unchanged().or(!amount.changed())).unwrap();
        let incomplete =
            TransitionSnapshot::from([("status", TransitionValue::Text("draft".into()))]);
        assert!(!constraint.allows(&incomplete, &incomplete));
        let mut wrong = incomplete.clone();
        wrong.insert("amount", TransitionValue::Text("100".into()));
        assert!(!constraint.allows(&wrong, &wrong));
        assert!(
            TransitionConstraint::new(TypedField::<Invoice, bool>::new("amount").unchanged())
                .is_err()
        );
        assert!(
            TransitionConstraint::new(TypedField::<Invoice, i64>::new("missing").changed())
                .is_err()
        );
        let mut deep = amount.changed();
        for _ in 0..34 {
            deep = !deep;
        }
        assert!(matches!(
            TransitionConstraint::new(deep),
            Err(Error::ComplexityLimit)
        ));
    }
    #[test]
    fn conditional_transitions_and_changed_fields() {
        let amount = TypedField::<Invoice, i64>::new("amount");
        let status = TypedField::<Invoice, &'static str>::new("status");
        let constraint = TransitionConstraint::new(
            status
                .before()
                .eq("draft")
                .and(status.after().eq("approved"))
                .and(amount.unchanged())
                .or(status
                    .before()
                    .eq("approved")
                    .and(status.after().eq("archived"))
                    .and(amount.unchanged())),
        )
        .unwrap();
        let row = |state: &str, amount| {
            TransitionSnapshot::from([
                ("status", TransitionValue::Text(state.into())),
                ("amount", TransitionValue::Integer(amount)),
            ])
        };
        assert!(constraint.allows(&row("draft", 100), &row("approved", 100)));
        assert!(constraint.allows(&row("approved", 100), &row("archived", 100)));
        assert!(!constraint.allows(&row("draft", 100), &row("archived", 100)));
        assert!(!constraint.allows(&row("approved", 100), &row("archived", 99)));
        assert!(!constraint.allows(&row("approved", 100), &row("approved", 100)));
    }
}
