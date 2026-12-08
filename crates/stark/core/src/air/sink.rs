//! Ordered assertion emission, independent of input access.

use p3_field::{Algebra, Dup, Field, PrimeCharacteristicRing};

/// A sink for base- and extension-class assertions in global emission order.
///
/// The sink has no trace windows or concrete extension field. Expressions may be non-`Copy`.
/// Every emission is significant, including duplicates and assertions gated by zero; consumers
/// must preserve its class and global position.
pub trait AssertionSink: Sized {
    type F: Field;
    type Expr: Algebra<Self::F>;
    type ExtExpr: Algebra<Self::Expr>;

    fn emit_base(&mut self, value: Self::Expr);
    fn emit_ext(&mut self, value: Self::ExtExpr);

    fn assert_zero<I: Into<Self::Expr>>(&mut self, value: I) {
        self.emit_base(value.into());
    }

    fn assert_one<I: Into<Self::Expr>>(&mut self, value: I) {
        self.assert_zero(value.into() - Self::Expr::ONE);
    }

    fn assert_eq<I: Into<Self::Expr>, J: Into<Self::Expr>>(&mut self, left: I, right: J) {
        self.assert_zero(left.into() - right.into());
    }

    fn assert_bool<I: Into<Self::Expr>>(&mut self, value: I) {
        let value = value.into();
        self.assert_zero(value.dup() * (value - Self::Expr::ONE));
    }

    fn assert_zeros<const N: usize, I: Into<Self::Expr>>(&mut self, values: [I; N]) {
        for value in values {
            self.assert_zero(value);
        }
    }

    fn assert_zero_ext<I: Into<Self::ExtExpr>>(&mut self, value: I) {
        self.emit_ext(value.into());
    }

    fn assert_eq_ext<I: Into<Self::ExtExpr>, J: Into<Self::ExtExpr>>(&mut self, left: I, right: J) {
        self.assert_zero_ext(left.into() - right.into());
    }

    fn when<I: Into<Self::Expr>>(&mut self, condition: I) -> Filtered<'_, Self> {
        Filtered { inner: self, condition: condition.into() }
    }

    fn when_ne<I: Into<Self::Expr>, J: Into<Self::Expr>>(
        &mut self,
        left: I,
        right: J,
    ) -> Filtered<'_, Self> {
        self.when(left.into() - right.into())
    }
}

/// Multiplies each assertion by a base expression without suppressing any emission.
pub struct Filtered<'a, B: AssertionSink> {
    inner: &'a mut B,
    condition: B::Expr,
}

impl<B: AssertionSink> AssertionSink for Filtered<'_, B> {
    type F = B::F;
    type Expr = B::Expr;
    type ExtExpr = B::ExtExpr;

    fn emit_base(&mut self, value: Self::Expr) {
        self.inner.emit_base(self.condition.dup() * value);
    }

    fn emit_ext(&mut self, value: Self::ExtExpr) {
        self.inner.emit_ext(value * self.condition.dup());
    }
}
