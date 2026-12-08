//! Constraint evaluation for the verifier.
//!
//! Provides [`ConstraintFolder`], a minimal EF-only folder evaluating the AIR's
//! constraints at a single OOD extension-field point.

use core::marker::PhantomData;

use p3_field::{ExtensionField, Field};

use crate::air::AssertionSink;

/// Minimal constraint folder for verifier OOD evaluation.
///
/// Uses the extension field throughout since the verifier only evaluates at a
/// single EF point (z).
///
/// The verifier folds constraints on the fly using Horner:
///
/// acc = acc·α + Cₖ(z).
///
/// This matches the prover's random linear combination
/// `Σₖ α^{K−1−k}·Cₖ(z)`, but is cheaper for a single-point evaluation.
/// The prover computes an equivalent fold over the whole quotient domain, optimized
/// with base-field SIMD where possible.
pub(super) struct ConstraintFolder<F, EF> {
    pub alpha: EF,
    pub accumulator: EF,
    pub _phantom: PhantomData<F>,
}

impl<F: Field, EF: ExtensionField<F>> AssertionSink for ConstraintFolder<F, EF> {
    type F = F;
    type Expr = EF;
    type ExtExpr = EF;

    fn emit_base(&mut self, value: EF) {
        self.accumulator = self.accumulator * self.alpha + value;
    }

    fn emit_ext(&mut self, value: EF) {
        self.emit_base(value);
    }
}
