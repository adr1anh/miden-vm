//! Prepared execution for concrete and symbolic constraint evaluation passes.

use p3_field::{Algebra, Field};

use super::{AirKernel, LiftedAirBuilder, UniformInputs};

/// One evaluation pass over an AIR with fixed public values, challenges and boundary values.
///
/// The row builder receives the same input slices as preparation. Neither a separately prepared
/// value nor a second AIR is supplied when evaluating a row. Only the row and its assertion
/// storage vary across the pass.
pub struct EvaluationSession<'a, F, EF, A, B, E>
where
    F: Field,
    A: AirKernel<F, EF>,
    B: Algebra<F>,
    E: Algebra<B>,
{
    air: &'a A,
    inputs: UniformInputs<'a, B, E>,
    data: A::Prepared<E>,
}

impl<'a, F, EF, A, B, E> EvaluationSession<'a, F, EF, A, B, E>
where
    F: Field,
    A: AirKernel<F, EF>,
    B: Algebra<F>,
    E: Algebra<B>,
{
    /// Prepare this kernel for the supplied public values, challenges and exports.
    /// The session borrows all three slices for its entire lifetime.
    pub fn bind(air: &'a A, inputs: UniformInputs<'a, B, E>) -> Self {
        // Statements and witness construction already establish these dimensions. Check the
        // per-AIR slices before preparation can index them, once per pass.
        assert_eq!(inputs.public_values.len(), air.num_public_values());
        assert_eq!(inputs.challenges.len(), air.num_randomness());
        assert_eq!(inputs.exports.len(), air.num_aux_values());
        Self { air, inputs, data: air.prepare(inputs) }
    }

    /// Evaluate a row with the inputs bound to this pass.
    #[inline]
    pub fn eval<AB>(&self, row: impl FnOnce(UniformInputs<'a, B, E>) -> AB) -> AB
    where
        AB: LiftedAirBuilder<
                F = F,
                Expr = B,
                ExprEF = E,
                PublicVar = B,
                RandomVar = E,
                PermutationVar = E,
            >,
    {
        let mut builder = row(self.inputs);
        #[cfg(debug_assertions)]
        super::debug::check_builder_shape(self.air, &builder);
        self.evaluate_builder(&mut builder);
        builder
    }

    pub(super) fn evaluate_builder<AB: LiftedAirBuilder<F = F, Expr = B, ExprEF = E>>(
        &self,
        builder: &mut AB,
    ) {
        self.air.eval(builder, &self.data);
    }
}
