//! Prepared execution for concrete constraint evaluation passes.

use p3_field::{Algebra, Field};

use super::{AirFrame, AirKernel, AssertionSink, UniformInputs};

/// One evaluation pass over an AIR with fixed public values, challenges and boundary values.
pub struct EvaluationSession<'a, F, A, B, E>
where
    F: Field,
    A: AirKernel<F>,
    B: Algebra<F>,
    E: Algebra<B>,
{
    air: &'a A,
    inputs: UniformInputs<'a, B, E>,
    data: A::Prepared<E>,
}

impl<'a, F, A, B, E> EvaluationSession<'a, F, A, B, E>
where
    F: Field,
    A: AirKernel<F>,
    B: Algebra<F>,
    E: Algebra<B>,
{
    pub fn bind(air: &'a A, inputs: UniformInputs<'a, B, E>) -> Self {
        // Statements and witness construction already establish these dimensions. Check the
        // per-AIR slices before preparation can index them, once per pass.
        let spec = air.kernel_spec();
        assert_eq!(inputs.public_values.len(), spec.num_public_values);
        assert_eq!(inputs.challenges.len(), spec.num_challenges);
        assert_eq!(inputs.exports.len(), spec.num_exports);
        Self::from_validated(air, inputs)
    }

    // Symbolic inputs are built from the same checked spec, so they already have exact lengths.
    pub(super) fn from_validated(air: &'a A, inputs: UniformInputs<'a, B, E>) -> Self {
        Self { air, inputs, data: air.prepare(inputs) }
    }

    #[inline]
    pub fn eval<S>(&self, frame: &AirFrame<'_, B, E>, sink: &mut S)
    where
        S: AssertionSink<F = F, Expr = B, ExtExpr = E>,
    {
        self.air.eval_row(frame, self.inputs, sink, &self.data);
    }
}
