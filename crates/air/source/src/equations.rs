//! Ordinary AIR equations consume immutable inputs and emit assertions in declaration order.

use miden_core::Felt;
use miden_stark::air::{
    AirFrame, AssertionSink, BuilderSink, Frame, Inputs, LiftedAirBuilder, UniformInputs,
};

/// Ordinary constraints for an authored AIR, excluding the LogUp argument.
pub(crate) trait Equations {
    fn eval_constraints<B: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, B>,
        inputs: Inputs<'_, B>,
        sink: &mut B,
    );

    /// Emit ordinary constraints followed by lookup constraints in one stream.
    fn eval_relation<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
    ) where
        for<'r, 's> Self:
            miden_stark::lookup::LookupAir<miden_stark::lookup::ConstraintLookupBuilder<'r, 's, S>>,
        Self: Sized,
    {
        self.eval_constraints(frame, inputs, sink);
        miden_stark::lookup::eval_lookup(self, frame, inputs, sink);
    }
}

/// Convert the recording builder's variables once before borrowing its assertion sink.
/// Generated production evaluators read their inputs directly.
pub(crate) fn evaluate<B: LiftedAirBuilder<F = Felt>>(air: &impl Equations, builder: &mut B) {
    with_frame(builder, |frame, inputs, sink| air.eval_constraints(frame, inputs, sink));
}

pub(crate) fn with_frame<B: LiftedAirBuilder<F = Felt>>(
    builder: &mut B,
    evaluate: impl FnOnce(
        &AirFrame<'_, B::Expr, B::ExprEF>,
        UniformInputs<'_, B::Expr, B::ExprEF>,
        &mut BuilderSink<'_, B>,
    ),
) {
    // Only the separate lookup declarations read fixed tables in the VM and PVM.
    miden_stark::air::with_builder_frame(0, builder, evaluate);
}
