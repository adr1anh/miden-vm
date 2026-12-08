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
