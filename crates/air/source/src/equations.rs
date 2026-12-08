//! Ordinary AIR equations consume immutable inputs and emit assertions in declaration order.

use miden_core::Felt;
use miden_stark::air::{AssertionSink, Frame, Inputs};

/// Ordinary constraints for an authored AIR, excluding the LogUp argument.
pub(crate) trait Equations {
    fn eval_constraints<B: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, B>,
        inputs: Inputs<'_, B>,
        sink: &mut B,
    );
}
