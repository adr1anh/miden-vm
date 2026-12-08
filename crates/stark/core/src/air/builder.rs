//! The `LiftedAirBuilder` super-trait for constraint evaluation builders.

use alloc::vec::Vec;

use p3_field::Field;

use crate::air::{
    AirBuilder, AirFrame, AssertionSink, ExtensionBuilder, PermutationAirBuilder, Rows,
    Selectors, UniformInputs, WindowAccess,
};

/// Super-trait bundling all builder capabilities needed by the lifted STARK system.
///
/// Every type that already satisfies the three upstream builder traits automatically
/// implements this trait via the blanket impl below. No additional methods or
/// associated types are required .
pub trait LiftedAirBuilder: AirBuilder + ExtensionBuilder + PermutationAirBuilder {}

impl<T> LiftedAirBuilder for T where T: AirBuilder + ExtensionBuilder + PermutationAirBuilder {}

/// Forward assertions from an expression frame to the original recording builder.
pub struct BuilderSink<'a, B>(&'a mut B);

impl<B: LiftedAirBuilder<F: Field>> AssertionSink for BuilderSink<'_, B> {
    type F = B::F;
    type Expr = B::Expr;
    type ExtExpr = B::ExprEF;

    fn emit_base(&mut self, value: B::Expr) {
        self.0.assert_zero(value);
    }

    fn emit_ext(&mut self, value: B::ExprEF) {
        self.0.assert_zero_ext(value);
    }
}

/// Materialize a builder's variables as expressions for authored or generated symbolic evaluation.
///
/// Pass the declared preprocessed width. A zero-width symbolic matrix has no addressable
/// rows. Concrete evaluation sessions already have expression frames and bypass this conversion.
pub fn with_builder_frame<B: LiftedAirBuilder<F: Field>>(
    preprocessed_width: usize,
    builder: &mut B,
    evaluate: impl FnOnce(
        &AirFrame<'_, B::Expr, B::ExprEF>,
        UniformInputs<'_, B::Expr, B::ExprEF>,
        &mut BuilderSink<'_, B>,
    ),
) {
    fn expressions<E>(vars: &[impl Clone + Into<E>]) -> Vec<E> {
        vars.iter().cloned().map(Into::into).collect()
    }

    let main = builder.main();
    let aux = builder.permutation();
    let (fixed_current, fixed_next) = if preprocessed_width == 0 {
        (Vec::new(), Vec::new())
    } else {
        let fixed = builder.preprocessed();
        (expressions(fixed.current_slice()), expressions(fixed.next_slice()))
    };
    let frame = AirFrame {
        main: Rows {
            current: &expressions(main.current_slice()),
            next: &expressions(main.next_slice()),
        },
        preprocessed: Rows {
            current: &fixed_current,
            next: &fixed_next,
        },
        aux: Rows {
            current: &expressions(aux.current_slice()),
            next: &expressions(aux.next_slice()),
        },
        periodic: &expressions(builder.periodic_values()),
        selectors: Selectors {
            first: builder.is_first_row(),
            last: builder.is_last_row(),
            transition: builder.is_transition(),
        },
    };
    let inputs = UniformInputs {
        public_values: &expressions(builder.public_values()),
        challenges: &expressions(builder.permutation_randomness()),
        exports: &expressions(builder.permutation_values()),
    };
    evaluate(&frame, inputs, &mut BuilderSink(builder));
}
