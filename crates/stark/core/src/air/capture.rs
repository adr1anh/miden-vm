//! Source-only symbolic observation. No witness or fixed-matrix factory is invoked.

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field};

use super::{
    AirFrame, AirSpec, AssertionSink, Rows, Selectors, SpecError, UniformInputs,
    native::{AuxInput, BaseInput, BaseLeaf, RowOffset, SymbolicExpression, SymbolicExpressionExt},
};

/// One assertion in global emission order, including repeated and zero-gated assertions.
#[derive(Clone, Debug)]
pub enum Assertion<F: Field, EF: ExtensionField<F> = F> {
    Base(SymbolicExpression<F>),
    Extension(SymbolicExpressionExt<F, EF>),
}

/// Ordered observation with a validated spec, before degree and input-address analysis.
/// The only production constructor checks the spec before allocating symbolic rows.
pub(super) struct RawCapture<F: Field, EF: ExtensionField<F> = F> {
    pub spec: AirSpec<'static, F>,
    pub assertions: Vec<Assertion<F, EF>>,
}

/// Ordered symbolic emission for a checked source-input frame.
///
/// Constructed by capture entrypoints; callbacks receive inputs separately and return a validated
/// capture rather than mutable access to the sink's assertion storage.
pub struct SymbolicSink<F: Field, EF: ExtensionField<F> = F> {
    assertions: Vec<Assertion<F, EF>>,
}

impl<F: Field, EF: ExtensionField<F>> AssertionSink for SymbolicSink<F, EF> {
    type F = F;
    type Expr = SymbolicExpression<F>;
    type ExtExpr = SymbolicExpressionExt<F, EF>;

    fn emit_base(&mut self, value: Self::Expr) {
        self.assertions.push(Assertion::Base(value));
    }

    fn emit_ext(&mut self, value: Self::ExtExpr) {
        self.assertions.push(Assertion::Extension(value));
    }
}

pub(super) fn capture_kernel<F: Field, EF: ExtensionField<F>>(
    air: &impl super::AirKernel<F>,
) -> Result<RawCapture<F, EF>, SpecError> {
    capture_raw_from_spec(air.kernel_spec(), |frame, inputs, sink| {
        super::EvaluationSession::from_validated(air, inputs).eval(frame, sink);
    })
}

/// Evaluate a declaration over symbolic inputs in a single pass.
pub(super) fn capture_raw_from_spec<F, EF>(
    spec: AirSpec<'_, F>,
    eval: impl FnOnce(
        &super::Frame<'_, SymbolicSink<F, EF>>,
        super::Inputs<'_, SymbolicSink<F, EF>>,
        &mut SymbolicSink<F, EF>,
    ),
) -> Result<RawCapture<F, EF>, SpecError>
where
    F: Field,
    EF: ExtensionField<F>,
{
    // One coherent configuration snapshot, checked before symbolic allocation.
    spec.validate()?;
    let spec = spec.into_owned();
    let row_offsets = [RowOffset::Current, RowOffset::Next];
    let main: [Vec<_>; 2] = row_offsets.map(|offset| {
        (0..spec.main_width)
            .map(|index| SymbolicExpression::input(BaseInput::Main { offset, index }))
            .collect()
    });
    let preprocessed: [Vec<_>; 2] = row_offsets.map(|offset| {
        (0..spec.preprocessed_width())
            .map(|index| SymbolicExpression::input(BaseInput::Preprocessed { offset, index }))
            .collect()
    });
    let aux: [Vec<_>; 2] = row_offsets.map(|offset| {
        (0..spec.aux_width)
            .map(|index| SymbolicExpressionExt::input(AuxInput::Trace { offset, index }))
            .collect()
    });
    let periodic: Vec<_> = (0..spec.periodic_columns.len())
        .map(|index| SymbolicExpression::input(BaseInput::Periodic(index)))
        .collect();
    let public: Vec<_> = (0..spec.num_public_values)
        .map(|index| SymbolicExpression::input(BaseInput::Public(index)))
        .collect();
    let challenges: Vec<_> = (0..spec.num_challenges)
        .map(|index| SymbolicExpressionExt::input(AuxInput::Challenge(index)))
        .collect();
    let exports: Vec<_> = (0..spec.num_exports)
        .map(|index| SymbolicExpressionExt::input(AuxInput::Export(index)))
        .collect();
    let frame = AirFrame {
        main: Rows { current: &main[0], next: &main[1] },
        preprocessed: Rows {
            current: &preprocessed[0],
            next: &preprocessed[1],
        },
        aux: Rows { current: &aux[0], next: &aux[1] },
        periodic: &periodic,
        selectors: Selectors {
            first: SymbolicExpression::Leaf(BaseLeaf::IsFirstRow),
            last: SymbolicExpression::Leaf(BaseLeaf::IsLastRow),
            transition: SymbolicExpression::Leaf(BaseLeaf::IsTransition),
        },
    };
    let inputs = UniformInputs {
        public_values: &public,
        challenges: &challenges,
        exports: &exports,
    };
    let mut sink = SymbolicSink { assertions: Vec::new() };
    eval(&frame, inputs, &mut sink);
    Ok(RawCapture { spec, assertions: sink.assertions })
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, vec};

    use p3_field::{Dup, PrimeCharacteristicRing};
    use p3_goldilocks::Goldilocks as F;

    use super::*;
    use crate::air::PreprocessedSpec;

    #[test]
    fn records_both_assertion_classes_and_zero_gates() {
        let spec = AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 1,
            num_challenges: 1,
            num_exports: 1,
            preprocessed: Some(PreprocessedSpec { width: 1, log_height: 2 }),
            periodic_columns: Cow::Owned(vec![vec![F::ONE; 4]]),
        };
        let capture = capture_raw_from_spec::<F, F>(spec, |frame, inputs, sink| {
            sink.assert_zero(frame.main.current[0].dup());
            sink.assert_zero_ext(frame.aux.next[0].dup() + inputs.challenge(0) + inputs.export(0));
            sink.when(SymbolicExpression::<F>::ZERO).assert_zero(
                frame.preprocessed.next[0].dup() + inputs.public(0) + frame.periodic[0].dup(),
            );
        })
        .unwrap();
        assert_eq!(capture.assertions.len(), 3);
        assert!(matches!(capture.assertions[0], Assertion::Base(_)));
        assert!(matches!(capture.assertions[1], Assertion::Extension(_)));
        assert!(matches!(&capture.assertions[2],
            Assertion::Base(SymbolicExpression::Leaf(BaseLeaf::Constant(value))) if *value == F::ZERO));
    }
}
