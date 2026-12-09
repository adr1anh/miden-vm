//! Checked relation metadata and versioned structural identity.

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field, TwoAdicField};
use thiserror::Error;

use super::{
    AirKernel, AirSpec, ConstraintLayout, SpecError,
    analysis::{AirAnalysis, AnalysisError, analyze_with_identity},
    capture::{Assertion, RawCapture, SymbolicSink, capture_kernel, capture_raw_from_spec},
};

/// Validated shape, ordered analysis and structural identity for one immutable configuration.
///
/// The fingerprint identifies authored expression structure; it does not authenticate arbitrary
/// evaluator code or fixed-matrix contents. Setup separately commits the actual matrices.
/// The descriptor fingerprint is excluded from the protocol transcript.
#[derive(Clone, Debug)]
pub struct AirDescriptor<F: Field> {
    spec: AirSpec<'static, F>,
    analysis: AirAnalysis,
    fingerprint: [u8; 32],
}

/// Embedded compiler output, checked before it becomes a descriptor.
///
/// The compiler is trusted to pair the evaluator with the bounds and fingerprint of the same
/// captured relation. Construction checks the declared shape.
pub struct DescriptorParts<F: Field> {
    pub spec: AirSpec<'static, F>,
    pub analysis: AirAnalysis,
    pub fingerprint: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DescriptorError {
    #[error(transparent)]
    Spec(#[from] SpecError),
    #[error(transparent)]
    Analysis(#[from] AnalysisError),
}

impl<F: Field> AirDescriptor<F> {
    pub fn from_trusted_parts(parts: DescriptorParts<F>) -> Result<Self, DescriptorError> {
        parts.spec.validate()?;
        Ok(Self {
            spec: parts.spec,
            analysis: parts.analysis,
            fingerprint: parts.fingerprint,
        })
    }

    pub fn spec(&self) -> &AirSpec<'static, F> {
        &self.spec
    }

    pub fn analysis(&self) -> &AirAnalysis {
        &self.analysis
    }

    pub(crate) fn into_layout(self) -> ConstraintLayout {
        self.analysis.into_layout()
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
}

/// A checked descriptor paired with the ordered assertions it was derived from.
pub struct Capture<F: Field, EF: ExtensionField<F> = F> {
    descriptor: AirDescriptor<F>,
    assertions: Vec<Assertion<F, EF>>,
}

impl<F: Field, EF: ExtensionField<F>> Capture<F, EF> {
    pub fn descriptor(&self) -> &AirDescriptor<F> {
        &self.descriptor
    }

    pub fn assertions(&self) -> &[Assertion<F, EF>] {
        &self.assertions
    }

    /// Consume the capture when lowering its assertions into a compiler graph.
    pub fn into_parts(self) -> (AirDescriptor<F>, Vec<Assertion<F, EF>>) {
        (self.descriptor, self.assertions)
    }
}

/// Record the authored equations using exactly one snapshot of the declared inputs.
pub fn capture_air<F: TwoAdicField, EF: ExtensionField<F>>(
    air: &impl super::Air<F>,
) -> Result<Capture<F, EF>, DescriptorError> {
    capture_from_spec(air.spec(), |frame, inputs, sink| air.eval(frame, inputs, sink))
}

/// Prepare and evaluate the kernel once over symbolic inputs, then check the emitted assertions.
///
/// This always records [`AirKernel::eval_row`], even if the kernel supplies a precomputed
/// [`AirKernel::descriptor`]. See [`capture_from_spec`] for the field encoding contract.
pub fn record_kernel<F: TwoAdicField, EF: ExtensionField<F>>(
    air: &impl AirKernel<F>,
) -> Result<Capture<F, EF>, DescriptorError> {
    finish_capture(capture_kernel(air)?)
}

/// Capture a source without invoking its witness algorithm or fixed-matrix factory.
///
/// # Field encoding contract
///
/// The internal `miden-native-air-structure-v1` identity frames field order and byte width, then
/// uses `Field::into_bytes` for constants and periodic data. A custom field implementation must
/// supply an injective, canonical, deterministic, target-stable encoding of exactly `NUM_BYTES`
/// bytes, including an agreed basis for nonprime fields. `RawDataSerializable` alone does not
/// prove these properties. Both supported production Felt and retained Goldilocks implementations
/// encode eight canonical little-endian bytes. Field implementations and evaluator code are
/// trusted. Capture uses the base field’s two-adicity to enumerate the supported trace heights.
pub fn capture_from_spec<F, EF>(
    spec: AirSpec<'_, F>,
    eval: impl FnOnce(
        &super::Frame<'_, SymbolicSink<F, EF>>,
        super::Inputs<'_, SymbolicSink<F, EF>>,
        &mut SymbolicSink<F, EF>,
    ),
) -> Result<Capture<F, EF>, DescriptorError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
{
    finish_capture(capture_raw_from_spec(spec, eval)?)
}

fn finish_capture<F: TwoAdicField, EF: ExtensionField<F>>(
    raw: RawCapture<F, EF>,
) -> Result<Capture<F, EF>, DescriptorError> {
    let (analysis, fingerprint) = analyze_with_identity(&raw)?;

    // Capture already checked this exact spec before constructing the symbolic frame.
    let descriptor = AirDescriptor { spec: raw.spec, analysis, fingerprint };
    Ok(Capture { descriptor, assertions: raw.assertions })
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, sync::Arc, vec};

    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::{
        air::native::{
            BaseInput, BaseLeaf, RowOffset, SymbolicExpr, SymbolicExpression, SymbolicExpressionExt,
        },
        testing::configs::Felt,
    };

    fn raw(expression: SymbolicExpression<Felt>) -> RawCapture<Felt> {
        RawCapture {
            spec: AirSpec {
                main_width: 1,
                aux_width: 1,
                num_public_values: 1,
                num_challenges: 1,
                num_exports: 1,
                preprocessed: None,
                periodic_columns: Cow::Owned(vec![vec![Felt::ZERO, Felt::ONE]]),
            },
            assertions: vec![Assertion::Base(expression)],
        }
    }

    fn input(offset: RowOffset) -> SymbolicExpression<Felt> {
        SymbolicExpression::input(BaseInput::Main { offset, index: 0 })
    }

    fn square(cache: usize, shared: bool) -> SymbolicExpression<Felt> {
        let x = Arc::new(input(RowOffset::Current));
        let y = if shared {
            Arc::clone(&x)
        } else {
            Arc::new(input(RowOffset::Current))
        };
        SymbolicExpr::Mul { x, y, degree_multiple: cache }
    }

    #[test]
    fn identity_and_safe_degree_ignore_sharing_and_cached_degrees() {
        let first = finish_capture(raw(square(2, true))).unwrap().descriptor;
        let second = finish_capture(raw(square(usize::MAX, false))).unwrap().descriptor;
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(
            first.analysis.quotient_degree_bounds(),
            second.analysis.quotient_degree_bounds()
        );
        assert_ne!(first.analysis.raw_degrees(), second.analysis.raw_degrees());
        // For x² the bound after division is 2(n - 1) - n = n - 2.
        assert_eq!(first.analysis.quotient_degree_bound(3), Some(6));
    }

    #[test]
    fn identity_binds_schema_periodic_values_addresses_classes_and_global_order() {
        let reference = finish_capture(raw(input(RowOffset::Current))).unwrap().descriptor;
        let mut cases = vec![];
        let mut changed = raw(input(RowOffset::Current));
        changed.spec.num_public_values += 1;
        cases.push(changed);
        let mut changed = raw(input(RowOffset::Current));
        changed.spec.periodic_columns.to_mut()[0].swap(0, 1);
        cases.push(changed);
        cases.push(raw(input(RowOffset::Next)));
        cases.push(raw(SymbolicExpression::input(BaseInput::Public(0))));
        let mut changed = raw(input(RowOffset::Current));
        changed.assertions[0] =
            Assertion::Extension(SymbolicExpressionExt::from(input(RowOffset::Current)));
        cases.push(changed);
        for changed in cases {
            assert_ne!(
                reference.fingerprint(),
                finish_capture(changed).unwrap().descriptor.fingerprint()
            );
        }

        let mut first = raw(input(RowOffset::Current));
        first.assertions.push(Assertion::Base(SymbolicExpression::ZERO));
        let mut second = raw(SymbolicExpression::ZERO);
        second.assertions.push(Assertion::Base(input(RowOffset::Current)));
        assert_ne!(
            finish_capture(first).unwrap().descriptor.fingerprint(),
            finish_capture(second).unwrap().descriptor.fingerprint()
        );
    }

    #[test]
    fn capture_and_embedded_descriptor_reject_invalid_shape() {
        let descriptor = finish_capture(raw(input(RowOffset::Current))).unwrap().descriptor;
        let parts = DescriptorParts {
            spec: AirSpec { main_width: 0, ..descriptor.spec },
            analysis: descriptor.analysis,
            fingerprint: descriptor.fingerprint,
        };
        assert!(matches!(
            capture_from_spec::<Felt, Felt>(parts.spec.as_borrowed(), |_, _, _| {
                panic!("invalid dimensions reached symbolic evaluation")
            }),
            Err(DescriptorError::Spec(SpecError::EmptyMain))
        ));
        assert!(matches!(
            AirDescriptor::from_trusted_parts(parts),
            Err(DescriptorError::Spec(SpecError::EmptyMain))
        ));
    }

    #[test]
    fn repeated_zero_emissions_are_still_part_of_the_relation_identity() {
        let one =
            finish_capture(raw(SymbolicExpression::Leaf(BaseLeaf::Constant(Felt::ZERO)))).unwrap();
        let mut repeated = raw(SymbolicExpression::ZERO);
        repeated.assertions.push(Assertion::Base(SymbolicExpression::ZERO));
        let repeated = finish_capture(repeated).unwrap();
        assert_ne!(one.descriptor.fingerprint(), repeated.descriptor.fingerprint());
        assert_eq!(repeated.descriptor.analysis.counts().base, 2);
    }
}
