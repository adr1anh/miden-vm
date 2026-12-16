//! Common committed-row geometry and independent symbolic security-shape validation.
use miden_ace::EXT_DEGREE;
#[cfg(any(test, feature = "compiler"))]
use miden_core::Felt;
#[cfg(any(test, feature = "compiler"))]
use miden_stark::air::{Air, capture_air};
#[cfg(any(test, feature = "compiler"))]
use miden_stark::security::{AirShape, LookupShape};

#[cfg(any(test, feature = "compiler"))]
pub(crate) fn derive_air_shape<A: Air<Felt>>(
    airs: &[A],
    lookup: LookupShape,
    alignment: usize,
) -> AirShape {
    assert!(!airs.is_empty(), "a relation must contain at least one AIR");
    let mut chunks = 0;
    let mut constraints = 0;
    let mut degree = 0;
    let mut widths = 0;
    for air in airs {
        let (descriptor, _) =
            capture_air::<Felt, Felt>(air).expect("valid source AIR").into_parts();
        let spec = descriptor.spec();
        chunks = chunks.max(
            descriptor
                .analysis()
                .raw_degrees()
                .quotient_chunks()
                .expect("the AIR must have a representable quotient capacity"),
        );
        constraints += descriptor.analysis().counts().total();
        degree = degree.max(descriptor.analysis().raw_degrees().max());
        widths += spec.preprocessed_width().next_multiple_of(alignment)
            + spec.main_width.next_multiple_of(alignment)
            + (EXT_DEGREE * spec.aux_width).next_multiple_of(alignment);
    }
    AirShape {
        num_composed_constraints: (constraints + airs.len() - 1) as u32,
        max_constraint_degree: degree as u32,
        num_quotient_chunks: chunks as u32,
        max_combo: 2,
        num_deep_terms: Some(
            (widths + (EXT_DEGREE * chunks).next_multiple_of(alignment)) as u32 + NUM_OOD_POINTS,
        ),
        lookup: Some(lookup),
    }
}

/// Number of out-of-domain points opened per committed column.
///
/// The AIRs use `local` and `next` rotations only.
pub const NUM_OOD_POINTS: u32 = 2;

/// Number of DEEP terms for raw committed widths emitted by the relation compiler.
/// Widths are base-field coordinates; each matrix is padded independently.
pub fn num_deep_terms_for_widths(
    raw_widths: &[(usize, usize, usize)],
    chunks: usize,
    alignment: usize,
) -> u32 {
    let columns: usize = raw_widths
        .iter()
        .map(|&(preprocessed, main, aux)| {
            preprocessed.next_multiple_of(alignment)
                + main.next_multiple_of(alignment)
                + aux.next_multiple_of(alignment)
        })
        .sum();
    (columns + (chunks * EXT_DEGREE).next_multiple_of(alignment)) as u32 + NUM_OOD_POINTS
}
