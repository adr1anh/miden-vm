//! Common committed-row geometry and independent symbolic security-shape validation.
use miden_ace::EXT_DEGREE;
#[cfg(any(test, feature = "compiler"))]
use miden_core::{Felt, field::QuadFelt};
#[cfg(any(test, feature = "compiler"))]
use miden_stark::air::{
    AirKernel,
    symbolic::{SymbolicAirBuilder, SymbolicExpr, eval_air},
};
#[cfg(any(test, feature = "compiler"))]
use miden_stark::security::{AirShape, LookupShape};

#[cfg(any(test, feature = "compiler"))]
pub(crate) fn derive_air_shape<A: AirKernel<Felt, QuadFelt>>(
    airs: &[A],
    lookup: LookupShape,
    alignment: usize,
) -> AirShape {
    assert!(!airs.is_empty(), "a relation must contain at least one AIR");
    let mut constraints = 0;
    let mut degree = 0;
    let mut widths = 0;
    for air in airs {
        let spec = air.spec();
        spec.validate().expect("valid source AIR");
        let mut builder = SymbolicAirBuilder::<Felt>::new(spec.layout());
        eval_air(air, &mut builder);
        let base = builder.base_constraints();
        let ext = builder.extension_constraints();
        constraints += base.len() + ext.len();
        degree = base
            .iter()
            .map(SymbolicExpr::degree_multiple)
            .chain(ext.iter().map(SymbolicExpr::degree_multiple))
            .fold(degree, usize::max);
        widths += spec.preprocessed_width().next_multiple_of(alignment)
            + spec.main_width.next_multiple_of(alignment)
            + (EXT_DEGREE * spec.aux_width).next_multiple_of(alignment);
    }
    let chunks = degree.saturating_sub(1).max(1).next_power_of_two();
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
