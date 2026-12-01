//! Trace commitment (LDE + LMCS).
//!
//! This module provides types and functions for committing traces with lifting support:
//!
//! - [`commit_traces`]: Commit traces with lifting support (LDE → LMCS)
//! - [`Committed`]: Wrapper around LMCS tree with domain metadata

use alloc::{sync::Arc, vec::Vec};

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{
    Dimensions, Matrix,
    bitrev::{BitReversedMatrixView, BitReversibleMatrix},
    dense::{RowMajorMatrix, RowMajorMatrixView},
};
use p3_maybe_rayon::prelude::*;
use p3_util::reverse_bits_len;
use tracing::trace_span;

use super::{Encode, ProverError, TraceCommitment, quotient::commit_quotient};
use crate::{
    StarkConfig,
    domain::{Coset, EvaluationDomain, LiftedDomain},
    lmcs::{BlockConsumerFactory, Lmcs, LmcsTree},
    protocol::{AirGeometry, ProtocolGeometry},
};

// ============================================================================
// Committed
// ============================================================================

/// Committed polynomial evaluations.
///
/// Thin wrapper around an LMCS tree. Per-matrix sizing for quotient evaluation
/// flows through the [`EvaluationDomain`] passed to
/// [`evals_on_quotient_domain`](Self::evals_on_quotient_domain) — the wrapper
/// itself doesn't carry domain metadata, so accessing matrix `m`'s evaluation
/// view doesn't trigger a per-call sub-domain construction (which would compute
/// a multiplicative inverse).
///
/// # Type Parameters
///
/// - `F`: Scalar field element type
/// - `M`: Matrix type (e.g., `RowMajorMatrix<F>`)
/// - `L`: LMCS configuration type
pub struct Committed<F, M, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
    M: Matrix<F>,
{
    /// The underlying LMCS tree.
    tree: Arc<L::Tree<M>>,
}

impl<F, M, L> Committed<F, M, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
    M: Matrix<F>,
{
    /// Create a new `Committed` wrapper around an LMCS tree.
    #[inline]
    pub fn new(tree: L::Tree<M>) -> Self {
        Self { tree: Arc::new(tree) }
    }

    pub(crate) fn rebind<K>(&self) -> Committed<F, M, K>
    where
        K: Lmcs<F = F, Tree<M> = L::Tree<M>>,
    {
        Committed { tree: self.tree.clone() }
    }

    /// Get the commitment root.
    #[inline]
    pub fn root(&self) -> L::Commitment {
        self.tree.root()
    }

    /// Get a reference to the underlying tree.
    #[inline]
    pub fn tree(&self) -> &L::Tree<M> {
        &self.tree
    }
}

impl<F, L> Committed<F, RowMajorMatrix<F>, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Return a zero-copy view of matrix `m` on the quotient evaluation domain.
    ///
    /// The quotient coset is contained in the matrix's committed LDE coset. In bit-reversed
    /// storage it occupies the first `eval_domain.size()` rows. The view exposes natural order.
    ///
    /// # Panics
    ///
    /// Panics if `m >= num_matrices()`.
    pub fn evals_on_quotient_domain(
        &self,
        m: usize,
        eval_domain: &EvaluationDomain<F>,
    ) -> BitReversedMatrixView<RowMajorMatrixView<'_, F>> {
        debug_assert!(eval_domain.size() <= self.tree.leaves()[m].height());
        self.tree.leaves()[m].split_rows(eval_domain.size()).0.bit_reverse_rows()
    }
}

// ============================================================================
// commit_traces
// ============================================================================

pub(super) struct OrdinaryEncoder;

impl<F, EF, SC> Encode<F, EF, SC> for OrdinaryEncoder
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    type Error = ProverError;

    /// Evaluate each trace on its nested coset in ascending height order. The virtual lift
    /// `f(X^r)` uses the native shift `g^r` because `(g·ω)^r = g^r·ω^r`.
    fn commit_traces(
        &mut self,
        config: &SC,
        geometry: &ProtocolGeometry<F>,
        mut traces: impl DoubleEndedIterator<Item = RowMajorMatrix<F>> + ExactSizeIterator,
    ) -> Result<TraceCommitment<F, SC::Lmcs>, Self::Error> {
        let order = geometry.commitment_order();
        assert_eq!(order.len(), traces.len(), "domains and traces must have matching lengths");
        let domain_for = |slot: usize| geometry.airs[usize::from(order[slot])].pcs_domain();

        let log_blowup = config.pcs().log_blowup();

        let last = config
            .hash_lde_blocks()
            .then(|| traces.next_back().expect("at least one trace required"));
        let evaluate = |idx: usize,
                        trace: RowMajorMatrix<F>,
                        make_consumer: Option<BlockConsumerFactory<'_, F>>| {
            let domain = domain_for(idx);
            let width = trace.width();
            assert_eq!(
                trace.height(),
                domain.base_height(),
                "trace {idx} height does not match its domain"
            );
            let log_trace_height = domain.log_base_height();
            let coset_shift = domain.lde_shift();
            // This span includes synchronous leaf hashing when block hashing is enabled.
            trace_span!(target: "miden::vm::prove", "LDE", trace = idx, log_height = log_trace_height, width).in_scope(|| {
                if let Some(make_consumer) = make_consumer {
                    config
                        .dft()
                        .coset_lde_batch_with_blocks(
                            trace,
                            log_blowup.into(),
                            coset_shift,
                            |_, _| {},
                            make_consumer,
                        )
                        .bit_reverse_rows()
                } else {
                    config
                        .dft()
                        .coset_lde_batch(trace, log_blowup.into(), coset_shift)
                        .bit_reverse_rows()
                }
            })
        };
        let ldes: Vec<_> =
            traces.enumerate().map(|(idx, trace)| evaluate(idx, trace, None)).collect();
        let tree = if let Some(trace) = last {
            let idx = ldes.len();
            let dimensions = Dimensions {
                height: domain_for(idx).lde_height(),
                width: trace.width(),
            };
            config.lmcs().build_aligned_tree_with_blocks(ldes, dimensions, |make_consumer| {
                evaluate(idx, trace, make_consumer)
            })
        } else {
            config.lmcs().build_aligned_tree(
                ldes.into_iter().map(BitReversibleMatrix::bit_reverse_rows).collect(),
            )
        };
        Ok(Committed::new(tree))
    }

    fn commit_quotient(
        &mut self,
        config: &SC,
        geometry: &ProtocolGeometry<F>,
        evals: Vec<EF>,
    ) -> Result<TraceCommitment<F, SC::Lmcs>, Self::Error> {
        Ok(commit_quotient(config, evals, &geometry.reconstruction))
    }
}

/// Cap concurrent size-K scratch matrices, including on machines with large Rayon pools.
pub(crate) const MAX_COSET_SCRATCHES: usize = 4;

/// Evaluate coefficient columns of height `K` on the `B·K` points of the PCS coset.
///
/// For a generator ω of order `B·K`, the points with natural indices `j + B·r`
/// form the size-`K` coset starting at `g·ω^j`. Its rows are contiguous in the
/// LMCS's bit-reversed backing matrix: their indices are `rev(j)·K + rev(r)`.
/// Each forward transform therefore works on just the populated coefficient rows.
/// The returned matrix view exposes natural evaluation order.
pub fn coefficient_lde<F, D>(
    dft: &D,
    coefficients: RowMajorMatrix<F>,
    domain: &LiftedDomain<F>,
) -> BitReversedMatrixView<RowMajorMatrix<F>>
where
    F: TwoAdicField,
    D: TwoAdicSubgroupDft<F, Evaluations: BitReversibleMatrix<F, BitRev = RowMajorMatrix<F>>>
        + Sync,
{
    assert_eq!(coefficients.height(), domain.base_height());
    if domain.log_blowup() == 0 {
        return dft
            .coset_dft_batch(coefficients, domain.lde_shift())
            .bit_reverse_rows()
            .bit_reverse_rows();
    }
    let log_b = usize::from(domain.log_blowup());
    let per_worker = (1usize << log_b).div_ceil(current_num_threads().min(MAX_COSET_SCRATCHES));
    let block_size = coefficients.values.len();
    let mut evaluations = F::zero_vec(domain.lde_height() * coefficients.width);
    evaluations
        .par_chunks_mut(per_worker * block_size)
        .enumerate()
        .for_each(|(worker, output)| {
            let mut scratch =
                RowMajorMatrix::new(Vec::with_capacity(block_size), coefficients.width);
            for (i, dest) in output.chunks_mut(block_size).enumerate() {
                let coset = reverse_bits_len(worker * per_worker + i, log_b);
                let shift = domain.lde_coset().point_at(coset as u64);
                scratch.values.clear();
                scratch.values.extend_from_slice(&coefficients.values);
                scratch = dft.coset_dft_batch(scratch, shift).bit_reverse_rows();
                dest.copy_from_slice(&scratch.values);
            }
        });
    RowMajorMatrix::new(evaluations, coefficients.width).bit_reverse_rows()
}

/// Evaluate each witness column as `w(Y^m) + (Y^M - 1) r(Y)` on its native PCS coset.
///
/// The input rows interpolate `w` on the original subgroup of size `N`. Spacing its
/// coefficients by the physical lift `m = M/N` repeats the original rows on the subgroup
/// of size `M`, where the mask vanishes. Each column's mask polynomial `r` has
/// `h = hiding_coefficients` independent base-field coefficients, with `1 ≤ h ≤ M` by
/// construction. Row `k` of the filler's buffer holds the coefficient of `Y^k` for each column.
/// Flattened extension-field columns use the same encoding for each basis coordinate.
///
/// Returns an error if the trace shape disagrees with the plan or the output matrix size
/// exceeds the host allocation limit.
pub(crate) fn blinded_trace_lde<F, D>(
    dft: &D,
    trace: RowMajorMatrix<F>,
    plan: &AirGeometry<F>,
    hiding_coefficients: usize,
    fill_random: &mut dyn FnMut(&mut [F]),
) -> Result<BitReversedMatrixView<RowMajorMatrix<F>>, BlindedTraceError>
where
    F: TwoAdicField,
    D: TwoAdicSubgroupDft<F, Evaluations: BitReversibleMatrix<F, BitRev = RowMajorMatrix<F>>>
        + Sync,
{
    let width = trace.width();
    let original_height = plan.original_height();
    if width == 0 || original_height.checked_mul(width) != Some(trace.values.len()) {
        return Err(BlindedTraceError::InvalidShape {
            original_height,
            width,
            elements: trace.values.len(),
        });
    }
    let domain = plan.pcs_domain();
    let height = domain.lde_height();
    height
        .checked_mul(width)
        .filter(|&len| core::alloc::Layout::array::<F>(len).is_ok())
        .ok_or(BlindedTraceError::LdeTooLarge { height, width })?;

    let original = dft.idft_batch(trace);
    let mut coefficients = RowMajorMatrix::new(F::zero_vec(domain.base_height() * width), width);
    for (k, row) in original.row_slices().enumerate() {
        coefficients.row_mut(k * plan.physical_lift()).copy_from_slice(row);
    }
    drop(original);

    // The upper rows store Y^M r(Y). Subtract the same r(Y) from the low coefficients.
    let (low, high) = coefficients.values.split_at_mut(plan.repeated_height() * width);
    debug_assert!((1..=plan.repeated_height()).contains(&hiding_coefficients));
    let mask = &mut high[..hiding_coefficients * width];
    fill_random(mask);
    for (coefficient, &random) in low.iter_mut().zip(mask.iter()) {
        *coefficient -= random;
    }
    Ok(coefficient_lde(dft, coefficients, domain))
}

/// A witness column cannot be encoded on its planned domain.
#[derive(Debug, thiserror::Error)]
pub enum BlindedTraceError {
    #[error(
        "expected {original_height} rows of nonzero width, got {elements} elements at width {width}"
    )]
    InvalidShape {
        original_height: usize,
        width: usize,
        elements: usize,
    },
    #[error(
        "blinded witness LDE of height {height} and width {width} exceeds the allocation limit"
    )]
    LdeTooLarge { height: usize, width: usize },
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;

    use p3_dft::{NaiveDft, Radix2DitParallel};
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::testing::{
        canonical_domain,
        configs::goldilocks_poseidon2::{Felt, QuadFelt},
    };

    #[test]
    fn coefficient_lde_matches_padded_extension_field_dft_in_commitment_order() {
        let dft = Radix2DitParallel::default();
        let width = 3;
        let coefficients: Vec<_> = (0..8 * width)
            .map(|i| QuadFelt::new([Felt::from_usize(i + 1), Felt::from_usize(3 * i + 2)]))
            .collect();
        for log_blowup in [0, 1, 3] {
            let domain = canonical_domain::<Felt>(3, log_blowup);
            let compact =
                RowMajorMatrix::new(coefficients.clone(), width).flatten_to_base::<Felt>();
            let actual = coefficient_lde(&dft, compact, &domain).bit_reverse_rows();

            let mut padded = coefficients.clone();
            padded.resize(domain.lde_height() * width, QuadFelt::ZERO);
            let expected = NaiveDft
                .coset_dft_algebra_batch(RowMajorMatrix::new(padded, width), domain.lde_shift())
                .flatten_to_base::<Felt>();
            for (i, row) in expected.row_slices().enumerate() {
                let physical = reverse_bits_len(i, usize::from(domain.log_lde_height()));
                assert_eq!(
                    &*actual.row_slice(physical).unwrap(),
                    row,
                    "log B={log_blowup}, row={i}"
                );
            }
        }
    }

    #[test]
    fn split_rows_truncates_correctly() {
        // Create a 16x4 matrix (LDE height = 16, width = 4)
        let data: Vec<Felt> = (0u64..64).map(Felt::from_u64).collect();
        let matrix = RowMajorMatrix::new(data, 4);

        // Truncate to 8 rows via split_rows
        let truncated = matrix.split_rows(8).0;
        assert_eq!(truncated.height(), 8);
        assert_eq!(truncated.width(), 4);

        // Verify first row is unchanged
        let row: Vec<Felt> = truncated.row(0).unwrap().into_iter().collect();
        assert_eq!(
            row,
            vec![Felt::from_u64(0), Felt::from_u64(1), Felt::from_u64(2), Felt::from_u64(3)]
        );
    }

    #[test]
    fn bit_reverse_rows_gives_natural_order() {
        // Create an 8x2 matrix with values that let us verify bit-reversal
        // Row i (bit-reversed) contains [2*i, 2*i+1]
        let data: Vec<Felt> = (0u64..16).map(Felt::from_u64).collect();
        let matrix = RowMajorMatrix::new(data, 2);

        let natural = matrix.as_view().bit_reverse_rows();
        assert_eq!(natural.height(), 8);
        assert_eq!(natural.width(), 2);

        // General verification: natural row i should have values from bit-reversed row bitrev(i)
        for i in 0..8 {
            let br_i = reverse_bits_len(i, 3);
            let natural_row: Vec<Felt> = natural.row(i).unwrap().into_iter().collect();
            let expected: Vec<Felt> =
                vec![Felt::from_u64((br_i * 2) as u64), Felt::from_u64((br_i * 2 + 1) as u64)];
            assert_eq!(natural_row, expected, "mismatch at natural row {i}");
        }
    }

    #[test]
    fn truncate_then_bit_reverse() {
        // Create a 16x2 matrix
        let data: Vec<Felt> = (0u64..32).map(Felt::from_u64).collect();
        let matrix = RowMajorMatrix::new(data, 2);

        // Truncate to 8 rows and convert to natural order
        let truncated_natural = matrix.split_rows(8).0.bit_reverse_rows();
        assert_eq!(truncated_natural.height(), 8);
        assert_eq!(truncated_natural.width(), 2);

        for i in 0..8 {
            assert_eq!(
                truncated_natural.row(i).unwrap().into_iter().count(),
                2,
                "row {i} should have 2 elements"
            );
        }
    }
}
