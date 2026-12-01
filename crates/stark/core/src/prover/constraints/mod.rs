//! Constraint evaluation for the prover.
//!
//! - `evaluate_constraints_into`: SIMD-parallel constraint evaluation on the quotient domain
//! - `folder`: SIMD-optimized constraint folder and finalization
//! - `layout`: Constraint layout discovery (base vs extension) and alpha decomposition

mod folder;
pub(crate) mod layout;
mod packed_row_bitrev;

use alloc::vec::Vec;
use core::marker::PhantomData;

use folder::ProverConstraintFolder;
use p3_field::{
    Algebra, BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue,
    TwoAdicField,
};
use p3_matrix::{Matrix, bitrev::BitReversedMatrixView, dense::RowMajorMatrixView};
#[cfg(feature = "concurrent")]
use p3_maybe_rayon::prelude::*;
use packed_row_bitrev::{MAX_PACKING_WIDTH, collect_vertically_packed_row_pair_bitrev_into};

use crate::{
    air::{LiftedAir, RowWindow, symbolic::ConstraintLayout},
    domain::EvaluationDomain,
    prover::periodic::PeriodicLde,
    selectors::Selectors,
};

/// Row-blocks (`i_start = r * packing_width`) processed per rayon task.
const ROW_BLOCKS_PER_PARALLEL_TASK: usize = 32;

/// Type alias for packed base field from F.
type PackedVal<F> = <F as Field>::Packing;

/// Type alias for packed extension field from EF.
type PackedExt<F, EF> = <EF as ExtensionField<F>>::ExtensionPacking;

/// Evaluate an AIR's constraints on its native quotient coset and write the
/// per-AIR quotient evaluations (constraint numerator divided by `Z_{H_j}`)
/// into `output`.
///
/// `eval_domain` contains `n_j * s` points, where `n_j` is the native row count and
/// `s` is the sampling factor (`D_j` for ordinary quotients, `2 D_j` for blinded ones).
/// For each point on the coset `gJ_j` we evaluate every
/// constraint, fold with powers of `alpha`, multiply by the precomputed `1 / Z_H`
/// value, and write the result:
///
/// `output[i] = folded_constraints(x_i) / Z_{H_j}(x_i)`.
///
/// Advancing `s` samples multiplies the point by a generator of `H_j`, leaving
/// `Z_{H_j}(x) = x^n_j − 1` unchanged. [`crate::domain::EvaluationDomain::inv_vanishing_evals`]
/// batch-inverts the `s` distinct values to produce `inv_z_h`. Multiplying by these
/// inverses as we write the output saves a second pass over the buffer.
///
/// `grid_index` maps each output slot to its point on the full native grid. Each
/// requested point is written once. Upsampling to the batch-wide target and beta-accumulation
/// into the shared quotient accumulator happen in the caller.
///
/// Trace views must be [`BitReversedMatrixView`] over dense row-major storage (as
/// returned by [`crate::prover::commit::Committed::evals_on_quotient_domain`]), in
/// natural order on `gJ_j`. Under physical repetition the preprocessed view and
/// `selectors` cover the original, shorter grid. They cycle at their own heights.
///
/// Uses SIMD-packed parallel iteration via rayon for optimal performance:
/// - Processes `WIDTH` points simultaneously using packed field types
/// - Main trace stays in base field, only aux trace uses extension field
/// - Constraints are collected then finalized in batches via decomposed alpha powers
///
/// Why we fold with `alpha`: the prover does not want to carry K separate constraint
/// polynomials through the rest of the protocol. A random linear combination
///
/// `C_fold(x) = Σₖ α^{K−1−k}·Cₖ(x)`
///
/// collapses them into one numerator polynomial while preserving soundness (a non-zero
/// constraint survives with high probability).
///
/// The native quotient has degree `< n_j * s` and is determined by its samples on
/// `gJ_j`. This coset shares the committed LDE's shift and its size divides the LDE
/// size, so its rows form a prefix in bit-reversed storage that callers can borrow.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_constraints_into<F, EF, A>(
    output: &mut [EF],
    grid_index: impl Fn(usize) -> usize + Sync,
    air: &A,
    main_on_gj: &BitReversedMatrixView<RowMajorMatrixView<'_, F>>,
    preprocessed_on_gj: Option<&BitReversedMatrixView<RowMajorMatrixView<'_, F>>>,
    aux_on_gj: &BitReversedMatrixView<RowMajorMatrixView<'_, F>>,
    eval_domain: &EvaluationDomain<F>,
    selectors: &Selectors<Vec<F>>,
    alpha: EF,
    randomness: &[EF],
    public_values: &[F],
    periodic_lde: &PeriodicLde<F>,
    layout: &ConstraintLayout,
    permutation_values: &[EF],
    inv_z_h: &[F],
) where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    PackedExt<F, EF>: Algebra<EF> + Algebra<PackedVal<F>> + BasedVectorSpace<PackedVal<F>>,
    A: LiftedAir<F, EF>,
    A::EvalData<PackedVal<F>, PackedExt<F, EF>>: Sync,
{
    type P<F> = PackedVal<F>;
    type PE<F, EF> = PackedExt<F, EF>;

    let row_stride = eval_domain.sampling_factor();
    let width = P::<F>::WIDTH;
    assert_eq!(inv_z_h.len(), row_stride, "inv_z_h length must equal the sampling factor");
    // The inverse table has power-of-two length s, so i & (s - 1) selects i mod s.
    let inv_z_h_mask: usize = inv_z_h.len() - 1;

    // ─── Decompose alpha powers by constraint layout ───
    let aux_ef_width = air.aux_width();
    let constraint_count = layout.total_constraints();
    let base_count = layout.base_indices.len();
    let ext_count = layout.ext_indices.len();
    let (base_alpha_powers, ext_alpha_powers) = layout.decompose_alpha(alpha);

    // Main trace width
    let main_width = main_on_gj.width();
    // Preprocessed trace view, constructed only when the AIR declares one.
    let preproc_trace_view = preprocessed_on_gj.map(|m| {
        let w = m.width();
        RowMajorMatrixView::new(m.inner.values, w)
    });
    let preprocessed_width = preproc_trace_view.as_ref().map_or(0, Matrix::width);

    // Pack randomness for aux trace
    let packed_randomness: Vec<PE<F, EF>> = randomness.iter().copied().map(Into::into).collect();

    // Pack permutation values
    let packed_perm_values: Vec<PE<F, EF>> =
        permutation_values.iter().copied().map(Into::into).collect();

    let packed_public_values: Vec<P<F>> = public_values.iter().copied().map(Into::into).collect();
    let data = air.prepare(crate::air::EvalInputs {
        public_values: &packed_public_values,
        challenges: &packed_randomness,
        aux_values: &packed_perm_values,
    });

    let main_vals = main_on_gj.inner.values;
    let aux_vals = aux_on_gj.inner.values;
    let aux_scalar_width = aux_on_gj.width();
    let main_trace_view = RowMajorMatrixView::new(main_vals, main_width);
    let aux_trace_view = RowMajorMatrixView::new(aux_vals, aux_scalar_width);

    let points_per_task = width * ROW_BLOCKS_PER_PARALLEL_TASK;

    let eval_big_slice = |main_buf: &mut Vec<P<F>>,
                          preproc_buf: &mut Vec<P<F>>,
                          aux_base_buf: &mut Vec<P<F>>,
                          aux_pe_buf: &mut Vec<PE<F, EF>>,
                          g: usize,
                          big_slice: &mut [EF]| {
        for (sub_r, chunk) in big_slice.chunks_mut(width).enumerate() {
            let r = g * ROW_BLOCKS_PER_PARALLEL_TASK + sub_r;
            let i_start = r * width;

            // The final partial pack may repeat a lane. Only actual samples are written.
            // Build the lane mapping once for all witness columns, selectors and periodic values.
            let mut rows = [0usize; MAX_PACKING_WIDTH];
            let rows = &mut rows[..width];
            for (lane, row) in rows.iter_mut().enumerate() {
                *row = grid_index(i_start + lane.min(chunk.len() - 1));
            }
            let selectors = selectors.packed_at::<P<F>>(rows);

            // Get main trace as packed row pair (stays in base field)
            collect_vertically_packed_row_pair_bitrev_into::<F, P<F>>(
                &main_trace_view,
                rows,
                row_stride,
                main_buf,
            );
            let main_mat = RowMajorMatrixView::new(main_buf.as_slice(), main_width);

            // Get preprocessed trace as packed row pair (when present). For AIRs
            // without preprocessed columns, the window is empty and the AIR must
            // not call `builder.preprocessed()`.
            let preprocessed = if let Some(view) = preproc_trace_view.as_ref() {
                collect_vertically_packed_row_pair_bitrev_into::<F, P<F>>(
                    view,
                    rows,
                    row_stride,
                    preproc_buf,
                );
                let m = RowMajorMatrixView::new(preproc_buf.as_slice(), preprocessed_width);
                RowWindow::from_view(&m)
            } else {
                let empty: &[P<F>] = &[];
                RowWindow::from_two_rows(empty, empty)
            };

            // Get aux trace as packed row pair and convert to packed extension field
            collect_vertically_packed_row_pair_bitrev_into::<F, P<F>>(
                &aux_trace_view,
                rows,
                row_stride,
                aux_base_buf,
            );

            // Convert from packed base field to packed extension field
            // Each EF element is formed from DIMENSION consecutive base field elements
            aux_pe_buf.clear();
            aux_pe_buf.reserve(aux_ef_width * 2);
            for i in 0..aux_ef_width * 2 {
                aux_pe_buf.push(PE::<F, EF>::from_basis_coefficients_fn(|j| {
                    aux_base_buf[i * EF::DIMENSION + j]
                }));
            }
            let aux_mat = RowMajorMatrixView::new(aux_pe_buf.as_slice(), aux_ef_width);

            // Get packed periodic values
            let periodic_values: Vec<P<F>> = periodic_lde.packed_values_at(rows).collect();

            // Build packed folder and evaluate constraints
            let mut folder: ProverConstraintFolder<'_, F, EF, P<F>, PE<F, EF>> =
                ProverConstraintFolder {
                    main: RowWindow::from_view(&main_mat),
                    preprocessed,
                    aux: RowWindow::from_view(&aux_mat),
                    packed_randomness: &packed_randomness,
                    public_values,
                    periodic_values: &periodic_values,
                    permutation_values: &packed_perm_values,
                    selectors,
                    base_alpha_powers: &base_alpha_powers,
                    ext_alpha_powers: &ext_alpha_powers,
                    constraint_index: 0,
                    constraint_count,
                    base_constraints: Vec::with_capacity(base_count),
                    ext_constraints: Vec::with_capacity(ext_count),
                    _phantom: PhantomData,
                };

            #[cfg(debug_assertions)]
            crate::air::debug::check_builder_shape(air, &folder);
            air.eval(&mut folder, &data);
            let folded = folder.finalize_constraints();

            for (k, (slot, val)) in
                chunk.iter_mut().zip(PE::<F, EF>::to_ext_iter([folded])).enumerate()
            {
                *slot = val * inv_z_h[rows[k] & inv_z_h_mask];
            }
        }
    };

    #[cfg(feature = "concurrent")]
    output.par_chunks_mut(points_per_task).enumerate().for_each_init(
        || {
            (
                Vec::<P<F>>::new(),
                Vec::<P<F>>::new(),
                Vec::<P<F>>::new(),
                Vec::<PE<F, EF>>::new(),
            )
        },
        |(main_buf, preproc_buf, aux_base_buf, aux_pe_buf), (g, big_slice)| {
            eval_big_slice(main_buf, preproc_buf, aux_base_buf, aux_pe_buf, g, big_slice);
        },
    );

    #[cfg(not(feature = "concurrent"))]
    {
        let mut main_buf = Vec::<P<F>>::new();
        let mut preproc_buf = Vec::<P<F>>::new();
        let mut aux_base_buf = Vec::<P<F>>::new();
        let mut aux_pe_buf = Vec::<PE<F, EF>>::new();
        output.chunks_mut(points_per_task).enumerate().for_each(|(g, big_slice)| {
            eval_big_slice(
                &mut main_buf,
                &mut preproc_buf,
                &mut aux_base_buf,
                &mut aux_pe_buf,
                g,
                big_slice,
            );
        });
    }
}
