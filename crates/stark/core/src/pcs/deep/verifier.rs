use alloc::{collections::BTreeMap, vec::Vec};
use core::{iter::zip, marker::PhantomData};

use p3_field::{ExtensionField, HornerIter, TwoAdicField};
use p3_matrix::Matrix;
use thiserror::Error;

use crate::{
    domain::{Coset, LiftedDomain},
    lmcs::{Lmcs, LmcsError, tree_indices::TreeIndices},
    pcs::{
        deep::{
            DeepParams,
            proof::{DeepProof, OpenedValues},
        },
        verifier::AlignedCommitment,
    },
    transcript::{TranscriptError, VerifierChannel},
};

/// Verifier's view of the DEEP quotient as a point-query oracle.
///
/// The prover claims OOD evaluations for source columns at a small set of points
/// `zⱼ`. The verifier uses a random `α` to reduce those columns into a single
/// polynomial `f_red`, and a random `β` to combine multiple opening points into one
/// DEEP quotient polynomial:
///
/// ```text
/// Q(X) = Σⱼ βʲ · (f_red(zⱼ) − f_red(X)) / (zⱼ − X)
/// ```
///
/// This oracle stores the commitments and the reduced OOD claims `(zⱼ, f_red(zⱼ))`.
/// At query time it:
/// - verifies Merkle openings for all committed matrices at the query index,
/// - reduces the opened row to `f_red(X)` using Horner with the same `α`,
/// - reconstructs `Q(X)` for FRI, or `R(X) + β Q(X)` if the batch has a committed mask.
///
/// Full-height groups live on the max domain. Shorter groups are interpreted by
/// folding query indices to their committed depth.
pub(in crate::pcs) struct DeepOracle<'a, F: TwoAdicField, EF: ExtensionField<F>, L: Lmcs<F = F>> {
    /// Committed groups (root + widths + tree depth), one per tree.
    ///
    /// The full widths authenticate aligned rows. A group's `log_height` may be below the
    /// query depth — a virtually-lifted, setup-fixed preprocessed tree.
    commitments: &'a [AlignedCommitment<'a, L::Commitment>],

    /// Max LDE coset; query indices are sampled at `domain.log_lde_height()` and
    /// folded down to each group's committed depth when shorter.
    domain: LiftedDomain<F>,

    /// Reduced openings: pairs of `(zⱼ, f_reduced(zⱼ))` from the prover's claims.
    reduced_openings: Vec<(EF, EF)>,

    /// Challenge `α` for batching columns into `f_reduced`.
    challenge_columns: EF,
    /// Challenge `β` for batching opening points.
    challenge_points: EF,

    _marker: PhantomData<F>,
}

impl<'a, F: TwoAdicField, EF: ExtensionField<F>, L: Lmcs<F = F>> DeepOracle<'a, F, EF, L> {
    /// Construct by reading evaluations, checking PoW, and sampling challenges.
    ///
    /// Commitment widths must match the committed rows (including any alignment padding).
    /// Each group's `log_height` must be `≤ domain.log_lde_height()`; shorter groups
    /// are virtually lifted at query time.
    ///
    /// Preconditions: `eval_points` must be distinct and lie outside the trace subgroup `H`
    /// and LDE evaluation coset `gK`. The outer protocol is expected to enforce this.
    ///
    /// Returns the oracle and per-source evaluations: `evals[g][m]` is a
    /// `RowMajorMatrix<EF>` with one row per evaluation point. The caller validates
    /// the mask's logical width and tree depth before aligning commitment widths.
    pub fn new<Ch>(
        params: DeepParams,
        eval_points: &[EF],
        commitments: &'a [AlignedCommitment<'a, L::Commitment>],
        domain: &LiftedDomain<F>,
        channel: &mut Ch,
    ) -> Result<(Self, OpenedValues<EF>), DeepError>
    where
        Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
    {
        let DeepProof {
            evals,
            challenge_columns,
            challenge_points,
            ..
        } = DeepProof::read_from_channel(params, commitments, eval_points.len(), channel)?;

        // Horner reduction: fold across all evals for each evaluation point
        let reduced_openings: Vec<(EF, EF)> = eval_points
            .iter()
            .enumerate()
            .map(|(p, &point)| {
                let val = evals.iter().flat_map(|g| g.iter()).fold(EF::ZERO, |acc, mat| {
                    // mat has num_eval_points rows (one per z), p < num_eval_points.
                    let row = mat.row_slice(p).expect("eval point index in range");
                    row.iter().copied().rev().horner_acc(acc, challenge_columns)
                });
                (point, val)
            })
            .collect();

        let oracle = Self {
            commitments,
            domain: *domain,
            reduced_openings,
            challenge_columns,
            challenge_points,
            _marker: PhantomData,
        };

        Ok((oracle, evals))
    }

    /// Open the oracle at given tree indices by reading proofs from a verifier channel.
    ///
    /// `tree_indices` are domain indices (sorted, deduplicated).
    /// Returns a map from domain index to DEEP evaluation at that point.
    ///
    /// The reduction to `f_red` must match the prover's exactly.
    ///
    /// In particular, the prover streams columns in a fixed commitment-group order
    /// (e.g. main, aux, quotient). The verifier must iterate groups in the same order so
    /// that `horner_acc` assigns the same `α` powers to the same columns; otherwise the
    /// reconstructed `Q(X)` will not match the FRI-committed codeword.
    pub fn open_batch<Ch>(
        &self,
        lmcs: &L,
        tree_indices: &TreeIndices,
        channel: &mut Ch,
    ) -> Result<BTreeMap<usize, EF>, DeepError>
    where
        Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
    {
        let mut reduced_rows: BTreeMap<usize, (EF, Option<EF>)> =
            tree_indices.iter().map(|&idx| (idx, (EF::ZERO, None))).collect();

        for (group_idx, group) in self.commitments.iter().enumerate() {
            // `open_lifted_batch` returns rows keyed by the original query indices, even when
            // this group is committed at a shorter depth, so the reduction is uniform.
            let opened_rows = if let Some(stride) = group.public_stride {
                tree_indices.embedded(group.log_height, stride).and_then(|indices| {
                    let rows =
                        lmcs.public().open_batch(group.root, &group.widths, &indices, channel)?;
                    // Convert physical setup leaf keys back to positions on its logical grid.
                    let logical =
                        rows.into_iter().map(|(index, row)| (index >> stride, row)).collect();
                    tree_indices.expand_leaf_values(group.log_height, &logical)
                })
            } else {
                lmcs.open_lifted_batch(
                    group.root,
                    &group.widths,
                    tree_indices,
                    group.log_height,
                    channel,
                )
            }
            .map_err(|source| DeepError::LmcsError { source, tree: group_idx })?;

            // Reduce opened rows via Horner: f_reduced(X) = Σᵢ αᵂ⁻¹⁻ⁱ · fᵢ(X).
            //
            // `horner_acc` continues the running accumulation across commitment groups:
            // group 0's columns get the highest powers, group 1's continue from where
            // group 0 left off. The coefficient ordering must match the prover's exactly;
            // otherwise the reconstructed DEEP quotient diverges from the FRI-committed
            // codeword, causing verification failure.
            for (tree_idx, (acc, mask_value)) in reduced_rows.iter_mut() {
                let rows_for_query = opened_rows
                    .get(tree_idx)
                    .ok_or(DeepError::InvalidOpening { tree: group_idx, tree_index: *tree_idx })?;
                let mut rows = rows_for_query.iter_rows();
                if group.has_deep_mask() {
                    // LMCS authenticated the whole mask row, including padding.
                    let row = rows.next_back().expect("validated trailing mask row");
                    *mask_value = Some(EF::from_basis_coefficients_fn(|i| row[i]));
                }
                for row in rows {
                    *acc = row.iter().copied().rev().horner_acc(*acc, self.challenge_columns);
                }
            }
        }

        // Reconstruct Q(x) at each queried domain point x from the opened row data.
        // If the prover's OOD claims were correct, these values lie on the
        // low-degree polynomial committed via FRI.
        let evals: BTreeMap<usize, EF> = reduced_rows
            .into_iter()
            .map(|(tree_idx, (reduced_row, mask_value))| {
                // Recover domain point X = g·ω^{tree_idx} (tree index = domain index)
                let row_point = self.domain.lde_coset().point_at(tree_idx as u64);

                // DEEP quotient: Q(X) = Σⱼ βʲ · (f_reduced(zⱼ) - f_reduced(X)) / (zⱼ - X)
                // Precondition: eval points lie outside the LDE domain.
                let mut deep_eval = EF::ZERO;
                for ((point, reduced_eval), coeff_point) in
                    zip(&self.reduced_openings, self.challenge_points.powers())
                {
                    let denom_inv = (*point - row_point)
                        .try_inverse()
                        .ok_or(DeepError::EvalPointOnDomain { tree_index: tree_idx })?;
                    deep_eval += coeff_point * (*reduced_eval - reduced_row) * denom_inv;
                }
                if let Some(mask_value) = mask_value {
                    deep_eval = mask_value + self.challenge_points * deep_eval;
                }
                Ok((tree_idx, deep_eval))
            })
            .collect::<Result<_, DeepError>>()?;

        Ok(evals)
    }
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors that can occur during DEEP oracle construction or verification.
#[derive(Debug, Error)]
pub enum DeepError {
    #[error("LMCS verification failed for commitment group {tree}: {source}")]
    LmcsError { source: LmcsError, tree: usize },
    #[error("invalid opening for tree index {tree_index} in commitment group {tree}")]
    InvalidOpening { tree: usize, tree_index: usize },
    #[error("evaluation point coincides with domain point at tree index {tree_index}")]
    EvalPointOnDomain { tree_index: usize },
    #[error("transcript error: {0}")]
    TranscriptError(#[from] TranscriptError),
}
