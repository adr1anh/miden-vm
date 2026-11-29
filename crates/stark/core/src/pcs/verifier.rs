//! PCS Verifier
//!
//! Verifies polynomial evaluation claims against commitments.
//!
//! [`verify_aligned`] authenticates independently padded matrix rows and returns
//! the openings for source columns at their logical widths.
//!
//! Callers should use
//! [`VerifierTranscript::finalize`](crate::transcript::VerifierTranscript::finalize)
//! after verification to check that the transcript is fully consumed.

use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, horizontally_truncated::HorizontallyTruncated};
use thiserror::Error;

use crate::{
    domain::LiftedDomain,
    lmcs::{Lmcs, tree_indices::TreeIndices},
    pcs::{
        DeepMaskLocation,
        deep::{
            proof::OpenedValues,
            verifier::{DeepError, DeepOracle},
        },
        fri::verifier::{FriError, FriOracle},
        params::PcsParams,
    },
    transcript::{TranscriptError, VerifierChannel},
    util::align::aligned_widths,
};

/// A committed group to open: its root, per-matrix (unpadded) widths, and tree depth.
///
/// `log_height` is `log₂` of the committed tree's leaf count. It is `≤
/// domain.log_lde_height()`: a tree committed below the query domain (e.g. a
/// setup-fixed preprocessed tree) is virtually lifted with
/// [`Lmcs::open_lifted_batch`](crate::lmcs::Lmcs::open_lifted_batch).
/// Full-height groups set it to `domain.log_lde_height()`.
#[derive(Clone, Debug)]
pub(crate) struct CommitmentGroup<C> {
    pub root: C,
    pub widths: Vec<usize>,
    pub log_height: u8,
}

/// Build the authenticated row layout from logical matrix widths. Check the mask before
/// alignment, since different logical widths can have the same padded width.
pub(super) fn aligned_commitments<C: Clone>(
    commitments: &[CommitmentGroup<C>],
    alignment: usize,
    mask: Option<DeepMaskLocation>,
    mask_width: usize,
    log_lde_height: u8,
) -> Result<Vec<CommitmentGroup<C>>, PcsError> {
    if commitments.is_empty() {
        return Err(PcsError::NoCommitments);
    }
    if let Some(location) = mask {
        let valid = commitments.get(location.group).is_some_and(|group| {
            group.log_height == log_lde_height
                && group.widths.get(location.matrix) == Some(&mask_width)
        });
        if !valid {
            return Err(PcsError::InvalidMaskLocation {
                group: location.group,
                matrix: location.matrix,
            });
        }
    }
    Ok(commitments
        .iter()
        .map(|g| CommitmentGroup {
            root: g.root.clone(),
            widths: aligned_widths(g.widths.clone(), alignment),
            log_height: g.log_height,
        })
        .collect())
}

/// Verify polynomial evaluation claims against commitments.
///
/// Commitment widths must match the committed rows (including any alignment padding
/// from `build_aligned_tree`). The PCS is alignment-agnostic; callers that use
/// aligned trees must pass aligned widths and handle truncation themselves.
/// See [`verify_aligned`] for automatic alignment handling.
///
/// Does **not** check that the channel is fully consumed after verification.
/// Callers should use
/// [`VerifierTranscript::finalize`](crate::transcript::VerifierTranscript::finalize) to
/// enforce transcript exhaustion.
///
/// # Preconditions
/// - `eval_points` must lie outside both the trace-domain subgroup `H` and the LDE evaluation coset
///   `gK`. Otherwise denominators `(zⱼ − X)` in the DEEP quotient become zero, making it undefined.
/// - Each group's `log_height` must be `≤ domain.log_lde_height()`; shorter groups are virtually
///   lifted (their query indices fold down to the committed depth).
///
/// # Returns
/// `opened[group][matrix]` as a `RowMajorMatrix<EF>` with `N` rows
/// (one per evaluation point), in source order with the mask matrix omitted.
fn verify<F, EF, L, Ch, const N: usize>(
    params: &PcsParams,
    lmcs: &L,
    commitments: Vec<CommitmentGroup<L::Commitment>>,
    domain: &LiftedDomain<F>,
    eval_points: [EF; N],
    mask: Option<DeepMaskLocation>,
    channel: &mut Ch,
) -> Result<OpenedValues<EF>, PcsError>
where
    F: TwoAdicField,
    EF: ExtensionField<F> + PartialEq + Clone,
    L: Lmcs<F = F>,
    Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
{
    const { assert!(N > 0, "at least one evaluation point required") };

    let log_lde_height = domain.log_lde_height();

    // Construct verifier's DEEP oracle (observes evals, checks PoW, samples α/β)
    let (deep_oracle, evals) =
        DeepOracle::<F, EF, L>::new(params.deep, &eval_points, commitments, domain, mask, channel)?;

    // Create FRI oracle (observes commitments + final poly, checks per-round PoW)
    let fri_oracle = FriOracle::new(&params.fri, domain, channel)?;

    // Check query PoW witness and sample query indices
    channel.grind(params.query_pow_bits())?;

    // Sample query indices (domain indices). The LMCS tree is indexed by domain order.
    let sampled_indices_iter =
        (0..params.num_queries()).map(|_| channel.sample_bits(log_lde_height as usize));
    let tree_indices = TreeIndices::new(sampled_indices_iter, log_lde_height)
        .expect("sampled indices are in range");

    // Verify DEEP openings for all sampled domain indices at once.
    let deep_evals = deep_oracle.open_batch(lmcs, &tree_indices, channel)?;

    // Test low-degree proximity for all queries at once
    fri_oracle.test_low_degree(lmcs, &params.fri, deep_evals, tree_indices, channel)?;

    Ok(evals)
}

/// Verify claims with automatic LMCS alignment. The verifier supplies each matrix's
/// logical width and, for a masked batch, the location of the full-height mask matrix.
/// Returned evaluations are truncated to the original source widths.
pub(crate) fn verify_aligned<F, EF, L, Ch, const N: usize>(
    params: &PcsParams,
    lmcs: &L,
    commitments: &[CommitmentGroup<L::Commitment>],
    domain: &LiftedDomain<F>,
    eval_points: [EF; N],
    mask: Option<DeepMaskLocation>,
    channel: &mut Ch,
) -> Result<OpenedValues<EF>, PcsError>
where
    F: TwoAdicField,
    EF: ExtensionField<F> + PartialEq + Clone,
    L: Lmcs<F = F>,
    Ch: VerifierChannel<F = F, Commitment = L::Commitment>,
{
    let aligned = aligned_commitments(
        commitments,
        lmcs.alignment(),
        mask,
        EF::DIMENSION,
        domain.log_lde_height(),
    )?;
    let evals = verify(params, lmcs, aligned, domain, eval_points, mask, channel)?;

    // Truncate each matrix back to original widths, removing alignment padding.
    let truncated = evals
        .into_iter()
        .zip(commitments)
        .enumerate()
        .map(|(group_idx, (group, g))| {
            let source_widths = g.widths.iter().enumerate().filter_map(|(matrix, &width)| {
                (mask != Some(DeepMaskLocation { group: group_idx, matrix })).then_some(width)
            });
            group
                .into_iter()
                .zip(source_widths)
                .map(|(mat, orig_w)| {
                    HorizontallyTruncated::new(mat, orig_w)
                        .expect("original width must not exceed aligned width")
                        .to_row_major_matrix()
                })
                .collect()
        })
        .collect();

    Ok(truncated)
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors that can occur during PCS verification.
#[derive(Debug, Error)]
pub enum PcsError {
    #[error("no commitments provided")]
    NoCommitments,
    #[error(
        "mask matrix {matrix} in group {group} must have extension-field width and full LDE height"
    )]
    InvalidMaskLocation { group: usize, matrix: usize },
    #[error("DEEP error: {0}")]
    DeepError(#[from] DeepError),
    #[error("FRI error: {0}")]
    FriError(#[from] FriError),
    #[error("transcript error: {0}")]
    TranscriptError(#[from] TranscriptError),
}
