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
/// `log_height` is `log₂` of the logical evaluation height. It is `≤
/// domain.log_lde_height()`: a tree committed below the query domain (e.g. a
/// setup-fixed preprocessed tree) is virtually lifted with
/// [`Lmcs::open_lifted_batch`](crate::lmcs::Lmcs::open_lifted_batch).
/// Full-height groups set it to `domain.log_lde_height()`.
#[derive(Clone, Debug)]
pub(crate) struct CommitmentGroup<C> {
    pub root: C,
    pub widths: Vec<usize>,
    pub log_height: u8,
    /// Public setup leaf spacing on the physical tree. Private groups use their full grid.
    pub public_stride: Option<u8>,
}

/// Complete authenticated widths and the logical widths of the matrices with OOD claims.
pub(super) struct AlignedCommitment<'a, C> {
    pub(super) root: &'a C,
    pub(super) widths: Vec<usize>,
    pub(super) source_widths: &'a [usize],
    pub(super) log_height: u8,
    pub(super) public_stride: Option<u8>,
}

impl<C> AlignedCommitment<'_, C> {
    pub(super) fn aligned_source_widths(&self) -> &[usize] {
        &self.widths[..self.source_widths.len()]
    }

    pub(super) fn has_deep_mask(&self) -> bool {
        self.source_widths.len() < self.widths.len()
    }
}

/// Split off the trailing mask before alignment, since different logical widths can
/// have the same padded width. Query openings authenticate every aligned matrix.
pub(super) fn aligned_commitments<C>(
    commitments: &[CommitmentGroup<C>],
    alignment: usize,
    has_deep_mask: bool,
    mask_width: usize,
    log_lde_height: u8,
) -> Result<Vec<AlignedCommitment<'_, C>>, PcsError> {
    let last = commitments.len().checked_sub(1).ok_or(PcsError::NoCommitments)?;
    commitments
        .iter()
        .enumerate()
        .map(|(i, group)| {
            let source_widths = if has_deep_mask && i == last {
                match group.widths.as_slice() {
                    [chunks, mask] if *mask == mask_width && group.log_height == log_lde_height => {
                        core::slice::from_ref(chunks)
                    },
                    _ => return Err(PcsError::InvalidMaskLocation { group: i, matrix: 1 }),
                }
            } else {
                &group.widths
            };
            Ok(AlignedCommitment {
                root: &group.root,
                widths: aligned_widths(group.widths.clone(), alignment),
                source_widths,
                log_height: group.log_height,
                public_stride: group.public_stride,
            })
        })
        .collect()
}

/// Verify claims and truncate OOD evaluations to the source matrices' logical widths.
///
/// The LMCS authenticates complete padded rows at each query. In a blinded batch the trailing
/// mask in the final commitment is opened only at query points.
///
/// Opening points must lie outside the trace subgroup and the LDE coset. A shorter commitment
/// (e.g. a public setup tree) is virtually lifted to the query domain.
/// The caller must finalize the channel to check that verification consumed the proof.
pub(crate) fn verify_aligned<F, EF, L, Ch, const N: usize>(
    params: &PcsParams,
    lmcs: &L,
    commitments: &[CommitmentGroup<L::Commitment>],
    domain: &LiftedDomain<F>,
    eval_points: [EF; N],
    has_deep_mask: bool,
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
    let commitments = aligned_commitments(
        commitments,
        lmcs.alignment(),
        has_deep_mask,
        EF::DIMENSION,
        log_lde_height,
    )?;
    let (deep_oracle, evals) =
        DeepOracle::<F, EF, L>::new(params.deep, &eval_points, &commitments, domain, channel)?;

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

    let truncated = evals
        .into_iter()
        .zip(&commitments)
        .map(|(group, commitment)| {
            group
                .into_iter()
                .zip(commitment.source_widths.iter().copied())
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
        "expected quotient chunks and an extension-field mask at matrix {matrix} in full-height group {group}"
    )]
    InvalidMaskLocation { group: usize, matrix: usize },
    #[error("DEEP error: {0}")]
    DeepError(#[from] DeepError),
    #[error("FRI error: {0}")]
    FriError(#[from] FriError),
    #[error("transcript error: {0}")]
    TranscriptError(#[from] TranscriptError),
}
