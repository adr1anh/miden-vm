//! DEEP structured proof types — parsed view of the DEEP sub-transcript.

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;

use crate::{
    pcs::{
        DeepMaskLocation,
        deep::{DeepParams, read_eval_matrices},
        verifier::CommitmentGroup,
    },
    transcript::{TranscriptError, VerifierChannel},
};

/// Opened evaluations grouped by commitment group and matrix.
///
/// `opened[g][m]` is a `RowMajorMatrix<EF>` with one row per evaluation point,
/// where `g` is the commitment group index and `m` is the index among source matrices in
/// that group. The optional DEEP mask has no OOD claims.
pub type OpenedValues<EF> = Vec<Vec<RowMajorMatrix<EF>>>;

/// Structured view of the DEEP sub-proof.
///
/// This records the prover's PoW witness and the two challenges sampled
/// from the Fiat-Shamir transcript after observing evaluations.
///
/// `evals[g][m]` is a `RowMajorMatrix<EF>` with `num_eval_points` rows for
/// commitment group `g`, matrix `m`. Widths include alignment padding (matching
/// the committed rows).
pub struct DeepProof<F: Field, EF: ExtensionField<F>> {
    /// `evals[g][m]` is a `RowMajorMatrix` with `num_eval_points` rows.
    pub evals: OpenedValues<EF>,
    /// Proof-of-work witness sampled before DEEP challenges.
    pub(crate) pow_witness: F,
    /// Challenge `α` for batching columns into `f_reduced`.
    pub challenge_columns: EF,
    /// Challenge `β` for batching opening points.
    pub challenge_points: EF,
}

impl<F, EF> DeepProof<F, EF>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
{
    /// Parse a [`DeepProof`] from a verifier channel.
    ///
    /// Reads OOD evaluations, verifies the PoW witness, and samples batching
    /// challenges. Does not verify the DEEP quotient itself; that validation
    /// happens in the DEEP verifier. Commitment widths must match the
    /// committed rows (including any alignment padding). The caller has validated the mask
    /// location against the logical commitment layout.
    pub(in crate::pcs) fn read_from_channel<Ch>(
        params: DeepParams,
        commitments: &[CommitmentGroup<Ch::Commitment>],
        num_eval_points: usize,
        mask: Option<DeepMaskLocation>,
        channel: &mut Ch,
    ) -> Result<Self, TranscriptError>
    where
        Ch: VerifierChannel<F = F>,
    {
        let mut group_widths: Vec<&[usize]> =
            commitments.iter().map(|g| g.widths.as_slice()).collect();
        let mut source_widths;
        if let Some(location) = mask {
            source_widths = commitments[location.group].widths.clone();
            source_widths.remove(location.matrix);
            group_widths[location.group] = &source_widths;
        }
        let evals = read_eval_matrices::<F, EF, Ch>(&group_widths, num_eval_points, channel)?;

        let pow_witness = channel.grind(params.deep_pow_bits)?;
        let challenge_columns: EF = channel.sample_algebra_element();
        let challenge_points: EF = channel.sample_algebra_element();

        Ok(Self {
            evals,
            pow_witness,
            challenge_columns,
            challenge_points,
        })
    }
}
