//! STARK proof types and structured transcript.
//!
//! This module defines the proof artifact types shared by prover and verifier:
//! - [`StarkProofData`]: raw transcript data (field elements and commitments)
//! - [`StarkDigest`]: binding digest committing to the entire interaction
//! - [`StarkOutput`]: combined prover output (proof + digest)
//! - [`StarkProof`]: structured parse-only view of the full protocol interaction
//!
//! [`StarkProof`] has a [`from_data`](StarkProof::from_data) constructor
//! that parses it from a verifier instance, proof data, and a challenger, following
//! the same pattern as [`PcsProof`] alongside the PCS verifier. After parsing,
//! custom verifiers can use the structured proof plus the same
//! [`VerifierInstance`] without replaying the challenger.

extern crate alloc;

use alloc::vec::Vec;

use p3_challenger::CanFinalizeDigest;
use p3_field::{ExtensionField, Field, TwoAdicField};
use serde::{Deserialize, Serialize};

// Re-exported here so the crate root does not need a dedicated `transcript` module: callers
// reach these via `proof::` alongside the proof types they parameterize.
pub use crate::transcript::{TranscriptChallenger, TranscriptData, TranscriptError};
use crate::{
    StarkConfig,
    air::{LiftedAir, MultiAir},
    lmcs::Lmcs,
    pcs::{DeepMaskLocation, PcsError, proof::PcsProof},
    protocol::opening_points,
    transcript::{Channel, VerifierChannel, VerifierTranscript},
    verifier::{VerifierError, VerifierInstance},
};

/// Commitment type alias for convenience.
type Commitment<F, EF, SC> = <<SC as StarkConfig<F, EF>>::Lmcs as Lmcs>::Commitment;

/// The STARK opens groups [preprocessed?, main, aux, quotient]. The quotient
/// tree commits the chunk matrix first and the DEEP mask second.
pub(crate) fn quotient_mask_location(has_preprocessed: bool) -> DeepMaskLocation {
    DeepMaskLocation {
        group: usize::from(has_preprocessed) + 2,
        matrix: 1,
    }
}

/// STARK proof: per-AIR log trace heights (instance order) plus the raw
/// transcript data.
///
/// The proof's AIR ordering is *not* stored. Both sides reconstruct it with a
/// stable sort by commitment height and instance index, where the index
/// is the AIR's position in [`crate::air::Statement::airs`]. The derived
/// order then drives commitment grouping, aux-value layout, quotient accumulation, and PCS
/// opening widths. The proof therefore commits to the instance-order heights,
/// not an explicit ordering permutation.
///
/// [`Self::log_trace_heights`] exposes the original heights. After replay,
/// [`StarkProof::air_order`] maps each private commitment position to its AIR.
// Bounds target `Commitment` directly; `SC` itself isn't `Serialize`/`Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "TranscriptData<F, Commitment<F, EF, SC>>: Serialize"))]
#[serde(bound(deserialize = "TranscriptData<F, Commitment<F, EF, SC>>: Deserialize<'de>"))]
pub struct StarkProofData<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    /// Per-AIR log₂ trace heights, in instance order. Matches
    /// [`crate::air::Statement::airs`] position-for-position.
    pub(crate) log_trace_heights: Vec<u8>,
    pub(crate) transcript: TranscriptData<F, Commitment<F, EF, SC>>,
}

impl<F, EF, SC> core::fmt::Debug for StarkProofData<F, EF, SC>
where
    F: TwoAdicField + core::fmt::Debug,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    Commitment<F, EF, SC>: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StarkProofData")
            .field("log_trace_heights", &self.log_trace_heights)
            .field("transcript", &self.transcript)
            .finish()
    }
}

impl<F, EF, SC> StarkProofData<F, EF, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    /// Number of traces (instances) the proof was produced for.
    pub fn num_traces(&self) -> usize {
        self.log_trace_heights.len()
    }

    /// Per-AIR log₂ trace heights, in instance order.
    ///
    /// Bound into the Fiat-Shamir transcript during verification, so a verified proof's heights
    /// are the ones it was produced with. Security terms that scale with trace length read them
    /// from here.
    pub fn log_trace_heights(&self) -> &[u8] {
        &self.log_trace_heights
    }

    /// Number of base-field elements in the transcript.
    pub fn num_field_elements(&self) -> usize {
        self.transcript.fields().len()
    }

    /// Number of commitments in the transcript.
    pub fn num_commitments(&self) -> usize {
        self.transcript.commitments().len()
    }

    /// Total byte size of the proof.
    pub fn size_in_bytes(&self) -> usize {
        self.log_trace_heights.len() + self.transcript.size_in_bytes()
    }
}

/// Transcript digest: the challenger's native binding digest that commits to
/// the entire prover–verifier interaction. The prover and verifier must produce
/// the same digest for the proof to be valid.
pub type StarkDigest<F, EF, SC> =
    <<SC as StarkConfig<F, EF>>::Challenger as CanFinalizeDigest>::Digest;

/// Output of [`ProverInstance::prove`](crate::ProverInstance::prove): the proof
/// data and its transcript digest.
pub struct StarkOutput<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    /// Transcript digest committing to the entire prover–verifier interaction.
    pub digest: StarkDigest<F, EF, SC>,
    /// Proof data consumed by the verifier.
    pub proof: StarkProofData<F, EF, SC>,
}

impl<F, EF, SC> core::fmt::Debug for StarkOutput<F, EF, SC>
where
    F: TwoAdicField + core::fmt::Debug,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    StarkDigest<F, EF, SC>: core::fmt::Debug,
    Commitment<F, EF, SC>: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StarkOutput")
            .field("digest", &self.digest)
            .field("proof", &self.proof)
            .finish()
    }
}

/// Structured transcript view for the full lifted STARK protocol.
///
/// Captures the proof-carried commitments, sampled challenges, OOD point, parsed
/// PCS sub-transcript, and LMCS hint data needed to implement verification logic
/// without replaying the Fiat-Shamir challenger. Verification context that is not
/// proof data — the STARK config, statement, and optional preprocessed setup
/// commitment — remains on [`VerifierInstance`].
///
/// Constructed via [`from_data`](Self::from_data), which mirrors the transcript
/// steps of [`VerifierInstance::verify`](crate::VerifierInstance::verify),
/// finalizes the challenger once, and returns the binding digest alongside this
/// parsed view. Custom verifiers in external crates should use this type together
/// with the same verifier instance to avoid re-parsing raw transcript data.
pub struct StarkProof<EF, L>
where
    L: Lmcs,
    L::F: Field,
    EF: ExtensionField<L::F>,
{
    /// Original AIR heights in statement order, bound into the transcript.
    log_trace_heights: Vec<u8>,
    /// Instance index of each main/auxiliary matrix in commitment order.
    air_order: Vec<u8>,
    /// Main trace commitment.
    pub(crate) main_commit: L::Commitment,
    /// Auxiliary trace commitment.
    pub(crate) aux_commit: L::Commitment,
    /// Aux values per AIR instance, in the proof's AIR ordering.
    pub all_aux_values: Vec<Vec<EF>>,
    /// Quotient polynomial commitment.
    pub quotient_commit: L::Commitment,
    /// Out-of-domain evaluation point z.
    pub z: EF,
    /// PCS sub-proof (DEEP evals, FRI rounds, query openings).
    pub pcs_proof: PcsProof<EF, L>,
}

impl<EF, L> StarkProof<EF, L>
where
    L: Lmcs,
    L::F: TwoAdicField,
    EF: ExtensionField<L::F>,
{
    /// Per-AIR log₂ trace heights in instance order (matches
    /// [`crate::air::Statement::airs`] position-for-position).
    pub fn log_trace_heights(&self) -> &[u8] {
        &self.log_trace_heights
    }

    /// The proof's AIR ordering: position `j` holds the instance index of the
    /// AIR at proof position `j`. The selected protocol derives this order from
    /// the statement and original heights.
    pub fn air_order(&self) -> Vec<u8> {
        self.air_order.clone()
    }

    /// Parse a STARK transcript from a verifier instance, proof data, and a challenger.
    ///
    /// Mirrors the transcript-facing steps of
    /// [`VerifierInstance::verify`](crate::VerifierInstance::verify):
    /// 0. Reconstruct and validate AIR ordering from the proof heights, bind the mask location when
    ///    present, then observe the optional setup, statement inputs, and trace shape.
    /// 1. Receive the main trace commitment.
    /// 2. Sample randomness for auxiliary traces.
    /// 3. Receive the auxiliary trace commitment.
    /// 4. Receive auxiliary values, per AIR instance in proof order.
    /// 5. Sample the constraint folding challenge `alpha` and accumulation challenge `beta`.
    /// 6. Receive the quotient commitment.
    /// 7. Sample the OOD point `z`.
    /// 8. Build PCS commitment groups, including per-group tree depths for any virtually lifted
    ///    preprocessed tree.
    /// 9. Parse the PCS sub-proof via `PcsProof::read_from_channel`.
    ///
    /// Does **not** verify constraints or check the quotient identity.
    /// Finalizes the transcript and returns the digest alongside the parsed view.
    #[allow(clippy::type_complexity)]
    pub fn from_data<MA, SC>(
        instance: &VerifierInstance<'_, L::F, EF, MA, SC>,
        data: &StarkProofData<L::F, EF, SC>,
        mut challenger: SC::Challenger,
    ) -> Result<(Self, StarkDigest<L::F, EF, SC>), VerifierError>
    where
        MA: MultiAir<L::F, EF>,
        SC: StarkConfig<L::F, EF, Lmcs = L>,
    {
        let config = instance.config();
        let statement = instance.statement();
        let geometry = instance.geometry(data.log_trace_heights.clone())?;
        let proof_ordered_airs = geometry.private_airs(statement.airs());
        instance.observe_statement(&geometry.original_order, &mut challenger);
        let mut channel = VerifierTranscript::from_data(challenger, &data.transcript);

        // 1. Receive main trace commitment
        let main_commit = channel.receive_commitment()?.clone();

        // 2. Sample randomness for aux traces. Nothing in this crate reads the samples, but
        // sampling advances the transcript, so the draws must stay.
        let max_num_randomness =
            proof_ordered_airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);

        for _ in 0..max_num_randomness {
            let _: EF = channel.sample_algebra_element();
        }

        // 3. Receive aux trace commitment
        let aux_commit = channel.receive_commitment()?.clone();

        // 4. Receive aux values from the transcript (one EF element per aux value, per instance).
        let all_aux_values: Vec<Vec<EF>> = proof_ordered_airs
            .iter()
            .map(|air| {
                let count = air.num_aux_values();
                (0..count)
                    .map(|_| channel.receive_algebra_element::<EF>())
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        // 5. Sample constraint folding alpha and accumulation beta; the draws stay because
        // they advance the transcript.
        let _: EF = channel.sample_algebra_element();
        let _: EF = channel.sample_algebra_element();

        // 6. Receive quotient commitment
        let quotient_commit = channel.receive_commitment()?.clone();

        // 7. Sample OOD point (outside max trace domain H and max LDE coset gK)
        let [z, z_next] = opening_points::<L::F, EF>(
            &geometry.pcs_max,
            geometry.reconstruction.lifted(),
            &mut channel,
        );

        let commitments = instance.commitment_groups(
            &geometry,
            &proof_ordered_airs,
            [main_commit.clone(), aux_commit.clone(), quotient_commit.clone()],
        );

        // 9. Parse PCS sub-proof
        let pcs_proof = PcsProof::read_from_channel::<_, 2>(
            config.pcs(),
            config.lmcs(),
            &commitments,
            &geometry.pcs_max,
            [z, z_next],
            instance.deep_mask,
            &mut channel,
        )
        .map_err(|error| match error {
            PcsError::TranscriptError(source) => VerifierError::Transcript(source),
            other => VerifierError::Pcs(other),
        })?;

        // 10. Finalize transcript and extract digest
        let digest = channel.finalize()?;
        let (log_trace_heights, air_order) = geometry.into_proof_shape();

        Ok((
            Self {
                log_trace_heights,
                air_order,
                main_commit,
                aux_commit,
                all_aux_values,
                quotient_commit,
                z,
                pcs_proof,
            },
            digest,
        ))
    }
}
