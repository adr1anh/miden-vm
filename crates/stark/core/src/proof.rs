//! STARK proof types and structured transcript.
//!
//! This module defines the proof artifact types shared by prover and verifier:
//! - [`StarkProofData`]: raw transcript data (field elements and commitments)
//! - [`StarkDigest`]: binding digest committing to the entire interaction
//! - [`StarkOutput`]: combined prover output (proof + digest)
//! - [`StarkProof`]: structured parse-only view of the full protocol interaction
//!
//! [`StarkProof::from_data`] and [`VerifierInstance::verify`] read the same STARK header.
//! Structured replay collects the PCS proof for inspection. Verification checks the PCS
//! openings as it reads them.

extern crate alloc;

use alloc::vec::Vec;

use p3_challenger::CanFinalizeDigest;
use p3_field::{ExtensionField, Field, TwoAdicField};
use serde::{Deserialize, Serialize};

// Re-exported here so the crate root does not need a dedicated `transcript` module: callers
// reach these via `proof::` alongside the proof types they parameterize.
pub use crate::transcript::{TranscriptChallenger, TranscriptData, TranscriptError};
use crate::{
    ShapeError, StarkConfig,
    air::{LiftedAir, MultiAir},
    blinding::log_blinded_capacity,
    lmcs::Lmcs,
    order::validate_air_count,
    pcs::{PcsError, proof::PcsProof},
    protocol::{ProtocolGeometry, opening_points},
    transcript::{VerifierChannel, VerifierTranscript},
    verifier::{VerifierError, VerifierInstance},
};

/// Commitment type alias for convenience.
type Commitment<F, EF, SC> = <<SC as StarkConfig<F, EF>>::Lmcs as Lmcs>::Commitment;

/// Original trace heights and optional physical lifts in statement order, borrowed from a proof.
#[derive(Clone, Copy, Debug)]
pub struct ProofShape<'a> {
    pub(crate) log_heights: &'a [u8],
    pub(crate) log_lifts: Option<&'a [u8]>,
}

impl<'a> ProofShape<'a> {
    /// Original log₂ execution heights, one per AIR in statement order.
    pub fn log_trace_heights(self) -> &'a [u8] {
        self.log_heights
    }

    /// Log₂ of the largest declared PCS coefficient capacity, before LDE blowup.
    /// Successful verification authenticates the heights and lifts used to grade a proof.
    pub fn log_max_capacity(self) -> Result<u8, ShapeError> {
        let Some(lifts) = self.log_lifts else {
            return self.log_heights.iter().copied().max().ok_or(ShapeError::Empty);
        };
        let mut maximum = 0;
        for (air, (&height, &lift)) in self.log_heights.iter().zip(lifts).enumerate() {
            maximum = maximum.max(log_blinded_capacity(air, height, lift)?);
        }
        Ok(maximum)
    }
}

/// STARK proof: per-AIR log trace heights (instance order) plus the raw
/// transcript data.
///
/// The proof carries the original heights and, in ZK mode, the physical lift exponents. Both sides
/// use them with the AIRs and protocol parameters to derive main and auxiliary commitment order.
/// They sort by original height for ordinary witnesses and by repeated height for blinded
/// witnesses, breaking ties by instance index. The same order determines the auxiliary scalar
/// messages, quotient fold, and main and auxiliary PCS openings.
///
/// [`Self::shape`] borrows the declared heights and lifts. After replay,
/// [`StarkProof::air_order`] maps each private commitment position to its AIR.
// Bounds target `Commitment` directly; `SC` itself isn't `Serialize`/`Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "TranscriptData<F, Commitment<F, EF, SC>>: Serialize"))]
#[serde(bound(deserialize = "TranscriptData<F, Commitment<F, EF, SC>>: Deserialize<'de>"))]
pub struct StarkProofData<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    pub(crate) trace_shape: Vec<u8>,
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
            .field("trace_shape", &self.trace_shape)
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
    /// Decode the proof's shape for the expected number of AIRs and the selected mode.
    /// ZK proofs carry a physical-lift exponent for each original execution height.
    pub fn shape(&self, air_count: usize, zk: bool) -> Result<ProofShape<'_>, ShapeError> {
        validate_air_count(air_count)?;
        let expected = air_count * (1 + usize::from(zk));
        if self.trace_shape.len() != expected {
            return Err(ShapeError::InvalidShapeLength {
                expected,
                actual: self.trace_shape.len(),
            });
        }
        let (log_heights, log_lifts) = self.trace_shape.split_at(air_count);
        Ok(ProofShape {
            log_heights,
            log_lifts: zk.then_some(log_lifts),
        })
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
        self.trace_shape.len() + self.transcript.size_in_bytes()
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

/// Messages and challenges preceding the PCS proof. Auxiliary scalars follow commitment order.
pub(crate) struct StarkHeader<C, EF> {
    /// Main, auxiliary, and quotient commitments in transcript order.
    pub(crate) roots: [C; 3],
    pub(crate) randomness: Vec<EF>,
    pub(crate) aux_values: Vec<Vec<EF>>,
    pub(crate) alpha: EF,
    pub(crate) beta: EF,
    pub(crate) points: [EF; 2],
}

pub(crate) fn read_header<F, EF, Ch>(
    airs: &[impl LiftedAir<F, EF>],
    geometry: &ProtocolGeometry<F>,
    channel: &mut Ch,
) -> Result<StarkHeader<Ch::Commitment, EF>, TranscriptError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    Ch: VerifierChannel<F = F>,
{
    let main = channel.receive_commitment()?.clone();
    let num_randomness = airs.iter().map(LiftedAir::num_randomness).max().unwrap_or(0);
    let randomness = (0..num_randomness).map(|_| channel.sample_algebra_element()).collect();
    let aux = channel.receive_commitment()?.clone();
    let aux_values = geometry
        .positions()
        .map(|position| channel.receive_algebra_slice(airs[position.instance].num_aux_values()))
        .collect::<Result<_, _>>()?;
    let alpha = channel.sample_algebra_element();
    let beta = channel.sample_algebra_element();
    let quotient = channel.receive_commitment()?.clone();
    let points = opening_points(&geometry.pcs_max, geometry.reconstruction.lifted(), channel);
    Ok(StarkHeader {
        roots: [main, aux, quotient],
        randomness,
        aux_values,
        alpha,
        beta,
        points,
    })
}

/// Structured transcript view for the full lifted STARK protocol.
///
/// Stores the original trace heights, commitment order, three proof-carried roots, auxiliary
/// scalar claims, OOD point, and parsed PCS proof. The auxiliary randomness and STARK folding
/// challenges are transient during replay. The STARK configuration, statement, and optional
/// setup commitment come from the [`VerifierInstance`].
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
    /// Auxiliary values in commitment order. Entry `j` belongs to AIR `air_order()[j]`.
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

    /// Entry `j` is the statement index of the AIR in main and auxiliary commitment slot `j`.
    pub fn air_order(&self) -> Vec<u8> {
        self.air_order.clone()
    }

    /// Parse a STARK transcript from a verifier instance, proof data, and a challenger.
    ///
    /// Derives the commitment layout from the instance and proof heights, replays the header
    /// challenges, and parses the PCS openings. Replay checks the proof-of-work witnesses and
    /// consumes the entire transcript before returning the parsed view and binding digest.
    /// Use [`VerifierInstance::verify`] to authenticate the openings and check the AIR constraints.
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
        let airs = instance.statement().airs();
        let geometry = instance.geometry(data)?;
        instance.observe_statement(&geometry, &mut challenger);
        let mut channel = VerifierTranscript::from_data(challenger, &data.transcript);

        let StarkHeader {
            roots,
            aux_values: all_aux_values,
            points,
            ..
        } = read_header(airs, &geometry, &mut channel)?;
        let commitments = instance.commitment_groups(&geometry, roots.clone());
        let [main_commit, aux_commit, quotient_commit] = roots;

        // 9. Parse PCS sub-proof
        let pcs_proof = PcsProof::read_from_channel::<_, 2>(
            config.pcs(),
            config.lmcs(),
            &commitments,
            &geometry.pcs_max,
            points,
            geometry.is_zk(),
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
                z: points[0],
                pcs_proof,
            },
            digest,
        ))
    }
}
