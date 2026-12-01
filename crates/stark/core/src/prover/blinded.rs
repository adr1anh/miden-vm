//! Native prover with blinded witnesses, quotient chunks and DEEP composition.

use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use rand::{
    CryptoRng,
    distr::{Distribution, StandardUniform},
};
use thiserror::Error;

use super::{
    Encode, ProverError, ProverInstance, TraceCommitment,
    commit::{BlindedTraceError, Committed, blinded_trace_lde},
    prove_rounds,
    quotient::blinded::{BlindedQuotientError, commit_blinded_quotient},
};
use crate::{
    StarkConfig,
    air::{LiftedAir, MultiAir, ProverStatement, Statement},
    blinding::{BlindingParams, BlindingPlanError},
    lmcs::Lmcs,
    order::TraceOrder,
    preprocessed::{Preprocessed, PreprocessedValidationError},
    proof::StarkOutput,
    protocol::ProtocolGeometry,
};

/// A validated original witness and the geometry selected for its blinded commitments.
pub struct BlindedProverInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    instance: ProverInstance<'a, F, EF, MA, SC>,
    geometry: ProtocolGeometry<F>,
}

impl<'a, F, EF, MA, SC> ProverInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    /// Prepare a ZK prover with the given private mask budget. The resulting proof
    /// declares its physical lifts. Any AIR requiring repetition must opt into block extraction.
    /// The caller supplies a hiding LMCS for private commitments and sizes the masks for the
    /// source queries and OOD rotations opened by its PCS. Each AIR must satisfy the degree
    /// envelope in the blinding planner, including when its physical lift is one.
    pub fn new_blinded(
        config: &'a SC,
        prover_statement: ProverStatement<F, EF, MA>,
        preprocessed: Option<&'a Preprocessed<F, SC::Lmcs>>,
        params: BlindingParams,
    ) -> Result<BlindedProverInstance<'a, F, EF, MA, SC>, BlindedProverError> {
        let heights: Vec<_> = prover_statement.traces().iter().map(Matrix::height).collect();
        let airs = prover_statement.statement().airs();
        let original_order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &heights)
            .map_err(PreprocessedValidationError::Shape)?;
        let geometry =
            ProtocolGeometry::blinded::<EF, _>(airs, original_order, config.pcs(), params)?;
        let instance = Self::with_setup_blowup(
            config,
            prover_statement,
            preprocessed,
            geometry.reconstruction.lifted().log_blowup(),
        )?;
        Ok(BlindedProverInstance { instance, geometry })
    }
}

impl<F, EF, MA, SC> BlindedProverInstance<'_, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    /// Draw independent coefficients for main and auxiliary witnesses, quotient chunks, and R.
    pub fn prove(
        self,
        challenger: SC::Challenger,
        rng: &mut impl CryptoRng,
    ) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), BlindedProverError>
    where
        <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
        StandardUniform: Distribution<F>,
    {
        let Self { instance, geometry } = self;
        let mut fill = |limbs: &mut [F]| {
            for limb in limbs {
                *limb = StandardUniform.sample(rng);
            }
        };
        prove_rounds(instance, &geometry, challenger, BlindedEncoder(&mut fill))
    }
}

struct BlindedEncoder<'a, F>(&'a mut dyn FnMut(&mut [F]));

impl<F, EF, SC> Encode<F, EF, SC> for BlindedEncoder<'_, F>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    type Error = BlindedProverError;

    fn commit_traces(
        &mut self,
        config: &SC,
        geometry: &ProtocolGeometry<F>,
        traces: impl DoubleEndedIterator<Item = RowMajorMatrix<F>> + ExactSizeIterator,
    ) -> Result<TraceCommitment<F, SC::Lmcs>, Self::Error> {
        let ldes = geometry
            .commitment_order()
            .iter()
            .zip(traces)
            .map(|(&instance, trace)| {
                blinded_trace_lde(
                    config.dft(),
                    trace,
                    &geometry.airs[usize::from(instance)],
                    geometry.hiding_coefficients,
                    self.0,
                )
            })
            .collect::<Result<_, _>>()?;
        Ok(Committed::new(config.lmcs().build_aligned_tree(ldes)))
    }

    fn commit_quotient(
        &mut self,
        config: &SC,
        geometry: &ProtocolGeometry<F>,
        evals: Vec<EF>,
    ) -> Result<TraceCommitment<F, SC::Lmcs>, Self::Error> {
        Ok(commit_blinded_quotient(config, evals, geometry, self.0)?)
    }
}

/// Failure to plan, encode or prove a blinded witness.
#[derive(Debug, Error)]
pub enum BlindedProverError {
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
    #[error(transparent)]
    Plan(#[from] BlindingPlanError),
    #[error(transparent)]
    Prover(#[from] ProverError),
    #[error(transparent)]
    Trace(#[from] BlindedTraceError),
    #[error(transparent)]
    Quotient(#[from] BlindedQuotientError),
}
