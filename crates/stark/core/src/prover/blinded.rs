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
    AuxiliaryTraces, OpeningCommitments, ProverError, ProverInstance, TraceCommitment,
    build_auxiliary,
    commit::{BlindedTraceError, Committed, blinded_trace_lde},
    open_proof,
    quotient::{
        blinded::{BlindedQuotientError, commit_blinded_quotient},
        evaluation::QuotientEvaluator,
    },
    start_transcript,
};
use crate::{
    StarkConfig,
    air::{LiftedAir, MultiAir, ProverStatement, Statement},
    blinding::{BlindingParams, BlindingPlan, BlindingPlanError},
    lmcs::Lmcs,
    order::TraceOrder,
    preprocessed::{Preprocessed, PreprocessedValidationError},
    proof::StarkOutput,
    protocol::opening_points,
    transcript::{Channel, ProverChannel},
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
    params: BlindingParams,
    original_order: TraceOrder,
    plan: BlindingPlan<F>,
}

impl<'a, F, EF, MA, SC> ProverInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    /// Prepare a prover for a blinded protocol profile. The verifier must use the same
    /// parameters and corresponding public setup. The AIR determines which auxiliary scalar
    /// messages are public and which repeated witnesses satisfy its original relation.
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
        let plan = BlindingPlan::new::<EF, _>(airs, &original_order, params.log_h, config.pcs())?;
        let instance = Self::with_setup_blowup(
            config,
            prover_statement,
            preprocessed,
            plan.reconstruction.lifted().log_blowup(),
        )?;
        Ok(BlindedProverInstance { instance, params, original_order, plan })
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
        let Self { instance, params, original_order, plan } = self;
        let ProverInstance { config, statement, traces, preprocessed } = instance;
        let mut channel = start_transcript(
            challenger,
            &statement,
            &original_order,
            preprocessed.map(Preprocessed::commitment),
            Some(params),
        );

        let mut fill = |limbs: &mut [F]| {
            for limb in limbs {
                *limb = StandardUniform.sample(rng);
            }
        };
        let main = commit_blinded_traces(
            config,
            &plan,
            &original_order,
            |i| traces[i].clone(),
            &mut fill,
        )?;
        channel.send_commitment(main.root());

        let AuxiliaryTraces { randomness, traces: aux_traces, values } = build_auxiliary(
            &statement,
            &traces,
            preprocessed.map(Preprocessed::raw_traces),
            &original_order,
            &mut channel,
        )?;
        drop(traces);

        // Move each original auxiliary trace into its private commitment slot exactly once.
        let mut aux_traces: Vec<_> = aux_traces.into_iter().map(Some).collect();
        let aux = commit_blinded_traces(
            config,
            &plan,
            &original_order,
            |i| {
                aux_traces[i]
                    .take()
                    .expect("commitment order is a permutation")
                    .flatten_to_base()
            },
            &mut fill,
        )?;
        channel.send_commitment(aux.root());
        for position in original_order.positions_in(&plan.commitment_order) {
            channel.send_algebra_slice(&values[position.instance]);
        }
        let alpha = channel.sample_algebra_element::<EF>();
        let beta = channel.sample_algebra_element::<EF>();

        let evaluator = QuotientEvaluator {
            airs: statement.airs(),
            main: &main,
            aux: &aux,
            preprocessed: preprocessed.map(Preprocessed::committed),
            public_values: statement.air_inputs(),
            randomness: &randomness,
            aux_values: &values,
            alpha,
        };
        let evals = evaluator.aggregate(
            config.dft(),
            beta,
            &plan.aggregate_grid(),
            original_order.positions_in(&plan.commitment_order),
            |position| plan.quotient_sampling_domains(position.instance),
        );
        let quotient = commit_blinded_quotient(config, evals, &plan, &mut fill)?;
        channel.send_commitment(quotient.root());
        let points = opening_points(&plan.pcs_max, plan.reconstruction.lifted(), &mut channel);
        let output = open_proof(
            config,
            &original_order,
            &plan.pcs_max,
            points,
            OpeningCommitments {
                preprocessed: preprocessed.map(Preprocessed::committed),
                main: &main,
                aux: &aux,
                quotient: &quotient,
            },
            true,
            channel,
        );
        Ok((output, statement))
    }
}

/// Encode one original matrix at a time, committing in stable repeated-height order.
fn commit_blinded_traces<F, EF, SC>(
    config: &SC,
    plan: &BlindingPlan<F>,
    order: &TraceOrder,
    mut trace: impl FnMut(usize) -> RowMajorMatrix<F>,
    fill: &mut dyn FnMut(&mut [F]),
) -> Result<TraceCommitment<F, SC::Lmcs>, BlindedTraceError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let ldes = order
        .positions_in(&plan.commitment_order)
        .map(|position| {
            let i = position.instance;
            blinded_trace_lde(config.dft(), trace(i), &plan.airs[i], plan.hiding_coefficients, fill)
        })
        .collect::<Result<_, _>>()?;
    Ok(Committed::new(config.lmcs().build_aligned_tree(ldes)))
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
