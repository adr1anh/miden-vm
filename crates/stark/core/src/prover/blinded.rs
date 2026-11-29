//! Native prover with blinded witnesses, quotient chunks and DEEP composition.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use rand::{
    CryptoRng,
    distr::{Distribution, StandardUniform},
};
use thiserror::Error;

use super::{
    AuxiliaryTraces, OpeningCommitments, ProverError, ProverInstance, build_auxiliary,
    commit::{BlindedTraceError, Committed, blinded_trace_lde},
    constraints::{evaluate_constraints_into, layout::get_constraint_layout},
    open_proof,
    periodic::PeriodicLde,
    quotient::{
        blinded::{BlindedQuotientError, commit_blinded_quotient},
        cyclic_extend_and_accumulate, upsample_evals,
    },
    start_transcript,
};
use crate::{
    StarkConfig,
    air::{LiftedAir, MultiAir, ProverStatement, Statement, log2_strict_u8},
    blinding::{BlindingParams, BlindingPlan, BlindingPlanError},
    domain::Coset,
    lmcs::Lmcs,
    order::TraceOrder,
    preprocessed::{Preprocessed, PreprocessedValidationError},
    proof::{StarkOutput, quotient_mask_location},
    protocol::opening_points,
    transcript::{Channel, ProverChannel},
};

type TraceCommitment<F, L> = Committed<F, RowMajorMatrix<F>, L>;

/// The main and auxiliary matrices are in private commitment order. AIR definitions,
/// auxiliary scalar lists, and the optional mapping to setup matrices use instance order.
pub(crate) struct BlindedQuotientEvaluator<'a, F, EF, A, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    pub(crate) plan: &'a BlindingPlan<F>,
    pub(crate) airs: &'a [A],
    pub(crate) main: &'a TraceCommitment<F, L>,
    pub(crate) aux: &'a TraceCommitment<F, L>,
    pub(crate) preprocessed: Option<(&'a TraceCommitment<F, L>, &'a [Option<usize>])>,
    pub(crate) public_values: &'a [Vec<F>],
    pub(crate) randomness: &'a [EF],
    pub(crate) aux_values: &'a [Vec<EF>],
    pub(crate) alpha: EF,
}

impl<F, EF, A, L> BlindedQuotientEvaluator<'_, F, EF, A, L>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
    A::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
    L: Lmcs<F = F>,
{
    /// Evaluate the folded numerator divided by `Y^M - 1` on its `2 D_i M` native samples.
    pub(crate) fn native_evals(&self, commitment_position: usize) -> Vec<EF> {
        let instance = self.plan.commitment_order[commitment_position];
        let entry = &self.plan.airs[instance];
        let air = &self.airs[instance];
        let air_max = self.plan.reconstruction.lifted();
        let log_sampling_factor = entry.log_quotient_degree() + 1;
        let native = air_max
            .try_sub_domain(log2_strict_u8(entry.repeated_height()))
            .expect("the batch includes the repeated height")
            .evaluation_domain(log_sampling_factor);
        let original = air_max
            .try_sub_domain(log2_strict_u8(entry.original_height()))
            .expect("the original height divides the repeated height")
            .evaluation_domain(log_sampling_factor);

        let main = self.main.evals_on_quotient_domain(commitment_position, &native);
        let aux = self.aux.evals_on_quotient_domain(commitment_position, &native);
        // Y ↦ Y^m maps the private grid onto the public grid. In natural order the
        // original grid repeats m times, preserving the same next-row stride.
        let preprocessed = self.preprocessed.and_then(|(committed, mapping)| {
            mapping[instance].map(|idx| committed.evals_on_quotient_domain(idx, &original))
        });
        let mut evals = EF::zero_vec(native.size());
        evaluate_constraints_into(
            &mut evals,
            air,
            &main,
            preprocessed.as_ref(),
            &aux,
            &native,
            &original.selectors(),
            self.alpha,
            &self.randomness[..air.num_randomness()],
            &self.public_values[instance],
            &PeriodicLde::build(&native, air.periodic_columns_matrix()),
            &get_constraint_layout::<F, EF, A>(air),
            &self.aux_values[instance],
            &native.inv_vanishing_evals(),
        );
        evals
    }

    /// Use native interpolation before lifting and Horner folding in commitment order.
    pub(crate) fn aggregate(&self, dft: &impl TwoAdicSubgroupDft<F>, beta: EF) -> Vec<EF> {
        let log_d = self.plan.reconstruction.log_quotient_degree();
        let mut accumulator = Vec::new();
        for (position, &instance) in self.plan.commitment_order.iter().enumerate() {
            let added_bits = log_d - self.plan.airs[instance].log_quotient_degree();
            let evals = upsample_evals(dft, self.native_evals(position), usize::from(added_bits));
            cyclic_extend_and_accumulate(&mut accumulator, evals, beta);
        }
        accumulator
    }
}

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
        mut challenger: SC::Challenger,
        rng: &mut impl CryptoRng,
    ) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), BlindedProverError>
    where
        <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
        StandardUniform: Distribution<F>,
    {
        let Self { instance, params, original_order, plan } = self;
        let ProverInstance { config, statement, traces, preprocessed } = instance;
        let mask = Some(quotient_mask_location(preprocessed.is_some()));
        params.observe::<F, _>(&mut challenger);
        let mut channel = start_transcript(
            challenger,
            &statement,
            &original_order,
            preprocessed.map(Preprocessed::commitment),
            mask,
        );

        let mut fill = |limbs: &mut [F]| {
            for limb in limbs {
                *limb = StandardUniform.sample(rng);
            }
        };
        let main = commit_blinded_traces(config, &plan, |i| traces[i].clone(), &mut fill)?;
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
            |i| {
                aux_traces[i]
                    .take()
                    .expect("commitment order is a permutation")
                    .flatten_to_base()
            },
            &mut fill,
        )?;
        channel.send_commitment(aux.root());
        for &i in &plan.commitment_order {
            channel.send_algebra_slice(&values[i]);
        }
        let alpha = channel.sample_algebra_element::<EF>();
        let beta = channel.sample_algebra_element::<EF>();

        let airs = statement.airs();
        let setup_indices = original_order.preprocessed_trace_index_for_air::<F, EF, _>(airs);
        let evaluator = BlindedQuotientEvaluator {
            plan: &plan,
            airs,
            main: &main,
            aux: &aux,
            preprocessed: preprocessed.map(|p| (p.committed(), setup_indices.as_slice())),
            public_values: statement.air_inputs(),
            randomness: &randomness,
            aux_values: &values,
            alpha,
        };
        let evals = evaluator.aggregate(config.dft(), beta);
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
            mask,
            channel,
        );
        Ok((output, statement))
    }
}

/// Encode one original matrix at a time, committing in stable repeated-height order.
fn commit_blinded_traces<F, EF, SC>(
    config: &SC,
    plan: &BlindingPlan<F>,
    mut trace: impl FnMut(usize) -> RowMajorMatrix<F>,
    fill: &mut dyn FnMut(&mut [F]),
) -> Result<TraceCommitment<F, SC::Lmcs>, BlindedTraceError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let ldes = plan
        .commitment_order
        .iter()
        .map(|&i| blinded_trace_lde(config.dft(), trace(i), &plan.airs[i], fill))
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
