//! Constraint evaluation and cross-AIR folding on the quotient sampling grids.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use tracing::{debug_span, trace_span};

use super::{blinded::select_quotient_cosets, cyclic_extend_and_accumulate, upsample_evals};
use crate::{
    air::LiftedAir,
    domain::{Coset, EvaluationDomain},
    lmcs::Lmcs,
    order::AirPosition,
    prover::{
        TraceCommitment,
        constraints::{evaluate_constraints_into, layout::get_constraint_layout},
        periodic::PeriodicLde,
    },
};

/// Natural indices in a quotient evaluation grid. For masked chunks the final column of
/// each output row is the supplementary coset (index 1 in the doubled grid).
#[derive(Clone, Copy)]
pub(crate) enum QuotientCosets {
    All,
    ReconstructionAndExtra { chunks: usize },
}

impl QuotientCosets {
    fn sample_count(self, full_size: usize) -> usize {
        match self {
            Self::All => full_size,
            Self::ReconstructionAndExtra { chunks } => full_size / (2 * chunks) * (chunks + 1),
        }
    }

    fn grid_index(self, sample: usize) -> usize {
        match self {
            Self::All => sample,
            Self::ReconstructionAndExtra { chunks } => {
                let row = sample / (chunks + 1);
                let column = sample % (chunks + 1);
                row * (2 * chunks) + if column == chunks { 1 } else { 2 * column }
            },
        }
    }
}

/// Main and auxiliary matrices follow commitment order. AIRs, public inputs, and
/// auxiliary scalar claims follow statement order.
pub(crate) struct QuotientEvaluator<'a, F, EF, A, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    pub(crate) airs: &'a [A],
    pub(crate) main: &'a TraceCommitment<F, L>,
    pub(crate) aux: &'a TraceCommitment<F, L>,
    pub(crate) preprocessed: Option<&'a TraceCommitment<F, L>>,
    pub(crate) public_values: &'a [Vec<F>],
    pub(crate) randomness: &'a [EF],
    pub(crate) aux_values: &'a [Vec<EF>],
    pub(crate) alpha: EF,
}

impl<F, EF, A, L> QuotientEvaluator<'_, F, EF, A, L>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    A: LiftedAir<F, EF>,
    A::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
    L: Lmcs<F = F>,
{
    /// Evaluate the folded numerator divided by the witness trace's vanishing polynomial.
    /// Raising each witness point to the physical lift gives the point for setup and selectors.
    /// The two grids coincide for ordinary witnesses.
    pub(crate) fn native_evals(
        &self,
        position: AirPosition,
        witness: &EvaluationDomain<F>,
        public: &EvaluationDomain<F>,
        cosets: QuotientCosets,
    ) -> Vec<EF> {
        debug_assert_eq!(witness.sampling_factor(), public.sampling_factor());
        let air = &self.airs[position.instance];
        let main = self.main.evals_on_quotient_domain(position.commitment, witness);
        let aux = self.aux.evals_on_quotient_domain(position.commitment, witness);
        let preprocessed = self
            .preprocessed
            .zip(position.preprocessed)
            .map(|(committed, index)| committed.evals_on_quotient_domain(index, public));
        let mut evals = EF::zero_vec(cosets.sample_count(witness.size()));
        evaluate_constraints_into(
            &mut evals,
            |sample| cosets.grid_index(sample),
            air,
            &main,
            preprocessed.as_ref(),
            &aux,
            witness,
            &public.selectors(),
            self.alpha,
            &self.randomness[..air.num_randomness()],
            &self.public_values[position.instance],
            &PeriodicLde::build(witness, air.periodic_columns_matrix()),
            &get_constraint_layout::<F, EF, A>(air),
            &self.aux_values[position.instance],
            &witness.inv_vanishing_evals(),
        );
        evals
    }

    /// Upsample each quotient to the batch sampling factor, then lift and Horner-fold in
    /// ascending witness height. Each contribution supplies the next accumulator's storage.
    pub(crate) fn aggregate(
        &self,
        dft: &impl TwoAdicSubgroupDft<F>,
        beta: EF,
        batch_grid: &EvaluationDomain<F>,
        cosets: QuotientCosets,
        positions: impl Iterator<Item = AirPosition>,
        sampling_domains: impl Fn(AirPosition) -> (EvaluationDomain<F>, EvaluationDomain<F>),
    ) -> Vec<EF> {
        let _span = trace_span!(target: "miden::vm::prove", "evaluate constraints").entered();
        let mut accumulator = Vec::new();
        for position in positions {
            let (witness, public) = sampling_domains(position);
            let added_bits = batch_grid.log_sampling_factor() - witness.log_sampling_factor();
            let target_height = witness.size() << added_bits;
            // Lower-degree AIRs need fewer constraints even on their full native FFT grid.
            // Interpolate those grids before selecting the batch cosets.
            let native_cosets = if added_bits == 0 { cosets } else { QuotientCosets::All };
            let mut evals = debug_span!(target: "miden::vm::prove", "eval_instance",
                instance = position.instance, native_height = witness.size(), target_height,
                native_sampling_factor = witness.sampling_factor(),
                target_sampling_factor = batch_grid.sampling_factor(),
            )
            .in_scope(|| self.native_evals(position, &witness, &public, native_cosets));
            if added_bits > 0 {
                evals = debug_span!(target: "miden::vm::prove", "upsample_quotient",
                    instance = position.instance, from = witness.size(), to = target_height,
                )
                .in_scope(|| upsample_evals(dft, evals, usize::from(added_bits)));
                if let QuotientCosets::ReconstructionAndExtra { chunks } = cosets {
                    evals = select_quotient_cosets(evals, chunks).values;
                }
            }
            debug_span!(target: "miden::vm::prove", "cyclic_extend_and_accumulate",
                acc_len = accumulator.len(), target = target_height,
            )
            .in_scope(|| cyclic_extend_and_accumulate(&mut accumulator, evals, beta));
        }
        debug_assert_eq!(accumulator.len(), cosets.sample_count(batch_grid.size()));
        accumulator
    }
}
