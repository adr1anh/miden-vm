//! Constraint evaluation for the private blinded-quotient prototype.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;

use super::{
    commit::Committed,
    constraints::{evaluate_constraints_into, layout::get_constraint_layout},
    periodic::PeriodicLde,
    quotient::{cyclic_extend_and_accumulate, upsample_evals},
};
use crate::{
    air::{LiftedAir, log2_strict_u8},
    blinding::BlindingPlan,
    domain::Coset,
    lmcs::Lmcs,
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
    pub(crate) public_values: &'a [F],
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
            self.public_values,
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
        let mut accumulator = Vec::with_capacity(self.plan.aggregate_grid().size());
        for (position, &instance) in self.plan.commitment_order.iter().enumerate() {
            let added_bits = log_d - self.plan.airs[instance].log_quotient_degree();
            let evals = upsample_evals(dft, self.native_evals(position), usize::from(added_bits));
            cyclic_extend_and_accumulate(&mut accumulator, evals, beta);
        }
        accumulator
    }
}
