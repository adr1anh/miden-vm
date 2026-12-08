//! Composite AIR for the EC point store and group table.
//!
//! The two components share a row range in disjoint column bands. Their
//! constraints and LogUp interactions delegate to the same offset-aware
//! evaluators used by the standalone component AIRs.

use p3_field::Dup;
use miden_core::{
    Felt,
    field::{PrimeCharacteristicRing, QuadFelt},
};
use miden_stark::{
    air,
    air::{AirKernel, AuxTrace, AuxTraceInputs, BaseAir, LiftedAir, LiftedAirBuilder, ProverAir},
    lookup::{ConstraintLookupBuilder, LookupAir, LookupBuilder, LookupFrame},
};
use p3_field::Algebra;

use crate::precompiles::{
    ec::{self, groups},
    logup::{NUM_LOGUP_VALUES, NUM_RANDOMNESS},
    relations::{MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
};

/// First main-trace column of the group-table band.
pub const GROUPS_COL_OFFSET: usize = ec::NUM_MAIN_COLS;

pub const NUM_MAIN_COLS: usize = ec::NUM_MAIN_COLS + groups::NUM_MAIN_COLS;
pub const NUM_AUX_COLS: usize = 4;
const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = [1, 2, 2, 2];

#[derive(Debug, Default, Clone, Copy)]
pub struct EcPointStoreGroupsAir;

impl BaseAir<Felt> for EcPointStoreGroupsAir {
    fn width(&self) -> usize {
        NUM_MAIN_COLS
    }
}

impl crate::equations::Equations for EcPointStoreGroupsAir {
    fn eval_constraints<AB: air::AssertionSink<F = Felt>>(
        &self,
        frame: &air::Frame<'_, AB>,
        _inputs: air::Inputs<'_, AB>,
        builder: &mut AB,
    ) {
        ec::eval_point_store_main(frame, builder, 0);
        groups::eval_main(frame, builder, GROUPS_COL_OFFSET);
    }
}

impl LiftedAir<Felt, QuadFelt> for EcPointStoreGroupsAir {
    fn num_randomness(&self) -> usize {
        NUM_RANDOMNESS
    }

    fn aux_width(&self) -> usize {
        NUM_AUX_COLS
    }

    fn num_aux_values(&self) -> usize {
        NUM_LOGUP_VALUES
    }
}

impl AirKernel<Felt, QuadFelt> for EcPointStoreGroupsAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: miden_stark::air::UniformInputs<'_, B, E>) {}

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        crate::equations::evaluate(self, builder);
        ConstraintLookupBuilder::eval(builder, self);
    }
}

impl ProverAir<Felt, QuadFelt> for EcPointStoreGroupsAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        miden_stark::lookup::build_logup_aux_trace(self, inputs)
    }
}

impl<LB> LookupAir<LB> for EcPointStoreGroupsAir
where
    LB: LookupBuilder<F = Felt>,
{
    fn column_shape(&self) -> &[usize] {
        &COLUMN_SHAPE
    }

    fn max_message_width(&self) -> usize {
        MAX_MESSAGE_WIDTH
    }

    fn num_bus_ids(&self) -> usize {
        NUM_BUS_IDS
    }

    fn eval(&self, frame: &LookupFrame<'_, LB::Expr>, builder: &mut LB) {
        let local: &[LB::Expr; groups::NUM_MAIN_COLS] = frame.main.current
            [GROUPS_COL_OFFSET..GROUPS_COL_OFFSET + groups::NUM_MAIN_COLS]
            .try_into()
            .expect("EC group-table main row band");
        let provider = (
            LB::Expr::ZERO - local[groups::COL_MULT].dup(),
            ec::EcGroupMsg {
                group_ptr: local[groups::COL_PTR].dup(),
                a_ptr: local[groups::COL_A_PTR].dup(),
                b_ptr: local[groups::COL_B_PTR].dup(),
                bound_ptr: local[groups::COL_BOUND_PTR].dup(),
                scalar_bound_ptr: local[groups::COL_SBOUND_PTR].dup(),
                beta_ptr: local[groups::COL_BETA_PTR].dup(),
                lambda_ptr: local[groups::COL_LAMBDA_PTR].dup(),
            },
        );
        ec::eval_point_store_lookups(frame, builder, 0, Some(provider));
    }
}
