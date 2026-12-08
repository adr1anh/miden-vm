//! Composite AIR sharing idle sponge cells with chunk and Keccak-node records.
//!
//! Each sponge period carries one node and seven chunks. The component lookup messages
//! retain their standalone meanings; periodic selectors separate the shared payloads.

use alloc::{borrow::Cow, vec::Vec};

use miden_core::{Felt, field::QuadFelt};
use miden_stark::{
    air,
    air::{AirSpec, AuxTrace, AuxTraceInputs, LiftedAir, ProverAir},
    lookup::{LookupAir, LookupBuilder, LookupFrame},
};
use miden_utils_sync::LazyLock;

use crate::precompiles::{
    air::{chiplet_spec, impl_chiplet_kernel},
    hash::{
        chunk_node,
        keccak::sponge::{self, sponge_program},
    },
    relations::{MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
};

/// First main-trace column of the sponge layout.
pub const SPONGE_COL_OFFSET: usize = 0;

pub const NUM_MAIN_COLS: usize = chunk_node::NUM_MAIN_COLS;
pub const NUM_AUX_COLS: usize = chunk_node::NUM_AUX_COLS + sponge::NUM_AUX_COLS;

const fn column_shape() -> [usize; NUM_AUX_COLS] {
    let mut shape = [0usize; NUM_AUX_COLS];
    let mut i = 0;
    while i < chunk_node::NUM_AUX_COLS {
        shape[i] = chunk_node::COLUMN_SHAPE[i];
        i += 1;
    }
    let mut j = 0;
    while j < sponge::NUM_AUX_COLS {
        shape[chunk_node::NUM_AUX_COLS + j] = sponge::COLUMN_SHAPE[j];
        j += 1;
    }
    shape
}
const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = column_shape();

#[derive(Debug, Default, Clone, Copy)]
pub struct ChunkNodeSpongeAir;

static PERIODIC_COLUMNS: LazyLock<Vec<Vec<Felt>>> = LazyLock::new(|| {
    let mut columns = Vec::from(sponge_program());
    columns.extend(chunk_node::periodic_columns());
    columns
});

impl LiftedAir<Felt> for ChunkNodeSpongeAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            periodic_columns: Cow::Borrowed(PERIODIC_COLUMNS.as_slice()),
            ..chiplet_spec(NUM_MAIN_COLS, NUM_AUX_COLS)
        }
    }
}

impl crate::equations::Equations for ChunkNodeSpongeAir {
    fn eval_constraints<AB: air::AssertionSink<F = Felt>>(
        &self,
        frame: &air::Frame<'_, AB>,
        _inputs: air::Inputs<'_, AB>,
        builder: &mut AB,
    ) {
        chunk_node::eval_main(frame, builder);
        sponge::eval_main_with_shared_capacity(frame, builder, SPONGE_COL_OFFSET);
    }
}

impl_chiplet_kernel!(ChunkNodeSpongeAir);

impl ProverAir<Felt, QuadFelt> for ChunkNodeSpongeAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        miden_stark::lookup::build_logup_aux_trace(self, inputs)
    }
}

impl<LB> LookupAir<LB> for ChunkNodeSpongeAir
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
        chunk_node::eval_lookups(frame, builder);
        sponge::eval_lookups(frame, builder, SPONGE_COL_OFFSET);
    }
}
