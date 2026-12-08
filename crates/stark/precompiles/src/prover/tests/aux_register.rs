//! Tests for an extension-field register that shares the auxiliary trace with LogUp columns.
//!
//! A beta-dependent accumulator must be committed after the Fiat-Shamir challenge is sampled, so
//! it belongs in the auxiliary trace. [`miden_stark::lookup::eval_lookup`] uses the declared
//! lookup-column prefix to keep such registers out of the LogUp sum while preserving their AIR
//! constraints.

use std::{vec, vec::Vec};

use miden_core::{
    Felt,
    field::{Algebra, PrimeCharacteristicRing, QuadFelt},
    utils::RowMajorMatrix,
};
use miden_stark::air::{
    AirKernel, AirSpec, AssertionSink, AuxTrace, AuxTraceInputs, Frame, Inputs, LiftedAir,
    ProverAir,
};
use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};

use crate::prover::{
    logup::{
        Deg, LookupAir, LookupBuilder, LookupFrame, NUM_LOGUP_VALUES, NUM_RANDOMNESS,
        build_logup_aux_trace,
    },
    relations::{MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
};

const COL_X: usize = 0;
const NUM_MAIN_COLS: usize = 1;

// Aux layout: col 0 = centered running sum (the one LogUp column, emitting nothing); col 1 = the
// extension-field Horner register.
const NUM_LOGUP_COLS: usize = 1;
const REGISTER_COL: usize = 1;
const AUX_WIDTH: usize = 2;

/// The single LogUp column emits no bus tuples.
const COLUMN_SHAPE: [usize; NUM_LOGUP_COLS] = [0];

#[derive(Debug, Default, Clone, Copy)]
struct AuxRegisterAir;

impl LiftedAir<Felt> for AuxRegisterAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: NUM_MAIN_COLS,
            aux_width: AUX_WIDTH,
            num_public_values: 0,
            num_challenges: NUM_RANDOMNESS,
            num_exports: NUM_LOGUP_VALUES,
            preprocessed: None,
            periodic_columns: Default::default(),
        }
    }
}

impl AirKernel<Felt> for AuxRegisterAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: miden_stark::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        let x = frame.main.current[COL_X].clone();
        let beta = inputs.challenge(1);
        let acc = frame.aux.current[REGISTER_COL].clone();
        let next = frame.aux.next[REGISTER_COL].clone();
        sink.when(frame.first_row()).assert_zero_ext(acc.clone());
        sink.when(frame.transition()).assert_zero_ext(next - acc * beta - x);
        miden_stark::lookup::eval_lookup(self, frame, inputs, sink);
    }
}

impl ProverAir<Felt, QuadFelt> for AuxRegisterAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        let mut aux = build_logup_aux_trace(self, inputs);
        let beta = inputs.challenges[1];
        // The Horner register occupies the suffix and never contributes to the lookup sum.
        let mut reg = QuadFelt::ZERO;
        for (row, &value) in aux.columns.values.chunks_exact_mut(AUX_WIDTH).zip(&inputs.main.values)
        {
            row[REGISTER_COL] = reg;
            reg = reg * beta + QuadFelt::from(value);
        }
        aux
    }
}

impl<LB> LookupAir<LB> for AuxRegisterAir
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

    fn eval(&self, _frame: &LookupFrame<'_, LB::Expr>, builder: &mut LB) {
        // Auxiliary column 1 follows the declared LogUp prefix and is excluded from its sum.
        builder.next_column(|_col| {}, Deg { v: 1, u: 1 });
    }
}

fn rand_qf(rng: &mut impl Rng) -> QuadFelt {
    QuadFelt::new([Felt::from(rng.random::<u32>()), Felt::from(rng.random::<u32>())])
}

#[test]
fn ext_register_verifies_and_stays_out_of_the_logup_sum() {
    let mut rng = StdRng::seed_from_u64(0x5217e);
    let n = 16usize;
    let x: Vec<Felt> = (0..n).map(|_| Felt::from(rng.random::<u32>())).collect();
    let main = RowMajorMatrix::new(x, NUM_MAIN_COLS);

    let challenges: [QuadFelt; NUM_RANDOMNESS] = [rand_qf(&mut rng), rand_qf(&mut rng)];

    // The register remains committed and constrained without contributing to the LogUp sum.
    let normalized_sum = AuxRegisterAir
        .build_aux_trace(AuxTraceInputs {
            main: &main,
            preprocessed: None,
            public_values: &[],
            statement: &[],
            challenges: &challenges,
        })
        .exports;
    assert_eq!(normalized_sum, vec![QuadFelt::ZERO], "register must not pollute the LogUp sum");

    // The Horner and centered LogUp recurrences both hold on the trace.
    crate::prover::tests::check_local(AuxRegisterAir, &main);
}
