//! Tests LMCS alignment with padding for multi-trace proving/verification.

use alloc::{vec, vec::Vec};

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    air::{
        AirKernel, AirSpec, AssertionSink, AuxTrace, AuxTraceInputs, Frame, Inputs, LiftedAir,
        ProverAir, ProverStatement, Statement,
    },
    lmcs::Lmcs,
    testing::configs::goldilocks_poseidon2::{
        Felt, QuadFelt, TestMultiAir, prove_and_verify_statement, test_config,
    },
};

const START: u64 = 2;

#[derive(Clone, Debug)]
struct PaddingAir {
    width: usize,
    aux_width: usize,
}

impl LiftedAir<Felt> for PaddingAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: self.width,
            aux_width: self.aux_width,
            num_public_values: 1,
            num_challenges: 1,
            num_exports: 0,
            preprocessed: None,
            periodic_columns: Default::default(),
        }
    }
}

impl AirKernel<Felt> for PaddingAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        sink.when(frame.first_row())
            .assert_eq(frame.main.current[0].clone(), inputs.public(0));
        sink.when(frame.transition())
            .assert_eq(frame.main.next[0].clone(), frame.main.current[0].clone());
        sink.when(frame.first_row())
            .assert_eq_ext(frame.aux.current[0].clone(), inputs.challenge(0));
        sink.when(frame.transition())
            .assert_eq_ext(frame.aux.next[0].clone(), frame.aux.current[0].clone());
    }
}

impl ProverAir<Felt, QuadFelt> for PaddingAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        // Column 0 holds the challenge; the rest pad with zeros up to `aux_width`.
        let challenge = inputs.challenges[0];
        let mut values = Vec::with_capacity(inputs.main.height() * self.aux_width);
        for _ in 0..inputs.main.height() {
            values.push(challenge);
            values.extend(core::iter::repeat_n(QuadFelt::ZERO, self.aux_width - 1));
        }
        AuxTrace {
            columns: RowMajorMatrix::new(values, self.aux_width),
            exports: vec![],
        }
    }
}

fn generate_trace(start: Felt, height: usize, width: usize) -> RowMajorMatrix<Felt> {
    let mut values = Vec::with_capacity(height * width);
    for _ in 0..height {
        values.push(start);
        values.extend(core::iter::repeat_n(Felt::ZERO, width - 1));
    }
    RowMajorMatrix::new(values, width)
}

fn padding_prover_statement(
    width: usize,
    aux_width: usize,
    start: Felt,
) -> ProverStatement<Felt, QuadFelt, TestMultiAir<PaddingAir>> {
    let air = PaddingAir { width, aux_width };
    let t0 = generate_trace(start, 8, width);
    let t1 = generate_trace(start, 16, width);
    let statement = Statement::new(
        TestMultiAir { airs: vec![air.clone(), air] },
        vec![(0, vec![start]), (1, vec![start])],
        Vec::new(),
    )
    .unwrap();
    ProverStatement::new(statement, vec![t0, t1]).unwrap()
}

#[test]
fn multi_trace_with_aux_padding() {
    let config = test_config();
    let alignment = config.lmcs.alignment();
    let width = alignment + 1;
    let aux_width = alignment + 1;
    let start = Felt::from_u64(START);

    let prover_statement = padding_prover_statement(width, aux_width, start);

    prove_and_verify_statement(prover_statement);
}
