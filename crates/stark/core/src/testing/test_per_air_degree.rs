//! End-to-end prove+verify tests for the per-AIR quotient-degree optimization.
//!
//! Exercises the branch in the prover loop where an AIR's native quotient degree
//! `D_j` is strictly less than the global `D_max`, so the prover divides on the
//! native domain and then `upsample_evals` lifts the resulting quotient evaluations.

extern crate alloc;

use alloc::{borrow::Cow, vec, vec::Vec};

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    air::{
        AirKernel, AirSpec, AssertionSink, AuxTrace, AuxTraceInputs, Frame, Inputs, LiftedAir,
        ProverAir, ProverStatement, Statement,
    },
    domain::log_quotient_degree,
    testing::configs::goldilocks_poseidon2::{
        Felt, QuadFelt, TestMultiAir, prove_and_verify_statement,
    },
};

// ---------------------------------------------------------------------------
// PowerAir: single-column AIR with `next[0] = local[0]^power`.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct PowerAir {
    power: u64,
    periodic: bool,
}

impl LiftedAir<Felt> for PowerAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 0,
            num_challenges: 1,
            num_exports: 0,
            preprocessed: None,
            periodic_columns: if self.periodic {
                Cow::Owned(vec![vec![Felt::ONE, Felt::ZERO]])
            } else {
                Cow::Borrowed(&[])
            },
        }
    }
}

impl AirKernel<Felt> for PowerAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        sink.when(frame.transition())
            .assert_eq(frame.main.next[0].clone(), frame.main.current[0].exp_u64(self.power));
        if self.periodic {
            sink.when(frame.first_row()).assert_one(frame.periodic[0].clone());
        }
        sink.assert_eq_ext(frame.aux.current[0].clone(), inputs.challenge(0));
    }
}

impl ProverAir<Felt, QuadFelt> for PowerAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        // Trivial aux: a single constant-challenge column.
        AuxTrace {
            columns: RowMajorMatrix::new(vec![inputs.challenges[0]; inputs.main.height()], 1),
            exports: vec![],
        }
    }
}

// ---------------------------------------------------------------------------
// Trace generator for `next = local^power`.
// ---------------------------------------------------------------------------

fn generate_pow_trace(power: u64, start: Felt, height: usize) -> RowMajorMatrix<Felt> {
    let mut data = Vec::with_capacity(height);
    let mut cur = start;
    for _ in 0..height {
        data.push(cur);
        cur = cur.exp_u64(power);
    }
    RowMajorMatrix::new(data, 1)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn quadratic_air_uses_one_quotient_chunk() {
    assert_eq!(log_quotient_degree::<Felt, _>(&PowerAir { periodic: false, power: 2 }), 0);
}

#[test]
fn one_chunk_quadratic_quotient_proves() {
    let air = PowerAir { periodic: false, power: 2 };
    let trace = generate_pow_trace(2, Felt::from_u64(7), 16);

    let statement = Statement::new(TestMultiAir::new(vec![air]), Vec::new(), Vec::new()).unwrap();
    let prover_statement = ProverStatement::new(statement, vec![trace]).unwrap();
    prove_and_verify_statement(prover_statement);
}

fn run_upsample_case(low_power: u64, low_height: usize, high_power: u64, high_height: usize) {
    let low = PowerAir { periodic: false, power: low_power };
    let high = PowerAir { periodic: false, power: high_power };

    let t_low = generate_pow_trace(low_power, Felt::from_u64(7), low_height);
    let t_high = generate_pow_trace(high_power, Felt::from_u64(11), high_height);

    let statement =
        Statement::new(TestMultiAir::new(vec![low, high]), Vec::new(), Vec::new()).unwrap();
    let prover_statement = ProverStatement::new(statement, vec![t_low, t_high]).unwrap();
    prove_and_verify_statement(prover_statement);
}

#[test]
fn upsample_fires_on_d5_under_d9() {
    run_upsample_case(5, 16, 9, 16);
}

#[test]
fn upsample_fires_low_degree_on_taller_trace() {
    run_upsample_case(2, 64, 9, 16);
}

#[test]
fn upsample_fires_high_degree_on_taller_trace() {
    run_upsample_case(2, 16, 9, 64);
}

#[test]
fn upsample_fires_with_periodic_columns() {
    let low = PowerAir { periodic: true, power: 3 };
    let high = PowerAir { periodic: true, power: 5 };

    let t_low = generate_pow_trace(3, Felt::from_u64(7), 16);
    let t_high = generate_pow_trace(5, Felt::from_u64(11), 16);

    let statement =
        Statement::new(TestMultiAir::new(vec![low, high]), Vec::new(), Vec::new()).unwrap();
    let prover_statement = ProverStatement::new(statement, vec![t_low, t_high]).unwrap();
    prove_and_verify_statement(prover_statement);
}

#[test]
fn repeated_transition_selectors_increase_the_quotient_width() {
    struct TransitionAir {
        repeat_selector: bool,
    }

    impl LiftedAir<Felt> for TransitionAir {
        fn spec(&self) -> AirSpec<'_, Felt> {
            AirSpec {
                main_width: 1,
                aux_width: 1,
                num_public_values: 0,
                num_challenges: 0,
                num_exports: 0,
                preprocessed: None,
                periodic_columns: Default::default(),
            }
        }
    }

    impl AirKernel<Felt> for TransitionAir {
        type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

        fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

        fn eval_row<S: AssertionSink<F = Felt>>(
            &self,
            frame: &Frame<'_, S>,
            _: Inputs<'_, S>,
            sink: &mut S,
            _: &(),
        ) {
            let mut equation = frame.main.current[0].square() * frame.transition();
            if self.repeat_selector {
                equation *= frame.transition();
            }
            sink.assert_zero(equation);
        }
    }

    impl ProverAir<Felt, QuadFelt> for TransitionAir {
        fn build_aux_trace(
            &self,
            inputs: AuxTraceInputs<'_, Felt, QuadFelt>,
        ) -> AuxTrace<QuadFelt> {
            AuxTrace {
                columns: RowMajorMatrix::new(vec![QuadFelt::ZERO; inputs.main.height()], 1),
                exports: vec![],
            }
        }
    }

    // The extra selector raises the quotient degree from n - 1 to n even though both
    // raw degree multiples are two. The shorter second trace comes first in proof order.
    let airs = [
        TransitionAir { repeat_selector: false },
        TransitionAir { repeat_selector: true },
    ];
    assert_eq!(airs.each_ref().map(log_quotient_degree), [0, 1]);
    let statement = Statement::new(TestMultiAir::new(Vec::from(airs)), vec![], vec![]).unwrap();

    // The last Lagrange basis polynomial has degree n - 1. It vanishes everywhere
    // except on the last row, where the transition selector vanishes instead.
    let traces = [8, 4].map(|n| {
        let mut values = vec![Felt::ZERO; n];
        values[n - 1] = Felt::ONE;
        RowMajorMatrix::new(values, 1)
    });
    let prover = ProverStatement::new(statement, Vec::from(traces)).unwrap();
    prove_and_verify_statement(prover);
}
