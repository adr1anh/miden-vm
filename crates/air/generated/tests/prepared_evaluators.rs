//! Compiled regression fixture for challenge preparation and row-cache substitution.

use miden_constraint_compiler::{
    backend::{RustAir, emit_rust},
    ir::{Class, Graph, capture::capture_checked, capture_into, capture_into_with},
};
use miden_core::{Felt, field::QuadFelt};
use miden_stark::air::{
    Air, AirFrame, AirSpec, AssertionSink, Frame, Inputs, PreprocessedSpec, Rows, Selectors,
    UniformInputs,
};
use p3_field::PrimeCharacteristicRing;

// The shared emitter imports field constants even for fixtures without literals.
#[allow(unused_imports)]
mod preparation_fixture {
    include!("fixtures/prepared_evaluators.rs");
}

#[derive(Debug)]
struct PreparationFixture(bool);

impl Air<Felt> for PreparationFixture {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 1,
            num_challenges: 2,
            num_exports: 1,
            preprocessed: Some(PreprocessedSpec { width: 1, log_height: 2 }),
            periodic_columns: vec![vec![Felt::ONE, Felt::ZERO]].into(),
        }
    }

    fn eval<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
    ) {
        let main = frame.main.current[0].clone();
        if self.0 {
            let beta = inputs.challenge(1);
            let square = beta.clone() * beta.clone();
            let cube = square.clone() * beta;
            sink.assert_zero_ext(square * main.clone());
            let next = frame.main.next[0].clone();
            sink.assert_zero(next.clone());
            sink.assert_zero_ext(cube + main);
            sink.assert_zero(frame.first_row());
            sink.assert_zero(frame.last_row());
            sink.assert_zero(frame.transition());
            sink.assert_zero(frame.preprocessed.current[0].clone());
            sink.assert_zero(frame.preprocessed.next[0].clone());
            sink.assert_zero(frame.periodic[0].clone());
            sink.assert_zero(inputs.public(0));
            sink.assert_zero_ext(frame.aux.current[0].clone());
            sink.assert_zero_ext(frame.aux.next[0].clone());
            sink.assert_zero_ext(inputs.challenge(0));
            sink.assert_zero_ext(inputs.export(0) + next.clone());
            sink.assert_zero_ext(S::ExtExpr::from(next.clone()));
            sink.assert_zero(next);
        } else {
            sink.assert_zero(main);
        }
    }
}

#[test]
fn prepared_emitter_matches_compiled_golden() {
    let cached = capture_checked(&PreparationFixture(true)).unwrap();
    let uncached = capture_checked(&PreparationFixture(false)).unwrap();
    let output = emit_rust(
        "// Compiled golden for native challenge preparation.\n",
        &[
            RustAir {
                name: "cached",
                air_label: "Cached",
                capture: &cached,
            },
            RustAir {
                name: "uncached",
                air_label: "Uncached",
                capture: &uncached,
            },
        ],
    );
    // The golden pins slot substitution for both terms, including their shared subexpression.
    // Value equivalence alone would accept recomputing either term in the row evaluator.
    assert_eq!(output.evaluators, include_str!("fixtures/prepared_evaluators.rs"));

    for cached in [false, true] {
        let air = PreparationFixture(cached);
        let mut graph = Graph::builder();
        let authored = capture_into(&air, &mut graph);
        let generated = capture_into_with(&air, &mut graph, |frame, inputs, sink| {
            if cached {
                let terms = preparation_fixture::precompute_cached(inputs);
                preparation_fixture::eval_cached(frame, inputs, sink, &terms);
            } else {
                let terms = preparation_fixture::precompute_uncached(inputs);
                preparation_fixture::eval_uncached(frame, inputs, sink, &terms);
            }
        });
        assert_eq!(authored.roots, generated.roots);
    }
}

#[derive(Default)]
struct Outputs(Vec<(Class, QuadFelt)>);

impl AssertionSink for Outputs {
    type F = Felt;
    type Expr = Felt;
    type ExtExpr = QuadFelt;

    fn emit_base(&mut self, value: Felt) {
        self.0.push((Class::Base, value.into()));
    }

    fn emit_ext(&mut self, value: QuadFelt) {
        self.0.push((Class::Ext, value));
    }
}

#[test]
fn generated_rows_reuse_preparation_and_match_known_scalars() {
    use Class::{Base, Ext};

    let f = Felt::from_u64;
    let q = |a, b| QuadFelt::new([f(a), f(b)]);
    let inputs = UniformInputs {
        public_values: &[f(47)],
        challenges: &[q(23, 29), q(3, 0)],
        exports: &[q(31, 37)],
    };
    let terms = preparation_fixture::precompute_cached(inputs);
    assert_eq!(terms, [q(9, 0), q(27, 0)]);

    // These expected values are independent of the IR interpreter and the source evaluator.
    // Distinct selector values make swapped addresses observable at an off-domain point.
    for (current, next, product, sum, exported) in [(2, 5, 18, 29, 36), (11, 7, 99, 38, 38)] {
        let frame = AirFrame {
            main: Rows { current: &[f(current)], next: &[f(next)] },
            preprocessed: Rows { current: &[f(41)], next: &[f(43)] },
            aux: Rows {
                current: &[q(53, 59)],
                next: &[q(61, 67)],
            },
            periodic: &[f(71)],
            selectors: Selectors {
                first: f(13),
                last: f(17),
                transition: f(19),
            },
        };
        let mut sink = Outputs::default();
        preparation_fixture::eval_cached(&frame, inputs, &mut sink, &terms);
        assert_eq!(
            sink.0,
            [
                (Ext, q(product, 0)),
                (Base, q(next, 0)),
                (Ext, q(sum, 0)),
                (Base, q(13, 0)),
                (Base, q(17, 0)),
                (Base, q(19, 0)),
                (Base, q(41, 0)),
                (Base, q(43, 0)),
                (Base, q(71, 0)),
                (Base, q(47, 0)),
                (Ext, q(53, 59)),
                (Ext, q(61, 67)),
                (Ext, q(23, 29)),
                (Ext, q(exported, 37)),
                (Ext, q(next, 0)),
                (Base, q(next, 0)),
            ]
        );
    }
}
