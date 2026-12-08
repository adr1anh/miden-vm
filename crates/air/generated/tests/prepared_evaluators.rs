//! Compiled regression fixture for challenge preparation and row-cache substitution.

use miden_constraint_compiler::{
    backend::rust_eval::{AirEvaluator, emit_optimized_module},
    ir::{Graph, capture, capture_into, capture_into_with},
};
use miden_core::Felt;
use miden_stark::air::{
    AirKernel, AirSpec, AssertionSink, Frame, Inputs, LiftedAir, UniformInputs,
};
use p3_field::Algebra;

// The shared emitter imports field constants even for fixtures without literals.
#[allow(unused_imports)]
mod preparation_fixture {
    include!("fixtures/prepared_evaluators.rs");
}

#[derive(Debug)]
struct PreparationFixture(bool);

impl LiftedAir<Felt> for PreparationFixture {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 0,
            num_challenges: 2,
            num_exports: 0,
            preprocessed: None,
            periodic_columns: Default::default(),
        }
    }
}

impl AirKernel<Felt> for PreparationFixture {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: UniformInputs<'_, B, E>) {}

    fn eval_row<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        let main = frame.main.current[0].clone();
        if self.0 {
            let beta = inputs.challenge(1);
            let square = beta.clone() * beta.clone();
            let cube = square.clone() * beta;
            sink.assert_zero_ext(square * main.clone());
            sink.assert_zero_ext(cube + main);
        } else {
            sink.assert_zero(main);
        }
    }
}

#[test]
fn prepared_emitter_matches_compiled_golden() {
    let (cached_graph, cached) = capture(&PreparationFixture(true));
    let (uncached_graph, uncached) = capture(&PreparationFixture(false));
    let output = emit_optimized_module(
        "// Compiled golden for native challenge preparation.\n",
        &[
            AirEvaluator {
                name: "cached",
                air_label: "Cached",
                graph: &cached_graph,
                constraints: &cached,
            },
            AirEvaluator {
                name: "uncached",
                air_label: "Uncached",
                graph: &uncached_graph,
                constraints: &uncached,
            },
        ],
    );
    // The golden pins slot substitution for both terms, including their shared subexpression.
    // Value equivalence alone would accept recomputing either term in the row evaluator.
    assert_eq!(output, include_str!("fixtures/prepared_evaluators.rs"));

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
        assert_eq!(authored.base_roots, generated.base_roots);
        assert_eq!(authored.ext_roots, generated.ext_roots);
        assert_eq!(authored.base_global_indices, generated.base_global_indices);
        assert_eq!(authored.ext_global_indices, generated.ext_global_indices);
    }
}
