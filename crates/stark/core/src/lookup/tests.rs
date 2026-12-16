//! Exercise the same expression-valued lookup on symbolic rows, witnesses and proof openings.

use alloc::vec;

use p3_field::{Algebra, Dup, ExtensionField, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::{
    Challenges, Deg, LookupAir, LookupBuilder, LookupColumn, LookupFractions, LookupFrame,
    LookupGroup, LookupMessage, accumulate_slow, aux_builder::ACCUMULATE_ROWS_PER_CHUNK,
    build_logup_aux_trace, eval_lookup,
};
use crate::{
    air::{
        AirKernel, AirWitness, Assertion, AssertionSink, AuxTrace, AuxTraceInputs, BaseAir, Frame,
        Inputs, LiftedAir, LiftedAirBuilder, UniformInputs, capture_from_spec,
        native::SymbolicExpr, with_builder_frame,
    },
    testing::configs::goldilocks_poseidon2::{Felt, QuadFelt, prove_and_verify},
};

#[derive(Debug)]
struct Message<E>(E);

impl<E: PrimeCharacteristicRing, EE: Algebra<E>> LookupMessage<E, EE> for Message<E> {
    fn encode(&self, challenges: &Challenges<EE>) -> EE {
        challenges.encode(0, [self.0.dup()])
    }
}

/// A counter with two LogUp columns followed by an independently constrained register.
#[derive(Clone)]
struct Counter;

impl<LB: LookupBuilder> LookupAir<LB> for Counter {
    fn column_shape(&self) -> &[usize] {
        &[1, 1]
    }

    fn max_message_width(&self) -> usize {
        1
    }

    fn num_bus_ids(&self) -> usize {
        1
    }

    fn eval(&self, frame: &LookupFrame<'_, LB::Expr>, builder: &mut LB) {
        let x = &frame.main.current[0];
        let next = &frame.main.next[0];
        let quadratic = Deg { v: 0, u: 2 };
        let linear = Deg { v: 0, u: 1 };
        builder.next_column(
            |col| {
                col.group(
                    "edge",
                    |g| {
                        g.add("edge", LB::Expr::ONE, || Message(x.dup() + next.square()));
                    },
                    quadratic,
                )
            },
            quadratic,
        );
        builder.next_column(
            |col| {
                col.group(
                    "value",
                    |g| {
                        g.remove("value", LB::Expr::ONE, || Message(x.dup()));
                    },
                    linear,
                )
            },
            linear,
        );
    }
}

impl BaseAir<Felt> for Counter {
    fn width(&self) -> usize {
        1
    }
}

impl LiftedAir<Felt, QuadFelt> for Counter {
    fn num_randomness(&self) -> usize {
        2
    }

    fn aux_width(&self) -> usize {
        3
    }

    fn num_aux_values(&self) -> usize {
        1
    }
}

impl AirKernel<Felt, QuadFelt> for Counter {
    type Prepared<E> = ();

    fn prepare<B, E>(&self, _: UniformInputs<'_, B, E>) {}

    fn eval<B: LiftedAirBuilder<F = Felt>>(&self, builder: &mut B, _: &()) {
        with_builder_frame(0, builder, |frame, inputs, sink| self.equations(frame, inputs, sink));
    }
}

impl Counter {
    fn equations<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
    ) {
        let x = &frame.main.current[0];
        sink.when(frame.transition())
            .assert_eq(frame.main.next[0].dup(), x.dup() + S::Expr::ONE);
        sink.assert_eq_ext(frame.aux.current[2].dup(), inputs.challenge(1) * x.dup());
        eval_lookup(self, frame, inputs, sink);
    }
}

impl AirWitness<Felt> for Counter {
    fn build_aux_trace<EF: ExtensionField<Felt>>(
        &self,
        inputs: AuxTraceInputs<'_, Felt, EF>,
    ) -> AuxTrace<EF> {
        let mut aux = build_logup_aux_trace(self, inputs);
        for (row, &x) in
            aux.columns.values.as_chunks_mut::<3>().0.iter_mut().zip(&inputs.main.values)
        {
            assert_eq!(row[2], EF::ZERO);
            row[2] = inputs.challenges[1] * x;
        }
        aux
    }
}

fn counter_trace(n: usize) -> RowMajorMatrix<Felt> {
    RowMajorMatrix::new((1..=n).map(Felt::from_usize).collect(), 1)
}

#[test]
fn expression_lookup_proves_verifies_and_reparses() {
    prove_and_verify(&Counter, &[], &[counter_trace(16)]);
}

#[test]
fn expression_lookup_matches_independent_fractions_across_chunks_and_wraparound() {
    let n = 2 * ACCUMULATE_ROWS_PER_CHUNK;
    let main = counter_trace(n);
    let alpha = QuadFelt::new([Felt::from_u8(7), Felt::from_u8(11)]);
    let beta = QuadFelt::new([Felt::from_u8(13), Felt::from_u8(17)]);

    // Derive the two fractions directly from the row index, bypassing both row slicing
    // and message encoding. The last row reads the first row as its successor.
    let mut expected = LookupFractions::from_shape(vec![1, 1], n);
    for i in 0..n {
        let x = Felt::from_usize(i + 1);
        let next = Felt::from_usize((i + 1) % n + 1);
        expected.fractions.push((Felt::ONE, alpha + beta + (x + next.square())));
        expected.fractions.push((Felt::NEG_ONE, alpha + beta + x));
        expected.counts.extend([1, 1]);
    }
    let (columns, sigma) = accumulate_slow(&expected);
    let witness = Counter.build_aux_trace(AuxTraceInputs {
        main: &main,
        preprocessed: None,
        public_values: &[],
        statement: &[],
        challenges: &[alpha, beta],
    });
    assert_ne!(sigma, QuadFelt::ZERO);
    assert_eq!(witness.exports, [sigma]);
    assert_eq!(witness.columns.width, 3);
    assert_eq!(witness.columns.values.len(), n * 3);
    for (i, row) in witness.columns.values.as_chunks::<3>().0.iter().enumerate() {
        assert_eq!(*row, [columns[0][i], columns[1][i], beta * Felt::from_usize(i + 1)], "row {i}");
    }
}

#[test]
fn ordinary_equations_precede_the_logup_anchor_recurrence_and_fraction() {
    // Native symbolic inputs are non-Copy. The two declarations borrow the same x.
    let capture = capture_from_spec::<Felt, QuadFelt>(Counter.spec(), |frame, inputs, sink| {
        Counter.equations(frame, inputs, sink);
    })
    .unwrap();
    use Assertion::{Base, Extension};
    let [
        Base(counter),
        Extension(register),
        Extension(anchor),
        Extension(recurrence),
        Extension(fraction),
    ] = capture.assertions()
    else {
        panic!("unexpected assertion classes or count");
    };
    assert_eq!(counter.degree_multiple(), 1);
    assert_eq!(register.degree_multiple(), 1);
    assert!(matches!(anchor, SymbolicExpr::Mul { degree_multiple: 2, .. }));
    assert!(matches!(recurrence, SymbolicExpr::Sub { degree_multiple: 3, .. }));
    assert!(matches!(fraction, SymbolicExpr::Sub { degree_multiple: 2, .. }));
}
