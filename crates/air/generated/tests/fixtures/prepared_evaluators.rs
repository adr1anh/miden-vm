// Compiled golden for native challenge preparation.

use miden_core::Felt;
use miden_crypto::field::PrimeCharacteristicRing as _;
use miden_stark::air::{AssertionSink, Frame, Inputs, UniformInputs};
use p3_field::Dup as _;
use p3_field::Algebra;

pub const CACHED_PREPARED_TERMS: usize = 2;

/// Prepare the challenge-only expressions for `Cached`.
pub fn precompute_cached<B: Algebra<Felt>, E: Algebra<B>>(inputs: UniformInputs<'_, B, E>) -> [E; CACHED_PREPARED_TERMS] {
    let challenges = inputs.challenges;
    let _ = challenges;
    let h0: E = challenges[1].dup();
    let e9 = h0.dup() * h0.dup();
    let e13 = e9.dup() * h0.dup();
    [e9.dup(), e13.dup()]
}

/// Generated globally-CSE'd evaluator for `Cached`.
///
/// Emits constraints in the exact global order of the hand-written `eval`,
/// with single-use arithmetic specialized at its first use.
#[inline(never)]
pub fn eval_cached<AB: AssertionSink<F = Felt>>(frame: &Frame<'_, AB>, inputs: Inputs<'_, AB>, sink: &mut AB, terms: &[AB::ExtExpr; CACHED_PREPARED_TERMS]) {
    let m0 = frame.main.current;
    let m1 = frame.main.next;
    let a0 = frame.aux.current;
    let a1 = frame.aux.next;
    let _ = (&m0, &m1, &a0, &a1, &inputs, &terms);
    let p0 = frame.preprocessed.current;
    let p1 = frame.preprocessed.next;
    let _ = (&p0, &p1);
    let h0: AB::ExtExpr = terms[0].dup();
    let h1: AB::Expr = m0[0].dup();
    let e12 = h0.dup() * h1.dup();
    sink.assert_zero_ext(e12.dup());
    let h2: AB::Expr = m1[0].dup();
    sink.assert_zero(h2.dup());
    let h3: AB::ExtExpr = terms[1].dup();
    let e14 = h3.dup() + h1.dup();
    sink.assert_zero_ext(e14.dup());
    let h4: AB::Expr = frame.first_row();
    sink.assert_zero(h4.dup());
    let h5: AB::Expr = frame.last_row();
    sink.assert_zero(h5.dup());
    let h6: AB::Expr = frame.transition();
    sink.assert_zero(h6.dup());
    let h7: AB::Expr = p0[0].dup();
    sink.assert_zero(h7.dup());
    let h8: AB::Expr = p1[0].dup();
    sink.assert_zero(h8.dup());
    let h9: AB::Expr = frame.periodic[0].dup();
    sink.assert_zero(h9.dup());
    let h10: AB::Expr = inputs.public_values[0].dup();
    sink.assert_zero(h10.dup());
    let h11: AB::ExtExpr = a0[0].dup();
    sink.assert_zero_ext(h11.dup());
    let h12: AB::ExtExpr = a1[0].dup();
    sink.assert_zero_ext(h12.dup());
    let h13: AB::ExtExpr = inputs.challenges[0].dup();
    sink.assert_zero_ext(h13.dup());
    let h14: AB::ExtExpr = inputs.exports[0].dup();
    let e20 = h14.dup() + h2.dup();
    sink.assert_zero_ext(e20.dup());
    sink.assert_zero_ext(AB::ExtExpr::from(h2.dup()));
    sink.assert_zero(h2.dup());
}

pub const UNCACHED_PREPARED_TERMS: usize = 0;

/// Prepare the challenge-only expressions for `Uncached`.
pub fn precompute_uncached<B: Algebra<Felt>, E: Algebra<B>>(inputs: UniformInputs<'_, B, E>) -> [E; UNCACHED_PREPARED_TERMS] {
    let challenges = inputs.challenges;
    let _ = challenges;
    []
}

/// Generated globally-CSE'd evaluator for `Uncached`.
///
/// Emits constraints in the exact global order of the hand-written `eval`,
/// with single-use arithmetic specialized at its first use.
#[inline(never)]
pub fn eval_uncached<AB: AssertionSink<F = Felt>>(frame: &Frame<'_, AB>, inputs: Inputs<'_, AB>, sink: &mut AB, terms: &[AB::ExtExpr; UNCACHED_PREPARED_TERMS]) {
    let m0 = frame.main.current;
    let m1 = frame.main.next;
    let a0 = frame.aux.current;
    let a1 = frame.aux.next;
    let _ = (&m0, &m1, &a0, &a1, &inputs, &terms);
    let h0: AB::Expr = m0[0].dup();
    sink.assert_zero(h0.dup());
}
