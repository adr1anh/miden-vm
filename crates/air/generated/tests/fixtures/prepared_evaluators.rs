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
    let e1 = h0.dup() * h0.dup();
    let e5 = e1.dup() * h0.dup();
    [e1.dup(), e5.dup()]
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
    let h0: AB::ExtExpr = terms[0].dup();
    let h1: AB::Expr = m0[0].dup();
    let e4 = h0.dup() * h1.dup();
    sink.assert_zero_ext(e4.dup());
    let h2: AB::ExtExpr = terms[1].dup();
    let e6 = h2.dup() + h1.dup();
    sink.assert_zero_ext(e6.dup());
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
