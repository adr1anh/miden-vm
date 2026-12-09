//! Wraps Plonky3's [`KeccakAir`] as a [`LiftedAir`].

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field, PrimeField64};
use p3_keccak_air::{KeccakAir, NUM_KECCAK_COLS, NUM_ROUNDS};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::air::{
    Air, AirKernel, AirWitness, AuxTrace, AuxTraceInputs, BaseAir, LiftedAir, LiftedAirBuilder,
};

/// [`KeccakAir`] adapted for the lifted STARK prover.
///
/// Keccak is a main-trace-only AIR with no preprocessed, periodic, or auxiliary columns.
pub struct LiftedKeccakAir;

impl Default for LiftedKeccakAir {
    fn default() -> Self {
        Self
    }
}

impl<F> BaseAir<F> for LiftedKeccakAir {
    fn width(&self) -> usize {
        NUM_KECCAK_COLS
    }
}

impl<F: PrimeField64, EF: Field> LiftedAir<F, EF> for LiftedKeccakAir {
    fn num_randomness(&self) -> usize {
        1
    }

    fn aux_width(&self) -> usize {
        1
    }

    fn num_aux_values(&self) -> usize {
        0
    }
}

impl<F: PrimeField64, EF: Field> AirKernel<F, EF> for LiftedKeccakAir {
    type Prepared<E> = ();

    fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

    fn eval<AB: LiftedAirBuilder<F = F>>(&self, builder: &mut AB, _data: &()) {
        Air::eval(&KeccakAir {}, builder);
    }
}

impl<F: PrimeField64> AirWitness<F> for LiftedKeccakAir {
    fn build_aux_trace<EF: ExtensionField<F>>(
        &self,
        inputs: AuxTraceInputs<'_, F, EF>,
    ) -> AuxTrace<EF> {
        // Main-trace-only AIR: a single all-zero aux column.
        AuxTrace {
            columns: RowMajorMatrix::new(EF::zero_vec(inputs.main.height()), 1),
            exports: Vec::new(),
        }
    }
}

/// Generate a Keccak trace for the given inputs.
///
/// Each input is a Keccak-f\[1600\] state (5x5 = 25 `u64` values).
/// The trace has `next_power_of_two(inputs.len() * 24)` rows and
/// [`NUM_KECCAK_COLS`] columns.
pub fn generate_keccak_trace<F: PrimeField64>(inputs: Vec<[u64; 25]>) -> RowMajorMatrix<F> {
    p3_keccak_air::generate_trace_rows(inputs, 0)
}

/// The number of trace rows per Keccak-f permutation (24 rounds).
pub const ROWS_PER_HASH: usize = NUM_ROUNDS;
