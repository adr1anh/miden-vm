//! Wraps Plonky3's [`Blake3Air`] as a [`LiftedAir`].

use alloc::vec::Vec;

pub use p3_blake3_air::{Blake3Air, NUM_BLAKE3_COLS};
use p3_field::{ExtensionField, Field, PrimeField64};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::air::{
    Air, AirKernel, AirWitness, AuxTrace, AuxTraceInputs, BaseAir, LiftedAir, LiftedAirBuilder,
};

/// [`Blake3Air`] adapted for the lifted STARK prover.
///
/// Blake3 is a main-trace-only AIR with no preprocessed, periodic, or auxiliary columns.
/// Each row represents one full Blake3 compression (1 row per hash).
pub struct LiftedBlake3Air;

impl Default for LiftedBlake3Air {
    fn default() -> Self {
        Self
    }
}

impl<F> BaseAir<F> for LiftedBlake3Air {
    fn width(&self) -> usize {
        NUM_BLAKE3_COLS
    }
}

impl<F: PrimeField64, EF: Field> LiftedAir<F, EF> for LiftedBlake3Air {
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

impl<F: PrimeField64, EF: Field> AirKernel<F, EF> for LiftedBlake3Air {
    type Prepared<E> = ();

    fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

    fn eval<AB: LiftedAirBuilder<F = F>>(&self, builder: &mut AB, _data: &()) {
        Air::eval(&Blake3Air {}, builder);
    }
}

impl<F: PrimeField64> AirWitness<F> for LiftedBlake3Air {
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

/// Generate a Blake3 trace for the given inputs.
///
/// Each input is 24 `u32` values: 16 block words followed by 8 chaining values.
/// The trace has `inputs.len()` rows (must be a power of two) and
/// [`NUM_BLAKE3_COLS`] columns.
pub fn generate_blake3_trace<F: PrimeField64>(inputs: Vec<[u32; 24]>) -> RowMajorMatrix<F> {
    p3_blake3_air::generate_trace_rows(inputs, 0)
}
