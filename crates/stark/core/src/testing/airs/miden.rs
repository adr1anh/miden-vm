//! Dummy AIR mimicking the Miden VM workload profile.
//!
//! Two trace shapes: 51-column (2^18 rows) and 20-column (2^19 rows), with a
//! single degree-9 base constraint producing 8 quotient chunks, and 8 extension-field
//! auxiliary columns (= 16 base-field columns with Goldilocks `ext_degree=2`).

use p3_field::{Algebra, Field};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::air::{
    AirKernel, AirSpec, AssertionSink, AuxTrace, AuxTraceInputs, Frame, Inputs, LiftedAir,
    ProverAir,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Main trace width for the first (shorter) trace.
pub const TRACE1_WIDTH: usize = 51;
/// Main trace width for the second (taller) trace.
pub const TRACE2_WIDTH: usize = 20;
/// Log₂ height of the first trace (2^18 = 262144 rows).
pub const TRACE1_LOG_HEIGHT: u8 = 18;
/// Log₂ height of the second trace (2^19 = 524288 rows).
pub const TRACE2_LOG_HEIGHT: u8 = 19;
/// Number of extension-field auxiliary columns.
pub const NUM_AUX_COLS: usize = 8;

// ---------------------------------------------------------------------------
// AIR definition
// ---------------------------------------------------------------------------

/// A dummy AIR with a single degree-9 constraint and auxiliary columns.
///
/// The constraint is `local[0] * local[1] * ... * local[8] == 0`, which has
/// degree 9 and produces `log_quotient_degree = 3` (8 quotient chunks).
pub struct DummyMidenAir {
    width: usize,
    num_aux_cols: usize,
}

impl DummyMidenAir {
    pub fn new(width: usize, num_aux_cols: usize) -> Self {
        assert!(width >= 9, "DummyMidenAir needs at least 9 columns for the degree-9 constraint");
        Self { width, num_aux_cols }
    }
}

impl<F: Field> LiftedAir<F> for DummyMidenAir {
    fn spec(&self) -> AirSpec<'_, F> {
        AirSpec {
            main_width: self.width,
            aux_width: self.num_aux_cols,
            num_public_values: 0,
            num_challenges: 2,
            num_exports: self.num_aux_cols,
            preprocessed: None,
            periodic_columns: Default::default(),
        }
    }
}

impl<F: Field> AirKernel<F> for DummyMidenAir {
    type Prepared<B: Algebra<F>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: AssertionSink<F = F>>(
        &self,
        frame: &Frame<'_, S>,
        _: Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        let product = frame.main.current[..9].iter().cloned().product::<S::Expr>();
        sink.assert_zero(product);
    }
}

impl<F: Field, EF: Field> ProverAir<F, EF> for DummyMidenAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, F, EF>) -> AuxTrace<EF> {
        // Constraints touch only the main trace: emit an all-zero aux trace.
        let aux = RowMajorMatrix::new(
            EF::zero_vec(inputs.main.height() * self.num_aux_cols),
            self.num_aux_cols,
        );
        AuxTrace {
            columns: aux,
            exports: EF::zero_vec(self.num_aux_cols),
        }
    }
}

// ---------------------------------------------------------------------------
// Trace generation
// ---------------------------------------------------------------------------

/// Generate a dummy trace with the given width and log₂ height.
///
/// Column 0 is zero everywhere (satisfying the product constraint).
/// Columns 1..width are filled with deterministic pseudo-random values.
pub fn generate_dummy_trace<F, R>(width: usize, log_height: u8, rng: &mut R) -> RowMajorMatrix<F>
where
    F: Field,
    R: rand::Rng,
    rand::distr::StandardUniform: rand::distr::Distribution<F>,
{
    use rand::RngExt;

    let height = 1 << log_height as usize;
    let mut values = F::zero_vec(height * width);

    for row in 0..height {
        // Column 0 stays zero (already initialized).
        for col in 1..width {
            values[row * width + col] = rng.random();
        }
    }

    RowMajorMatrix::new(values, width)
}
