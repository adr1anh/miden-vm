//! Illustrates the per-AIR quotient-degree optimization.
//!
//! Core uses eight quotient chunks. Chip normally uses four and upsamples to eight.
//! The baseline evaluates both on the eight-chunk domain from the start.
//! Both runs use identical equations and traces and must produce the same digest.
//!
//! Run:
//! ```bash
//! RUSTFLAGS="-Ctarget-cpu=native" cargo bench -p miden-bench \
//!     --bench per_air_degree_opt --features concurrent
//! ```

#[path = "support/eidos.rs"]
mod eidos;
use std::time::Instant;

use eidos::{Dft, Felt, QuadFelt, test_challenger, test_lmcs};
use miden_stark::{
    GenericStarkConfig, ProverInstance,
    air::{Air, AirSpec, AirWitness, AssertionSink, AuxTrace, AuxTraceInputs, Frame, Inputs},
    config::EidosConfig,
    log_quotient_degree,
    proof::StarkDigest,
    testing::{MultiAir, PcsParams, ProverStatement, Statement},
};
use p3_field::{ExtensionField, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use tracing_subscriber::EnvFilter;

// -----------------------------------------------------------------------------
// AIR
// -----------------------------------------------------------------------------

const WIDTH: usize = 72;

/// Number of redundant recurrence constraints per column. Each copy is a separate
/// `assert_eq` call (so the symbolic analyzer counts them independently) but all
/// reduce to the same `next[c] == local[c]^power` identity, so any trace satisfying
/// one copy satisfies all of them. This dials up per-point constraint-evaluation
/// work without changing trace semantics or constraint degree.
const CONSTRAINTS_PER_COLUMN: usize = 20;

struct BenchAir {
    power: u64,
}

impl Air<Felt> for BenchAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: WIDTH,
            aux_width: 1,
            num_public_values: 0,
            num_challenges: 1,
            num_exports: 0,
            preprocessed: None,
            periodic_columns: Default::default(),
        }
    }

    fn eval<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
    ) {
        // Repeat the same recurrence to increase evaluation work without changing its degree.
        for _ in 0..CONSTRAINTS_PER_COLUMN {
            for (local, next) in frame.main.current.iter().zip(frame.main.next) {
                sink.when(frame.transition()).assert_eq(next.clone(), local.exp_u64(self.power));
            }
        }
        sink.assert_eq_ext(frame.aux.current[0].clone(), inputs.challenge(0));
    }
}

impl AirWitness<Felt> for BenchAir {
    fn build_aux_trace<EF: ExtensionField<Felt>>(
        &self,
        inputs: AuxTraceInputs<'_, Felt, EF>,
    ) -> AuxTrace<EF> {
        // Trivial aux: a single constant-challenge column.
        AuxTrace {
            columns: RowMajorMatrix::new(vec![inputs.challenges[0]; inputs.main.height()], 1),
            exports: vec![],
        }
    }
}

struct BenchMultiAir {
    airs: Vec<BenchAir>,
}

impl MultiAir<Felt, QuadFelt> for BenchMultiAir {
    type Air = BenchAir;

    fn airs(&self) -> &[Self::Air] {
        &self.airs
    }
}

// -----------------------------------------------------------------------------
// Trace generation
// -----------------------------------------------------------------------------

/// Generate a `WIDTH x height` trace satisfying `next[c] = local[c]^power`.
///
/// Column `c` starts at `c + 2` (so rows are non-constant and all-distinct at t=0).
fn generate_trace(power: u64, height: usize) -> RowMajorMatrix<Felt> {
    let mut data = Vec::with_capacity(WIDTH * height);
    // Row 0: col c = c + 2 (base field).
    for c in 0..WIDTH {
        data.push(Felt::from_u64((c + 2) as u64));
    }
    // Rows 1..height: col c = prev^power.
    for r in 1..height {
        let prev_row_start = (r - 1) * WIDTH;
        for c in 0..WIDTH {
            let prev = data[prev_row_start + c];
            data.push(prev.exp_u64(power));
        }
    }
    RowMajorMatrix::new(data, WIDTH)
}

// -----------------------------------------------------------------------------
// Driver
// -----------------------------------------------------------------------------

/// Custom PCS params for this bench: `log_blowup = 3` to permit `log_qd = 3`.
fn bench_pcs_params() -> PcsParams {
    PcsParams::new(
        3,  // log_blowup (must be >= max log_qd = 3)
        2,  // log_folding_arity (arity 4)
        2,  // log_final_degree
        0,  // folding_pow_bits
        0,  // deep_pow_bits
        30, // num_queries
        0,  // query_pow_bits
    )
    .expect("valid PCS params")
}

fn run_prove(
    label: &str,
    uniform: bool,
    core_height: usize,
    chip_height: usize,
) -> StarkDigest<Felt, QuadFelt, EidosConfig> {
    let config =
        GenericStarkConfig::new(bench_pcs_params(), test_lmcs(), Dft::default(), test_challenger());

    let core_air = BenchAir { power: 9 };
    let chip_air = BenchAir { power: 5 };
    let core_trace = generate_trace(core_air.power, core_height);
    let chip_trace = generate_trace(chip_air.power, chip_height);
    let core_log_qd = log_quotient_degree(&core_air);
    let chip_log_qd = log_quotient_degree(&chip_air);
    assert_eq!((core_log_qd, chip_log_qd), (3, 2));
    let chip_eval_log = if uniform { core_log_qd } else { chip_log_qd };

    let statement =
        Statement::new(BenchMultiAir { airs: vec![core_air, chip_air] }, Vec::new(), Vec::new())
            .unwrap();
    let prover_statement = ProverStatement::new(statement, vec![core_trace, chip_trace]).unwrap();

    eprintln!("\n{}", "=".repeat(70));
    eprintln!(
        "=== {label}: core(h={core_height}, log_eval_width={core_log_qd})  chip(h={chip_height}, log_eval_width={chip_eval_log}) ==="
    );
    eprintln!("{}\n", "=".repeat(70));

    let start = Instant::now();
    let prover =
        ProverInstance::new(&config, prover_statement, None).expect("no preprocessed columns");
    let (output, _) = if uniform {
        prover.prove_with_uniform_quotient(test_challenger())
    } else {
        prover.prove(test_challenger())
    }
    .expect("prove succeeds");
    let elapsed = start.elapsed();

    eprintln!(">>> Total prove time: {elapsed:.3?}\n");
    output.digest
}

fn main() {
    let env_filter = match std::env::var("RUST_LOG") {
        Ok(value) => EnvFilter::try_new(value).expect("invalid RUST_LOG"),
        Err(std::env::VarError::NotPresent) => EnvFilter::new("debug,miden::vm::prove=trace"),
        Err(error) => panic!("invalid RUST_LOG: {error}"),
    };
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .init();

    // Sizes chosen so eval makes a substantive fraction of prove time while keeping
    // the bench under ~1 minute. core @ 2^14, chip @ 2^16.
    let core_height = 1 << 14;
    let chip_height = 1 << 16;

    let baseline = run_prove("baseline (no upsample)", true, core_height, chip_height);
    let optimized = run_prove("optimized (upsample fires)", false, core_height, chip_height);
    assert_eq!(baseline, optimized);
}
