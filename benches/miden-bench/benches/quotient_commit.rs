//! Lifted `commit_quotient` benchmark.
//!
//! Measures the decomposition + LDE + Merkle commit pipeline for quotient
//! polynomials at different trace sizes.
//!
//! ```bash
//! RUSTFLAGS="-Ctarget-cpu=native" cargo bench -p miden-bench --bench quotient_commit
//! ```

#[path = "support/eidos.rs"]
mod eidos;
use std::hint::black_box;

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use eidos as gl;
use miden_stark::{
    GenericStarkConfig,
    testing::{
        QC_CONSTRAINT_DEGREE, QC_PCS_PARAMS, canonical_domain, coefficient_lde, commit_quotient,
        log2_strict_u8,
    },
};
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_matrix::dense::RowMajorMatrix;
use rand::{RngExt, SeedableRng, rngs::SmallRng};

fn random_quotient_evals(n: usize, d: usize, seed: u64) -> Vec<gl::QuadFelt> {
    let mut rng = SmallRng::seed_from_u64(seed);
    (0..n * d).map(|_| rng.random()).collect()
}

// Compare the forward FFT paths in isolation, including padding and assembly of the result.
fn bench_coefficient_lde(c: &mut Criterion) {
    let dft = gl::Dft::default();
    let mut group = c.benchmark_group("coefficient_lde");
    for (log_k, width) in [(11, 2), (11, 16), (15, 2), (15, 16)] {
        let domain = canonical_domain::<gl::Felt>(log_k, 3);
        let label = format!("K=2^{log_k},B=8,width={width}");
        let mut rng = SmallRng::seed_from_u64(42);
        let coefficients = RowMajorMatrix::new(
            (0..domain.base_height() * width).map(|_| rng.random::<gl::Felt>()).collect(),
            width,
        );
        group.bench_function(BenchmarkId::new("padded", &label), |b| {
            b.iter_batched(
                || coefficients.clone(),
                |mut input| {
                    input.values.resize(domain.lde_height() * width, gl::Felt::ZERO);
                    dft.coset_dft_batch(input, domain.lde_shift())
                },
                BatchSize::LargeInput,
            );
        });
        group.bench_function(BenchmarkId::new("compact", &label), |b| {
            b.iter_batched(
                || coefficients.clone(),
                |input| coefficient_lde(&dft, input, &domain),
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

fn bench_quotient_commit(c: &mut Criterion) {
    let config = GenericStarkConfig::new(
        QC_PCS_PARAMS,
        gl::test_lmcs(),
        Radix2DitParallel::default(),
        gl::test_challenger(),
    );
    let mut group = c.benchmark_group("quotient_commit");

    for log_n in [16u8, 17u8] {
        let n = 1usize << log_n;
        let b = 1usize << QC_PCS_PARAMS.log_blowup();
        let label = format!("N=2^{log_n}");

        let log_d = log2_strict_u8(QC_CONSTRAINT_DEGREE);
        let domain = canonical_domain::<gl::Felt>(log_n, QC_PCS_PARAMS.log_blowup())
            .evaluation_domain(log_d);

        group.bench_function(BenchmarkId::new("lifted", &label), |bench| {
            bench.iter(|| {
                let mut q_evals = random_quotient_evals(n, QC_CONSTRAINT_DEGREE, 42);
                q_evals.reserve(n * b - n * QC_CONSTRAINT_DEGREE);
                let committed = commit_quotient(&config, q_evals, &domain);
                black_box(committed)
            });
        });
    }

    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(10)
        .measurement_time(std::time::Duration::from_secs(30))
        .warm_up_time(std::time::Duration::from_secs(3));
    targets = bench_quotient_commit, bench_coefficient_lde
}
criterion_main!(benches);
