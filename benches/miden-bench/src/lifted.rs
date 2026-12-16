//! Lifted STARK prove/verify runner for the dummy Miden workload.

use std::fmt;

use miden_stark::{
    ProverInstance, StarkConfig, VerifierInstance,
    air::{MultiAir, ProverStatement, Statement},
    testing::airs::miden::DummyMidenAir,
};
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use tracing::trace_span;

use crate::{
    RunResult,
    cli::{Cli, TraceSpec},
};

// ═══════════════════════════════════════════════════════════════════════════════
// MultiAir: empty public inputs; each AIR builds its own all-zero aux trace.
// ═══════════════════════════════════════════════════════════════════════════════

struct BenchMultiAir {
    airs: Vec<DummyMidenAir>,
}

impl<F: TwoAdicField, EF: ExtensionField<F>> MultiAir<F, EF> for BenchMultiAir {
    type Air = DummyMidenAir;

    fn airs(&self) -> &[Self::Air] {
        &self.airs
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Runner
// ═══════════════════════════════════════════════════════════════════════════════

pub(crate) fn run_lifted<F: TwoAdicField, EF: ExtensionField<F>, SC>(
    config: &SC,
    init_challenger: impl Fn(&SC) -> SC::Challenger,
    specs: &[TraceSpec],
    traces: Vec<RowMajorMatrix<F>>,
    cli: &Cli,
) -> RunResult
where
    SC: StarkConfig<F, EF>,
    miden_stark::proof::StarkDigest<F, EF, SC>: PartialEq + fmt::Debug,
{
    let airs = specs
        .iter()
        .map(|spec| DummyMidenAir::new(spec.width, spec.num_aux_cols))
        .collect();

    let statement =
        Statement::new(BenchMultiAir { airs }, Vec::new(), Vec::new()).expect("statement");
    let prover_statement = ProverStatement::new(statement, traces).expect("prover statement");
    let prover_instance =
        ProverInstance::new(config, prover_statement, None).expect("no preprocessed columns");

    let (output, statement) = trace_span!(target: "miden::bench", "prove")
        .in_scope(|| prover_instance.prove(init_challenger(config)).expect("proving failed"));

    let result = RunResult {
        proof_size_bytes: output.proof.size_in_bytes(),
        field_elems: output.proof.num_field_elements(),
        commitments: output.proof.num_commitments(),
    };

    if !cli.no_verify {
        trace_span!(target: "miden::bench", "verify").in_scope(|| {
            let digest = VerifierInstance::new(config, &statement, None)
                .expect("no preprocessed columns")
                .verify(&output.proof, init_challenger(config))
                .expect("verification failed");
            assert_eq!(output.digest, digest);
        });
    }

    result
}
